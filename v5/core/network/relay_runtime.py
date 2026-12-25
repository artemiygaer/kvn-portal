"""Опциональная системная служба управления заранее зарегистрированной сетью."""

from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
import json
import logging
import os
import socket
import subprocess
from threading import RLock, Thread
import time

from v5.core.private_files import write_private

from .geodata import load_ips, load_sites
from .relay_boot import boot_id
from .relay_control import RelayStore, enrollment, local_enrollment
from .relay_dns import DNSBook, DNSListener, ManagedDNS, dns_available
from .relay_nft import MARK_MASK, ClientNftables, compile_policy, empty_policy, tables
from .relay_switch import KernelSwitch
from .relay_sources import ActiveSources, prepare_slices, verify_xray_source

_LOG = logging.getLogger(__name__)


class ObservationLink:
    def __init__(self, runtime, token):
        self.runtime, self.token = runtime, token

    def observe(self, name, addresses, ttl):
        with self.runtime.lock:
            if self.runtime.dns_token is not self.token:
                raise ValueError("Поколение DNS сменилось")
            return self.runtime.book.observe(name, addresses, ttl) if self.runtime.book else ttl


def command(args, *, check=True):
    return subprocess.run(args, check=check, timeout=12, stdin=subprocess.DEVNULL, capture_output=True,
                          env={"LC_ALL": "C"})


def check_path(peer):
    """Сокет привязан к TUN: доступность через обычный шлюз не считается успехом."""
    address = ip_address(peer.probe)
    try:
        if not peer.port:
            return command(("/usr/bin/ping", "-n", "-I", peer.device, "-c", "1", "-W", "1", str(address)),
                           check=False).returncode == 0
        with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, peer.device.encode("ascii") + b"\0")
            sock.connect((str(address), peer.port))
            return True
    except OSError:
        return False


def reserve(table, family, known_devices, *, run=command):
    args = ("/usr/sbin/ip", f"-{family}", "-j")
    rows = json.loads(run((*args, "rule", "show")).stdout)
    involved = [row for row in rows if row.get("priority") == table.preference
                or str(row.get("table")) == str(table.table_id)]
    if involved and (len(involved) != 1 or involved[0].get("priority") != table.preference
                     or str(involved[0].get("table")) != str(table.table_id)
                     or involved[0].get("src") != "all" or involved[0].get("fwmark") != table.mark
                     or involved[0].get("fwmask") != MARK_MASK):
        raise ValueError("Таблица выхода или приоритет заняты")
    cached = run((*args, "route", "show", "table", str(table.table_id)), check=False)
    if cached.returncode and (involved or b"FIB table does not exist" not in cached.stderr):
        raise ValueError("Не удалось проверить таблицу выхода")
    current = json.loads(cached.stdout) if not cached.returncode else []
    if (current and not involved or any(
            row.get("dst") != "default" or row.get("metric") not in (10, 32767)
            or row.get("type") != "unreachable" and row.get("dev") not in known_devices for row in current)):
        raise ValueError("Обнаружен чужой маршрут в таблице выхода")
    unreachable, rule = table.seed(family)
    run(unreachable)
    if not involved:
        run(rule)


class Runtime:
    def __init__(self, store, enrolled, *, run=command, probe=check_path, nft=None, sources=None):
        self.store, self.enrolled, self.run, self.probe = store, enrolled, run, probe
        self.nft = nft if nft is not None else ClientNftables()
        self.sources = sources if sources is not None else ActiveSources()
        self.lock = RLock()
        self.revision = self.switcher = self.book = self.applied = None
        self.applied_sources = self.applied_geo = self.applied_enrollment = None
        self.applied_enabled = False
        self.dns_listener = self.dns_values = self.dns_token = None
        self.devices = {peer.id: peer.device for peer in enrolled.peers}
        self.last_snapshot = None
        self.last_heartbeat = -30.0
        self.boot = boot_id()

    def _observe(self, revision, ready, active, error=None):
        doc = {"checked": int(time.time()), "active": active, "ready": ready, "revision": revision, "boot": self.boot,
               "armed": self.switcher is not None, "dns": self.dns_listener is not None, "error": error}
        fingerprint = {key: value for key, value in doc.items() if key != "checked"}
        now = time.monotonic()
        if fingerprint == self.last_snapshot and now < self.last_heartbeat + 30:
            return
        if self.switcher is not None and error is None and hasattr(self.nft, "counters"):
            try:
                counters = self.nft.counters()
                if isinstance(counters, dict):
                    doc["counters"] = counters
            except (OSError, ValueError, subprocess.SubprocessError, RuntimeError):
                _LOG.warning("Счётчики правил временно недоступны")
        write_private(self.store.root / "relay-observed.json", json.dumps(doc).encode("ascii"))
        self.last_snapshot, self.last_heartbeat = fingerprint, now

    def _prepare_dns(self, values):
        current = self.dns_listener
        if values == self.dns_values:
            return current, current.resolver if current else None, self.dns_token
        if values is None:
            return None, None, None
        if set(values) != {"listen", "port", "upstream", "sources"} or type(values["sources"]) is not list:
            raise ValueError("Некорректные настройки управляемого DNS")
        if not dns_available():
            raise ValueError("Для управляемого DNS нужен python3-dnspython")
        token = object()
        resolver = ManagedDNS(ObservationLink(self, token), values["upstream"], tuple(values["sources"]))
        endpoint = (values["listen"], values["port"])
        if current is None or current.endpoint != endpoint:
            current = DNSListener(resolver, listen=endpoint[0], port=endpoint[1])
        elif endpoint == (resolver.upstream, resolver.port):
            raise ValueError("Резолвер не может пересылать запросы самому себе")
        return current, resolver, token

    def _use_dns(self, listener, resolver, token):
        previous = self.dns_listener
        self.dns_listener, self.dns_token, self.dns_values = listener, token, self.enrolled.dns
        if listener is not None:
            listener.resolver = resolver
            if listener is not previous:
                listener.start()
        if previous is not None and previous is not listener:
            Thread(target=previous.close, name="portal-relay-dns-close", daemon=True).start()

    def _prepare_policy(self, state, policy, effective, listener):
        if not state["enabled"] or effective is None:
            return empty_policy(), None, None, ()
        prepare_slices(effective, self.run)
        if effective.xray:
            verify_xray_source(self.run)
        if listener is None and any(rule.enabled and (rule.suffixes or rule.geosite) for rule in policy.rules):
            raise ValueError("Служба DNS не активна")
        reuse = (self.switcher is not None and self.applied.rules == policy.rules
                 and self.applied.default == policy.default
                 and tuple(group.id for group in self.applied.groups) == tuple(group.id for group in policy.groups)
                 and self.applied_sources == effective and self.applied_geo == self.enrolled.geo
                 and self.dns_values == self.enrolled.dns)
        if reuse:
            plan = self.switcher.compiled
            return None, KernelSwitch(policy, self.devices, plan, nft=self.nft, ip=self.run), self.book, ()
        ips = self.store.data(self.enrolled, policy, "geoip", load_ips)
        sites = self.store.data(self.enrolled, policy, "geosite", load_sites)
        blocked = tables(policy, self.devices, {})
        plan = compile_policy(policy, effective, blocked, ips)
        book = DNSBook(policy, sites, self.nft.update_egress)
        return plan, KernelSwitch(policy, self.devices, plan, nft=self.nft, ip=self.run), book, blocked

    def apply(self, state, policy, revision, effective, identities):
        with self.lock:
            listener, resolver, token = self._prepare_dns(self.enrolled.dns)
            previous = self.switcher
            replaced = False
            try:
                plan, switcher, book, blocked = self._prepare_policy(state, policy, effective, listener)
                if plan is not None:
                    self.nft.apply_compiled(plan, check_only=True)
                    if previous is not None:
                        previous.active = None
                    for route in blocked:
                        for family in (4, 6):
                            reserve(route, family, self.devices.values(), run=self.run)
                            self.run(route.select(family))
                    self.nft.apply_compiled(plan)
                    replaced = True
                if "clients" in state or self.applied_sources is not None and self.applied_sources.ssh_uids:
                    self.sources.publish(identities)
            except (OSError, ValueError, subprocess.SubprocessError):
                if listener is not None and listener is not self.dns_listener:
                    listener.close()
                if replaced and self.applied is not None:
                    self.nft.apply_compiled(previous.compiled if previous else empty_policy())
                # Сохранённые в памяти DNS-наборы не считаются загруженными после отката nft.
                if replaced and self.book is not None:
                    self.book.learned.clear()
                raise
            self.switcher, self.book = switcher, book
            self._use_dns(listener, resolver, token)
            self.revision, self.applied = revision, policy
            self.applied_sources, self.applied_geo = effective, self.enrolled.geo
            self.applied_enrollment = self.enrolled
            self.applied_enabled = state["enabled"]
            selected = set(state["priority"].replace(",", " ").split())
            for peer in self.enrolled.peers:
                self.run(("/usr/bin/systemctl", "--no-block", "start" if peer.id in selected else "stop", peer.unit),
                         check=False)

    def tick(self):
        enrolled = enrollment(self.store.config)
        if enrolled is not None and enrolled != self.enrolled:
            self.enrolled = enrolled
            self.devices = {peer.id: peer.device for peer in enrolled.peers}
        state, policy = self.store.desired(self.enrolled)
        revision = self.store.revision(state)
        error = None
        try:
            effective, identities = self.sources.evaluate(state, self.enrolled)
            if (self.revision != revision or self.applied != policy or effective != self.applied_sources
                    or self.enrolled != self.applied_enrollment):
                self.apply(state, policy, revision, effective, identities)
        except (OSError, ValueError, subprocess.SubprocessError):
            error = "apply_failed"
            _LOG.warning("Новые настройки не применены")
        if self.switcher is None:
            names = set(state["priority"].replace(",", " ").split())
            ready = {peer.id: self.probe(peer) for peer in self.enrolled.peers if peer.id in names}
            self._observe(self.revision, ready, None, error)
            return error is None
        if not self.applied.groups:
            self._observe(self.revision, {}, None, error)
            return error is None
        selected = set(self.applied.groups[0].peers)
        previous = self.applied_enrollment if self.applied_enrollment is not None else self.enrolled
        peers = tuple(peer for peer in previous.peers if peer.id in selected)
        with ThreadPoolExecutor(max_workers=min(len(peers), 8)) as workers:
            ready = dict(zip((peer.id for peer in peers), workers.map(self.probe, peers)))
        with self.lock:
            route = self.switcher.switch(ready)[0]
        active = next((peer.id for peer in peers if peer.device == route.device), None)
        self._observe(self.revision, ready, active, error)
        return error is None


def notify_ready():
    target = os.environ.get("NOTIFY_SOCKET")
    if target:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.connect("\0" + target[1:] if target.startswith("@") else target)
            notify.sendall(b"READY=1")


def main():
    if os.geteuid() != 0:
        raise SystemExit("Служба маршрутизации требует системных привилегий")
    store = RelayStore()
    cfg = enrollment(store.config) or local_enrollment()
    runtime = Runtime(store, cfg)
    notified = False
    while True:
        try:
            if runtime.tick():
                if not notified:
                    notify_ready()
                    notified = True
                # Правила сняты, DNS и удалённых выходов нет: не держим
                # фоновый процесс до следующей явной активации из панели.
                if not runtime.applied_enabled and not runtime.enrolled.peers and runtime.dns_listener is None:
                    return
        except (OSError, ValueError, subprocess.SubprocessError):
            # Фактическое состояние не выдаётся как новое успешное после ошибки.
            runtime._observe(runtime.revision, {}, None, "apply_failed")
            _LOG.warning("Политика выхода не подтверждена")
        time.sleep(5)


if __name__ == "__main__":
    main()
