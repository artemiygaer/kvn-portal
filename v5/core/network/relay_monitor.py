"""Состояние зарегистрированных TUN: ожидание событий без опроса на чистой установке."""

import ctypes
import errno
import json
import logging
import os
from pathlib import Path
import select
import struct
import time

from v5.core.private_files import read_private

from .relay_control import RelayStore
from .relay_history import Reading, Sessions
from .relay_pair_jobs import PAIR_ROOT
from .relay_pair_setup import USER
from .relay_pairing import NONCE, ipv4
from .relay_shared_listener import SharedListener
from .ssh_tun import validate_port

_LOG = logging.getLogger(__name__)
_EVENT = struct.Struct("iIII")
_MASK = 0x0080 | 0x0100 | 0x0200 | 0x0400 | 0x0800  # MOVED_TO, CREATE, DELETE, DELETE_SELF, MOVE_SELF
_OVERRUN = 0x4000
INTERVAL = 5


def _saved_pairs(root):
    try:
        return json.loads(read_private(root / "pairs.json", 32768))
    except FileNotFoundError:
        return {"drafts": {}, "accepted": {}}


def _endpoint(address, port):
    return {"address": ipv4(address), "port": validate_port(port)}


def _listener(identity, directory):
    path = directory / "private" / ("in-" + identity[:12]) / "sshd.conf"
    try:
        raw = read_private(path, 8192).decode("ascii").splitlines()
    except FileNotFoundError:
        return {}
    settings = dict(line.split(None, 1) for line in raw
                    if line.startswith(("Port ", "ListenAddress ")))
    return _endpoint(settings["ListenAddress"], int(settings["Port"]))


def inventory(store, pair_root, relay_dir, shared):
    control, pairs = store.status(), _saved_pairs(pair_root)
    observed = control.get("observed", {})
    gates = observed.get("ready", {})
    current = bool(observed.get("revision") and observed["revision"] == control.get("revision") and not observed["error"])
    selected = set(control.get("settings", {}).get("priority", "").replace(",", " ").split())
    entries = {}
    for peer in control.get("peers", ()):
        name, device = peer["id"], peer["interface"]
        row = pairs["drafts"].get(name, {})
        endpoint = _endpoint(row["offer"]["to"], row["offer"]["port"]) if row.get("connected") is True else {}
        meta = {"role": "out", "device": device, "active": observed.get("active") == name,
                "armed": observed.get("armed") is True, **endpoint}
        entries["out:" + name] = (meta, gates.get(name), current and name not in selected)
    if pairs["accepted"]:
        try:
            grants = {row.id: row for row in shared.grants(USER)}
        except FileNotFoundError:
            grants = {}
        for identity, answer in pairs["accepted"].items():
            if not NONCE.fullmatch(identity) or type(answer["tun"]) is not int or not 40 <= answer["tun"] <= 79:
                raise ValueError("Повреждена запись входящего туннеля")
            endpoint = _endpoint(grants[identity].address, 22) if identity in grants else _listener(identity, relay_dir)
            # Удалённый вручную вход не превращается в «здоровый» на переиспользованном TUN.
            if endpoint:
                meta = {"role": "in", "device": f'tun{answer["tun"]}', "active": False, **endpoint}
                entries["in:" + identity] = (meta, True, False)
    return entries


def link(root, device):
    path = root / device

    def number(name):
        return int((path / name).read_text(encoding="ascii"))

    try:
        index = number("ifindex")
        generation = number("carrier_down_count")
        try:
            carrier = number("carrier") == 1
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
            carrier = False
        rx, tx = number("statistics/rx_bytes"), number("statistics/tx_bytes")
        if index != number("ifindex") or generation != number("carrier_down_count"):
            return None, None
        return carrier, Reading(str(index), generation, rx, tx)
    except FileNotFoundError:
        return False, None
    except (OSError, ValueError):
        return None, None


class DirectoryEvents:
    """inotify работает и при отсутствии каталога relay: сначала следим за его созданием."""

    def __init__(self):
        self.api = ctypes.CDLL(None, use_errno=True)
        self.fd = self.api.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        self.watches = {}

    def watch(self, directories):
        for path, names in directories:
            descriptor = self.api.inotify_add_watch(self.fd, os.fsencode(path), _MASK)
            if descriptor >= 0:
                self.watches[descriptor] = names

    def wait(self, timeout=None):
        deadline = time.monotonic() + timeout if timeout is not None else None
        while True:
            left = None if deadline is None else max(0, deadline - time.monotonic())
            if not select.select([self.fd], [], [], left)[0]:
                return
            raw, offset = os.read(self.fd, 65536), 0
            while offset < len(raw):
                desc, flags, _, size = _EVENT.unpack_from(raw, offset)
                offset += _EVENT.size
                name = raw[offset:offset + size].partition(b"\0")[0]
                offset += size
                if flags & _OVERRUN or desc in self.watches and (not name or name in self.watches[desc]):
                    return

    def close(self):
        os.close(self.fd)


class RelayMonitor:
    def __init__(self, *, store=None, pair_root=PAIR_ROOT, relay_dir=Path("/var/lib/portal-relay"),
                 net=Path("/sys/class/net"), shared=None, boot_id=None, read_link=link, clock=time.time):
        self.store = store if store is not None else RelayStore()
        self.pair_root, self.relay_dir, self.net = pair_root, relay_dir, net
        self.shared = shared if shared is not None else SharedListener(relay_dir, command=None)
        self.boot_id = boot_id
        self.read_link, self.clock = read_link, clock
        self.sessions = None

    def sample(self):
        entries = inventory(self.store, self.pair_root, self.relay_dir, self.shared)
        if self.sessions is None:
            boot_id = self.boot_id or Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            self.sessions = Sessions(self.pair_root / "telemetry.json", boot_id=boot_id, clock=self.clock)
        values = {}
        for ident, (meta, health, disabled) in entries.items():
            carrier, reading = self.read_link(self.net, meta["device"])
            if disabled:
                state, reason = "disabled", "disabled"
            elif carrier is False:
                state, reason = "transport", "transport"
            elif carrier is None or health is None:
                state, reason = "unmeasured", None
            elif not health:
                state, reason = "probe", "probe"
            else:
                state, reason = "ready", None
            values[ident] = meta, state, reading, reason
        self.sessions.sample(values)
        return bool(entries)

    def view(self, *, match, hours):
        sessions = self.sessions
        return (sessions.view(match=match, hours=hours) if sessions is not None
                else {"checked": None, "rows": [], "options": [], "history": [], "truncated": False})

    def run(self):
        events = DirectoryEvents()
        config = self.store.config
        paths = ((self.pair_root, {b"pairs.json"}), (config.parent, {os.fsencode(config.name)}),
                 (config.parent.parent, {os.fsencode(config.parent.name)}))
        try:
            while True:
                events.watch(paths)
                try:
                    active = self.sample()
                except (OSError, ValueError, KeyError, TypeError):
                    _LOG.warning("Не удалось снять состояние SSH TUN")
                    active = self.sessions is not None and bool(self.sessions.report[1])
                timeout = self.sessions.expiry_timeout() if self.sessions is not None else None
                events.wait(INTERVAL if active else timeout)
        finally:
            events.close()
