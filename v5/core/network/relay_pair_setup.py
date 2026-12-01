"""Применение проверенного приглашения к локальным, выделенным службам SSH TUN."""

import errno
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess

from v5.core.private_files import read_private, write_private

from .relay_control import ENROLLMENT, enrollment, enrollment_lock
from .relay_pairing import ipv4
from .relay_shared_listener import GrantRef, ListenerError, SharedListener
from .ssh_tun import SSHD, STANDARD_PORT, TunnelClient, TunnelGrant, authorized_keys, client_unit, ed25519, server_config

USER = "portal-relay"
SYSTEMCTL = "/usr/bin/systemctl"
UPLINK = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", re.ASCII)
PRIVATE4 = "0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/3"


def run(*argv, check=True, timeout=24):
    return subprocess.run(argv, check=check, timeout=timeout, stdin=subprocess.DEVNULL, capture_output=True,
                          env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})


def owned_dir(path: Path, mode: int):
    path.mkdir(mode=mode, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != mode:
        raise ValueError("Недопустимые права каталога службы")


def install_file(path, data, mode=0o644):
    """Не заменять чужой файл или символическую ссылку даже при повторе."""
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, mode)
    except FileExistsError:
        with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != mode
                    or handle.read(len(data) + 1) != data):
                raise ValueError("Имя системного файла уже занято") from None
        return
    with os.fdopen(descriptor, "wb") as handle:
        os.fchmod(handle.fileno(), mode)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def make_key(path: Path, command=run):
    if not path.exists():
        command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(path))
    # Публичный ключ вычисляем из того ключа, который действительно будет использован.
    result = command("/usr/bin/ssh-keygen", "-y", "-f", str(path))
    return ed25519(" ".join(result.stdout.decode("ascii").split()[:2]))


def net_units(name, tun, local, private, rules):
    """Служба интерфейса загружает фильтр прежде, чем запускается отдельный SSH."""
    marker = "relay_" + str(tun)
    unit = f"portal-relay-net-{name}.service"
    setup = ("[Unit]\nDescription=Интерфейс SSH TUN портала\nAfter=network-online.target\n"
             "[Service]\nType=oneshot\nRemainAfterExit=yes\nUMask=0077\n"
             f"ExecStart=/usr/sbin/ip tuntap add dev tun{tun} mode tun user {USER}\n"
             f"ExecStart=/usr/sbin/ip address add {local}/30 dev tun{tun}\n"
             f"ExecStart=/usr/sbin/nft -f {private}/{rules}\n"
             f"ExecStart=/usr/sbin/ip link set dev tun{tun} up\n"
             f"ExecStop=/usr/sbin/ip link del dev tun{tun}\n"
             f"ExecStop=/usr/sbin/nft delete table inet {marker}\n")
    dep = f"Requires={unit}\nAfter={unit}\nBindsTo={unit}\n"
    return unit, setup.encode("utf-8"), dep


def firewall(tun, other, local, *, uplink=None):
    if type(tun) is not int or not 40 <= tun <= 79 or ipv4(other) == ipv4(local):
        raise ValueError("Неверный интерфейс туннеля")
    table = f"inet relay_{tun}"
    dev = f'"tun{tun}"'
    result = [f"create table {table}",
              f"add chain {table} input {{ type filter hook input priority -5; policy accept; }}",
              f"add chain {table} forward {{ type filter hook forward priority -5; policy accept; }}",
              f"add rule {table} input iifname {dev} ip saddr {other} ip daddr {local} icmp type echo-request accept",
              f"add rule {table} input iifname {dev} ct state established,related accept",
              f"add rule {table} input iifname {dev} drop"]
    if uplink:
        if not isinstance(uplink, str) or not UPLINK.fullmatch(uplink) or uplink.startswith("tun") or uplink == "lo":
            raise ValueError("Недопустимый внешний интерфейс")
        result.extend((f"add rule {table} forward ip saddr {other} iifname != {dev} counter drop",
                       f"add rule {table} forward iifname {dev} ip daddr {{ {PRIVATE4} }} counter drop",
                       f'add rule {table} forward iifname {dev} ip saddr {other} oifname "{uplink}" counter accept',
                       f"add chain {table} nat {{ type nat hook postrouting priority srcnat; policy accept; }}",
                       # В postrouting нет входящего интерфейса; источник уже проверен в forward.
                       f'add rule {table} nat oifname "{uplink}" ip saddr {other} counter masquerade',
                       f"add rule {table} forward oifname {dev} ct state established,related counter accept",
                       f"add rule {table} forward oifname {dev} counter drop"))
    else:
        result.extend((f"add rule {table} forward iifname {dev} ct state established,related counter accept",
                       f"add rule {table} forward oifname {dev} meta nfproto ipv6 drop"))
    result.append(f"add rule {table} forward iifname {dev} counter drop")
    return ("\n".join(result) + "\n").encode("ascii")


class LocalSetup:
    def __init__(self, *, command=run, base=Path("/var/lib/portal-relay"), unit_dir=Path("/etc/systemd/system"),
                 config=ENROLLMENT, shared_listener=None):
        self.run, self.base, self.unit_dir, self.config = command, base, unit_dir, config
        self.shared = shared_listener if shared_listener is not None else SharedListener(base, command=command)

    def account(self):
        owned_dir(self.base, 0o755)
        state = self.base / "private"
        owned_dir(state, 0o700)
        marker = state / "account"
        try:
            entry = pwd.getpwnam(USER)
        except KeyError:
            self.run("/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
                     "--shell", "/usr/sbin/nologin", USER)
            entry = pwd.getpwnam(USER)
            write_private(marker, f"{entry.pw_uid}:{entry.pw_gid}\n".encode(), replace=False)
        if (entry.pw_uid == 0 or entry.pw_gid == 0 or entry.pw_dir != "/nonexistent" or entry.pw_shell != "/usr/sbin/nologin"
                or read_private(marker, 80) != f"{entry.pw_uid}:{entry.pw_gid}\n".encode()):
            raise ValueError("Имя системной учётной записи уже занято")
        return entry, state

    def tun(self, network):
        links = json.loads(self.run("/usr/sbin/ip", "-j", "link", "show").stdout)
        used = {item["ifname"] for item in links}
        for file in self.unit_dir.glob("portal-relay-net-*.service"):
            match = re.search(rb"ip tuntap add dev (tun[4-7][0-9]) ", file.read_bytes())
            if match:
                used.add(match[1].decode("ascii"))
        routes = json.loads(self.run("/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all").stdout)
        prefix = IPv4Network(network)
        if any(prefix.overlaps(IPv4Network(row["dst"], strict=False)) for row in routes if row.get("dst", "default") != "default"):
            raise ValueError("Сеть TUN пересекается с существующей")
        value = next((index for index in range(40, 80) if f"tun{index}" not in used), None)
        if value is None:
            raise ValueError("Нет свободных интерфейсов TUN")
        return value

    def preflight(self):
        if not all(Path(path).is_file() for path in (SSHD, "/usr/bin/ssh", "/usr/bin/ping", "/usr/sbin/nft", "/usr/sbin/ip")):
            raise ValueError("Требуются openssh-server, iproute2, iputils-ping и nftables")

    def provision_network(self, name, tun, local, other, private, *, uplink=None, persistent=False):
        rules = "filter.nft"
        install_file(private / rules, firewall(tun, other, local, uplink=uplink), 0o600)
        self.run("/usr/sbin/nft", "-c", "-f", str(private / rules))
        unit, content, deps = net_units(name, tun, local, private, rules)
        if persistent:
            content += b"\n[Install]\nWantedBy=multi-user.target\n"
        install_file(self.unit_dir / unit, content)
        return deps

    def receive(self, offer, *, listen, forward, shared_ssh=False):
        self.preflight()
        name = "in-" + offer["id"][:12]
        address = ipv4(listen or offer["to"])
        if shared_ssh:
            if offer["port"] != STANDARD_PORT:
                raise ListenerError("shared_configuration")
            row = GrantRef(offer["id"], address, offer["from"])
            self.shared.preflight(row, USER)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                try:
                    listener.bind((address, offer["port"]))
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        raise ListenerError("port_busy") from None
                    raise
        routes = json.loads(self.run("/usr/sbin/ip", "-j", "-4", "route", "show", "default").stdout)
        unique = {row.get("dev") for row in routes}
        if len(unique) != 1:
            raise ValueError("Нужен один основной IPv4-шлюз для выхода")
        uplink = unique.pop()
        if not isinstance(uplink, str) or not UPLINK.fullmatch(uplink) or uplink.startswith("tun") or uplink == "lo":
            raise ValueError("Не определён внешний интерфейс")
        self.account()
        tun = self.tun(offer["network"])
        other, local = map(str, IPv4Network(offer["network"]).hosts())
        private = self.base / "private" / name
        owned_dir(private, 0o700)
        if shared_ssh:
            public = self._receive_shared(row, offer["key"], tun, local, other, private, uplink)
        else:
            public = self._receive_dedicated(offer, address, name, tun, local, other, private, uplink)
        if forward and Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "0":
            try:
                self.run(SYSTEMCTL, "enable", "--now", "kvn-v5-forwarding.service", timeout=22)
            except (OSError, ValueError, subprocess.SubprocessError):
                if shared_ssh:
                    self.withdraw_shared(row.id)
                raise
        return public, tun

    def _receive_shared(self, row, remote_key, tun, local, other, private, uplink):
        unit = f"portal-relay-net-{row.name}.service"
        keys = self.shared.keys_path(row)
        unit_path = self.unit_dir / unit
        if os.path.lexists(keys) or os.path.lexists(unit_path):
            raise ListenerError("shared_configuration")
        install_file(keys, authorized_keys((TunnelGrant(row.source, tun, remote_key),)))
        try:
            self.provision_network(row.name, tun, local, other, private, uplink=uplink, persistent=True)
            self.run(SYSTEMCTL, "daemon-reload")
            self.run(SYSTEMCTL, "enable", "--now", unit, timeout=38)
            return self.shared.add(row, USER)
        except (OSError, ValueError, subprocess.SubprocessError):
            self.run(SYSTEMCTL, "disable", "--now", unit, check=False, timeout=22)
            unit_path.unlink(missing_ok=True)
            keys.unlink(missing_ok=True)
            self.run(SYSTEMCTL, "daemon-reload", check=False)
            raise

    def _receive_dedicated(self, offer, address, name, tun, local, other, private, uplink):
        host = private / "host"
        public = make_key(host, self.run)
        keys = self.base / (name + ".authorized_keys")
        install_file(keys, authorized_keys((TunnelGrant(offer["from"], tun, offer["key"]),)))
        conf = private / "sshd.conf"
        install_file(conf, server_config(address=address, port=offer["port"], user=USER, host_key=str(host),
                                        keys_file=str(keys), pid_file=f"/run/portal-relay-{name}.pid"), 0o600)
        self.run(SSHD, "-t", "-f", str(conf))
        deps = self.provision_network(name, tun, local, other, private, uplink=uplink)
        unit = f"portal-relay-{name}.service"
        install_file(self.unit_dir / unit, (f"[Unit]\nDescription=Входящий SSH TUN портала\n{deps}"
            f"[Service]\nType=exec\nExecStart={SSHD} -D -e -f {conf}\nRestart=on-failure\nRestartSec=5s\n"
            "[Install]\nWantedBy=multi-user.target\n").encode("utf-8"))
        self.run(SYSTEMCTL, "daemon-reload")
        self.run(SYSTEMCTL, "enable", "--now", unit, timeout=38)
        return public

    def withdraw_shared(self, ident):
        row = self.shared.remove(ident, USER)
        if row is None:
            return False
        unit = f"portal-relay-net-{row.name}.service"
        self.run(SYSTEMCTL, "disable", "--now", unit, timeout=22)
        (self.unit_dir / unit).unlink()
        self.shared.keys_path(row).unlink(missing_ok=True)
        self.run(SYSTEMCTL, "daemon-reload")
        return True

    def connect(self, peer_id, offer, reply, identity, scope):
        with enrollment_lock(self.config):
            return self._connect(peer_id, offer, reply, identity, scope)

    def _connect(self, peer_id, offer, reply, identity, scope):
        self.preflight()
        account, state = self.account()
        current = enrollment(self.config)
        if current is not None and any(peer.id == peer_id for peer in current.peers):
            raise ValueError("Имя выхода уже занято")
        raw = (json.loads(read_private(self.config, 16384)) if current else
               {"peers": [], "scope": {"interfaces": [], "uids": []}, "dns": None, "geo": {}})
        if len(raw["peers"]) >= 8:
            raise ValueError("Лимит выходов исчерпан")
        if scope:
            selected = scope.split(",")
            previous = raw["scope"]["interfaces"]
            if (any(item not in ("wg0", "awg0") for item in selected) or len(set(selected)) != len(selected)
                    or previous and set(previous) != set(selected)):
                raise ValueError("Сфера действующей политики не изменяется мастером")
            raw["scope"]["interfaces"] = selected
        tun = self.tun(offer["network"])
        local, other = map(str, IPv4Network(offer["network"]).hosts())
        name = "out-" + offer["id"][:12]
        private = state / name
        owned_dir(private, 0o700)
        client_key = self.base / (name + ".key")
        install_file(client_key, read_private(identity, 8192), 0o600)
        os.chown(client_key, account.pw_uid, account.pw_gid)
        client = TunnelClient(offer["to"], offer["port"], USER, tun, reply["tun"], reply["key"])
        hosts = self.base / (name + ".hosts")
        install_file(hosts, client.known_hosts())
        deps = self.provision_network(name, tun, local, other, private)
        content = client_unit(client, identity=str(client_key), known_hosts=str(hosts), local_user=USER)
        unit = f"portal-relay-{peer_id}.service"
        install_file(self.unit_dir / unit, content.replace(b"[Unit]\n", b"[Unit]\n" + deps.encode("ascii"), 1))
        self.run(SYSTEMCTL, "daemon-reload")
        self.run(SYSTEMCTL, "start", unit, timeout=36)
        raw["peers"].append({"id": peer_id, "device": f"tun{tun}", "probe": other, "port": 0})
        owned_dir(self.config.parent, 0o700)
        write_private(self.config, json.dumps(raw, ensure_ascii=True).encode("ascii"))
        try:
            sample = Path(__file__).with_name("portal-relay-policy.service.conf").read_bytes()
            install_file(self.unit_dir / "portal-relay-policy.service", sample)
            self.run(SYSTEMCTL, "daemon-reload")
            self.run(SYSTEMCTL, "--no-block", "enable", "--now", "portal-relay-policy.service")
        except (OSError, ValueError, subprocess.SubprocessError):
            return {"id": peer_id, "interface": f"tun{tun}", "policy": False}
        return {"id": peer_id, "interface": f"tun{tun}", "policy": True}
