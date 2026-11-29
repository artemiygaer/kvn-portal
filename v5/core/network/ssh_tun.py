"""Строго типизированная конфигурация отдельного OpenSSH TUN."""

import base64
import binascii
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import PurePosixPath
import re

SSH = "/usr/bin/ssh"
SSHD = "/usr/sbin/sshd"
STANDARD_PORT = 22
_LOGIN = re.compile(r"[a-z_][a-z0-9_-]{0,30}", re.ASCII)
_PATH = re.compile(r"(?:/[a-zA-Z0-9_.-]+)+", re.ASCII)
_KEY_HEADER = b"\0\0\0\x0bssh-ed25519\0\0\0\x20"


def _address(value: str) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Нужен IP-адрес без указания интерфейса")
    address = ip_address(value)
    if address.is_unspecified or address.is_multicast or address.is_link_local:
        raise ValueError("Недопустимый адрес SSH TUN")
    return str(address)


def _login(value: str) -> str:
    if not isinstance(value, str) or not _LOGIN.fullmatch(value) or value == "root":
        raise ValueError("Нужна отдельная непривилегированная учётная запись")
    return value


def validate_port(value: int) -> int:
    if type(value) is not int or not (value == STANDARD_PORT or 1024 <= value <= 65535):
        raise ValueError("Нужен стандартный TCP/22 или выделенный порт 1024–65535")
    return value


def _tun(value: int) -> int:
    if type(value) is not int or not 40 <= value <= 79:
        raise ValueError("Выберите номер интерфейса TUN от 40 до 79")
    return value


def _path(value: str) -> str:
    if (not isinstance(value, str) or not _PATH.fullmatch(value)
            or any(item in (".", "..") for item in value.split("/")) or len(value) > 240):
        raise ValueError("Некорректный абсолютный путь для OpenSSH TUN")
    return str(PurePosixPath(value))


def ed25519(value: str) -> str:
    """Принять только канонический открытый ключ, без опций и комментария."""
    if not isinstance(value, str) or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", value, re.ASCII):
        raise ValueError("Нужен открытый ключ SSH Ed25519 без комментария")
    encoded = value.split(" ")[1]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Некорректный открытый ключ SSH") from exc
    if len(raw) != len(_KEY_HEADER) + 32 or not raw.startswith(_KEY_HEADER):
        raise ValueError("Некорректный открытый ключ SSH Ed25519")
    return value


@dataclass(frozen=True, slots=True)
class TunnelClient:
    address: str
    port: int
    user: str
    local_tun: int
    remote_tun: int
    host_key: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "address", _address(self.address))
        validate_port(self.port)
        _login(self.user)
        _tun(self.local_tun)
        _tun(self.remote_tun)
        ed25519(self.host_key)

    def known_hosts(self) -> bytes:
        host = self.address if self.port == STANDARD_PORT else f"[{self.address}]:{self.port}"
        return f"{host} {self.host_key}\n".encode("ascii")

    def command(self, *, identity: str, known_hosts: str) -> tuple[str, ...]:
        """Не читать настройки пользователя, не переиспользовать чужой SSH-сеанс."""
        options = (
            "BatchMode=yes", "ExitOnForwardFailure=yes", "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null", f"UserKnownHostsFile={_path(known_hosts)}",
            "UpdateHostKeys=no", "HostKeyAlgorithms=ssh-ed25519", "PreferredAuthentications=publickey",
            "IdentitiesOnly=yes", "IdentityAgent=none", "ControlMaster=no", "Tunnel=point-to-point",
            "ConnectTimeout=8", "ServerAliveInterval=10", "ServerAliveCountMax=3", "Compression=no",
        )
        return (SSH, "-F", "/dev/null", "-N", "-T", "-l", self.user, "-p", str(self.port),
                "-i", _path(identity), "-w", f"{self.local_tun}:{self.remote_tun}",
                *(arg for setting in options for arg in ("-o", setting)), "--", self.address)


@dataclass(frozen=True, slots=True)
class TunnelGrant:
    source: str
    interface: int
    public_key: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "source", _address(self.source))
        _tun(self.interface)
        ed25519(self.public_key)


def authorized_keys(grants: tuple[TunnelGrant, ...]) -> bytes:
    if (not isinstance(grants, tuple) or not 1 <= len(grants) <= 40
            or any(not isinstance(grant, TunnelGrant) for grant in grants)
            or len({grant.interface for grant in grants}) != len(grants)
            or len({grant.public_key for grant in grants}) != len(grants)):
        raise ValueError("Нужны уникальные TUN и отдельный ключ на каждое подключение")
    return "".join(f'from="{g.source}",restrict,tunnel="{g.interface}" {g.public_key}\n'
                   for g in sorted(grants, key=lambda grant: grant.interface)).encode("ascii")


def server_config(*, address: str, port: int, user: str, host_key: str, keys_file: str, pid_file: str) -> bytes:
    """Конфиг отдельного listener. Никогда не включается в основной sshd_config."""
    lines = (
        f"Port {validate_port(port)}", f"ListenAddress {_address(address)}", f"AllowUsers {_login(user)}",
        f"HostKey {_path(host_key)}", f"AuthorizedKeysFile {_path(keys_file)}", f"PidFile {_path(pid_file)}",
        "HostKeyAlgorithms ssh-ed25519", "PubkeyAcceptedAlgorithms ssh-ed25519", "StrictModes yes",
        "PubkeyAuthentication yes", "AuthenticationMethods publickey", "PermitRootLogin no",
        "PasswordAuthentication no", "KbdInteractiveAuthentication no", "UsePAM yes",
        "PermitTunnel point-to-point", "MaxSessions 0", "PermitTTY no", "PermitUserRC no",
        "AllowTcpForwarding no", "AllowStreamLocalForwarding no", "AllowAgentForwarding no",
        "GatewayPorts no", "X11Forwarding no", "Compression no", "LoginGraceTime 15",
        "ClientAliveInterval 15", "ClientAliveCountMax 3",
    )
    return ("\n".join(lines) + "\n").encode("ascii")


def shared_listener_options(keys_file: str | tuple[str, ...]) -> dict[str, str]:
    """Явные ограничения выделенной учётки на уже работающем OpenSSH."""
    files = (keys_file,) if isinstance(keys_file, str) else keys_file
    if not isinstance(files, tuple) or not 1 <= len(files) <= 8:
        raise ValueError("Нужны файлы открытых ключей для SSH TUN")
    return {
        "AuthenticationMethods": "publickey",
        "AuthorizedKeysFile": " ".join(_path(path) for path in files),
        "AuthorizedKeysCommand": "none",
        "TrustedUserCAKeys": "none",
        "PubkeyAuthentication": "yes",
        "PubkeyAcceptedAlgorithms": "ssh-ed25519",
        "PasswordAuthentication": "no",
        "KbdInteractiveAuthentication": "no",
        "PermitTunnel": "point-to-point",
        "MaxSessions": "0",
        "PermitTTY": "no",
        "PermitUserRC": "no",
        "AllowTcpForwarding": "no",
        "AllowStreamLocalForwarding": "no",
        "AllowAgentForwarding": "no",
        "X11Forwarding": "no",
        "GatewayPorts": "no",
    }


def shared_listener_config(*, addresses: tuple[str, ...], user: str, keys_file: str | tuple[str, ...]) -> bytes:
    """Drop-in не меняет глобальные порты, ключи хоста или вход администратора."""
    if not isinstance(addresses, tuple) or not 1 <= len(addresses) <= 8:
        raise ValueError("Нужен список локальных IP для SSH TUN")
    normalized = ",".join(sorted({_address(address) for address in addresses}))
    options = shared_listener_options(keys_file)
    lines = [f"Match User {_login(user)} LocalAddress {normalized} LocalPort {STANDARD_PORT}",
             *(f"    {key} {value}" for key, value in options.items()), "Match all"]
    return ("\n".join(lines) + "\n").encode("ascii")


def client_unit(client: TunnelClient, *, identity: str, known_hosts: str, local_user: str) -> bytes:
    """Отдельная служба на туннель; активация и создание TUN остаются явными."""
    if not isinstance(client, TunnelClient):
        raise ValueError("Некорректная конфигурация клиента SSH TUN")
    command = " ".join(client.command(identity=identity, known_hosts=known_hosts))
    lines = (
        "[Unit]", "Description=Portal SSH TUN (outbound)", "After=network-online.target",
        "Wants=network-online.target", "StartLimitIntervalSec=0", "", "[Service]",
        "Type=exec", f"User={_login(local_user)}", f"ExecStart={command}", "Restart=always", "RestartSec=5s",
        "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "UMask=0077",
        "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "DevicePolicy=closed", "DeviceAllow=/dev/net/tun rw", "", "[Install]", "WantedBy=multi-user.target",
    )
    return ("\n".join(lines) + "\n").encode("ascii")
