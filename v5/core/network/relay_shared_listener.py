"""Узкая транзакция для OpenSSH на занятом TCP/22."""

from dataclasses import dataclass
import logging
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory
import time

from v5.core.private_files import write_private

from .relay_pairing import NONCE, ipv4
from .ssh_tun import SSHD, ed25519, shared_listener_config, shared_listener_options

SYSTEMCTL = "/usr/bin/systemctl"
DROP_IN = "90-portal-relay-tun.conf"
HOST_KEY = Path("/etc/ssh/ssh_host_ed25519_key")
_LIMIT = 65536
_INCLUDE = re.compile(rb"^[ \t]*Include[ \t]+/etc/ssh/sshd_config\.d/\*\.conf[ \t]*(?:#[^\r\n]*)?$", re.M | re.I)
_FILENAME = re.compile(r"[a-zA-Z0-9_.-]+\.conf", re.ASCII)
_MARKER = "# portal-tun/1 "
_ADMIN_PROBES = ("root", "admin", "nobody")
_LOG = logging.getLogger(__name__)


class ListenerError(ValueError):
    """Причина отказа с фиксированным кодом для мастера."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class GrantRef:
    id: str
    address: str
    source: str

    def __post_init__(self):
        if not isinstance(self.id, str) or not NONCE.fullmatch(self.id):
            raise ValueError("Некорректный идентификатор входа SSH TUN")
        object.__setattr__(self, "address", ipv4(self.address))
        object.__setattr__(self, "source", ipv4(self.source))

    @property
    def name(self):
        return "in-" + self.id[:12]


def _read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ListenerError("shared_configuration")
        raw = handle.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ListenerError("shared_configuration")
    return raw


def _directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ListenerError("shared_configuration")


def _config(path, data):
    """Атомарно менять один уже проверенный файл; staging не совпадает с *.conf."""
    if not data:
        path.unlink()
    else:
        temporary = None
        try:
            with NamedTemporaryFile(dir=path.parent, prefix=".portal-tun-", delete=False) as handle:
                temporary = Path(handle.name)
                os.fchmod(handle.fileno(), 0o644)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class SharedListener:
    def __init__(self, base, *, command, main=Path("/etc/ssh/sshd_config")):
        self.base, self.run, self.main = base, command, main
        self.snippets = main.parent / "sshd_config.d"
        self.path = self.snippets / DROP_IN

    def keys_path(self, row):
        return self.base / (row.name + ".authorized_keys")

    def grants(self, user):
        return self._installed(user)[1]

    def _render(self, rows, user):
        if not rows:
            return b""
        if len(rows) > 8 or len({row.name for row in rows}) != len(rows):
            raise ListenerError("shared_configuration")
        groups = {}
        comments = []
        for row in sorted(rows, key=lambda x: x.id):
            groups.setdefault(row.address, []).append(str(self.keys_path(row)))
            comments.append(f"{_MARKER}{row.id} {row.address} {row.source}\n")
        return ("".join(comments).encode("ascii") + b"".join(
            shared_listener_config(addresses=(address,), user=user, keys_file=tuple(paths))
            for address, paths in sorted(groups.items())))

    def _installed(self, user):
        _directory(self.main.parent)
        _directory(self.snippets)
        try:
            raw = _read(self.path)
        except FileNotFoundError:
            return b"", ()
        try:
            rows = tuple(GrantRef(*line[len(_MARKER):].split()) for line in raw.decode("ascii").splitlines()
                         if line.startswith(_MARKER))
            if not rows or raw != self._render(rows, user):
                raise ValueError
        except (ValueError, TypeError):
            raise ListenerError("shared_configuration") from None
        return raw, rows

    def _effective(self, user, row, path):
        args = (SSHD, "-T", "-f", str(path), "-C",
                f"user={user},host={row.source},addr={row.source},laddr={row.address},lport=22")
        return self.run(*args, timeout=15).stdout.decode("ascii").splitlines()

    def _local_socket(self, row):
        pid = int(self.run(SYSTEMCTL, "show", "ssh.service", "-p", "MainPID", "--value", timeout=8).stdout)
        if not 1 < pid < 2**31:
            raise ValueError
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            title = handle.read(4096).split(b"\0", 1)[0]
        if not title.startswith(b"sshd: /usr/sbin/sshd -D [listener]"):
            raise ValueError
        listing = self.run("/usr/bin/ss", "-H", "-4", "-ltnp", "sport = :22", timeout=8).stdout.decode("ascii")
        sockets = [line for line in listing.splitlines()
                   if len(line.split()) >= 5 and line.split()[3] in (f"{row.address}:22", "0.0.0.0:22", "*:22")]
        if not sockets:
            raise ValueError
        # Служба не получает CAP_SYS_PTRACE. Если владелец виден, он должен
        # совпасть; без сведений о PID дополнительно проверяется ключ живого SSH.
        owners = [line for line in sockets if "users:" in line]
        if owners and not any(f"pid={pid}," in line for line in owners):
            raise ValueError

    def _endpoint(self, row, known):
        self._local_socket(row)
        scanned = self.run("/usr/bin/ssh-keyscan", "-T", "6", "-t", "ed25519", row.address,
                           timeout=10).stdout.decode("ascii")
        keys = {" ".join(line.split()[1:3]) for line in scanned.splitlines() if line and not line.startswith("#")}
        if keys != {known}:
            raise ValueError

    def _public(self, row, user):
        try:
            if f"hostkey {HOST_KEY}" not in self._effective(user, row, self.main):
                raise ValueError
            announced = self.run("/usr/bin/ssh-keygen", "-y", "-f", str(HOST_KEY), timeout=6).stdout.decode("ascii")
            known = ed25519(" ".join(announced.split()[:2]))
            self._endpoint(row, known)
            return known
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ListenerError("shared_configuration") from None

    def preflight(self, row, user):
        try:
            _, rows = self._installed(user)
            if row.id in {item.id for item in rows} and row not in rows:
                raise ListenerError("shared_configuration")
            known = self._public(row, user)
            if row not in rows:
                updated = (*rows, row)
                self._preview(row, user, self._render(updated, user), updated)
            return known
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ListenerError("shared_configuration") from None

    def _staged(self, candidate, scratch):
        raw = _read(self.main)
        matches = tuple(_INCLUDE.finditer(raw))
        if len(matches) != 1 or re.search(rb"^[ \t]*(?:Include|Match)\b", raw[:matches[0].start()], re.M | re.I):
            raise ListenerError("shared_configuration")
        paths = {item.name: str(item) for item in self.snippets.glob("*.conf") if item != self.path}
        if len(paths) > 32 or any(not _FILENAME.fullmatch(name) for name in paths):
            raise ListenerError("shared_configuration")
        for item in paths.values():
            _read(Path(item))
        if candidate:
            staged = scratch / DROP_IN
            staged.write_bytes(candidate)
            paths[DROP_IN] = str(staged)
        insertion = ("\n".join("Include " + paths[name] for name in sorted(paths))).encode("ascii")
        return raw[:matches[0].start()] + insertion + raw[matches[0].end():]

    def _verify(self, path, user, row, rows, expected):
        self.run(SSHD, "-t", "-f", str(path), timeout=15)
        if any(self._effective(admin, row, path) != settings for admin, settings in expected.items()):
            raise ListenerError("shared_configuration")
        for address in {item.address for item in rows}:
            granted = sorted((item for item in rows if item.address == address), key=lambda x: x.id)
            wanted = shared_listener_options(tuple(str(self.keys_path(item)) for item in granted))
            for grant in granted:
                settings = self._effective(user, grant, path)
                effective = dict(line.split(" ", 1) for line in settings if " " in line)
                if (any(effective.get(key.lower()) != value for key, value in wanted.items())
                        or any(line.startswith(("allowusers ", "denyusers ", "allowgroups ", "denygroups "))
                               for line in settings)):
                    raise ListenerError("shared_configuration")

    def _preview(self, row, user, replacement, rows):
        expected = {admin: self._effective(admin, row, self.main) for admin in _ADMIN_PROBES}
        with TemporaryDirectory(prefix=".portal-validate-ssh-") as tmp:
            scratch = Path(tmp)
            prospective = scratch / "sshd_config"
            prospective.write_bytes(self._staged(replacement, scratch))
            self._verify(prospective, user, row, rows, expected)
        return expected

    def _wait_endpoint(self, row, known):
        until = time.monotonic() + 28
        while True:
            try:
                self._endpoint(row, known)
                return
            except (OSError, ValueError, subprocess.SubprocessError):
                if time.monotonic() >= until:
                    raise ListenerError("shared_reload") from None
                time.sleep(0.6)

    def _change(self, row, user, old, replacement, rows, known):
        expected = self._preview(row, user, replacement, rows)
        write_private(self.base / "private" / "shared-listener.backup", old)
        if self._installed(user)[0] != old:
            raise ListenerError("shared_configuration")
        reload_attempted = False
        try:
            _config(self.path, replacement)
            self._verify(self.main, user, row, rows, expected)
            reload_attempted = True
            self.run(SYSTEMCTL, "reload", "ssh.service", timeout=23)
            self._wait_endpoint(row, known)
            return known
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            _LOG.warning("Изменение общего SSH не подтверждено: %s", type(exc).__name__)
            try:
                try:
                    actual = _read(self.path)
                except FileNotFoundError:
                    actual = b""
                if actual != old:
                    _config(self.path, old)
                self.run(SSHD, "-t", "-f", str(self.main), timeout=15)
                if reload_attempted:
                    self.run(SYSTEMCTL, "reload", "ssh.service", timeout=23)
                    self._wait_endpoint(row, known)
            except (OSError, ValueError, subprocess.SubprocessError):
                raise ListenerError("shared_rollback") from None
            raise ListenerError("shared_reload") from None

    def add(self, row, user):
        old, rows = self._installed(user)
        if row in rows:
            return self._public(row, user)
        if row.id in {item.id for item in rows}:
            raise ListenerError("shared_configuration")
        known = self._public(row, user)
        if not _read(self.keys_path(row)):
            raise ListenerError("shared_configuration")
        updated = (*rows, row)
        return self._change(row, user, old, self._render(updated, user), updated, known)

    def remove(self, ident, user):
        old, rows = self._installed(user)
        row = next((item for item in rows if item.id == ident), None)
        if row is not None:
            known = self._public(row, user)
            updated = tuple(item for item in rows if item != row)
            self._change(row, user, old, self._render(updated, user), updated, known)
        return row
