"""Транзакция PAM для доказуемо штатного OpenSSH и только выбранных имён."""

from contextlib import contextmanager
from hashlib import md5
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import NamedTemporaryFile

from .relay_ssh_scope import LOGIN, MAX_SELECTED

PAM = Path("/etc/pam.d/sshd")
COMMON = tuple(PAM.parent / f"common-{group}" for group in ("auth", "account", "session"))
HELPER = "/usr/local/lib/kvn-v5/v5/core/network/relay_ssh_scope.py"
_BEGIN = b"# BEGIN portal-ssh-client-routing\n"
_END = b"# END portal-ssh-client-routing\n"
_INCLUDE = b"@include common-session\n"


def block(names, *, helper=HELPER):
    unique = tuple(sorted(set(names)))
    if not unique:
        return b""
    if (len(unique) > 2 * MAX_SELECTED or not all(LOGIN.fullmatch(name) and name not in ("root", "admin")
                                                   for name in unique)):
        raise ValueError("Недопустимый список SSH для PAM")
    checked = ":".join(unique).encode("ascii")
    return (_BEGIN + b"session [success=1 default=ignore] pam_succeed_if.so quiet user notin " + checked
            + b"\nsession requisite pam_exec.so quiet type=open_session /usr/bin/python3 -I -B "
            + helper.encode("ascii") + b" " + checked + b"\n" + _END)


def transform(content, names, expected, *, helper=HELPER):
    if _BEGIN in content or _END in content:
        prefix, _, rest = content.partition(_BEGIN)
        old, sep, suffix = rest.partition(_END)
        configured = old.rstrip(b"\n").rsplit(b" ", 1)[-1].decode("ascii").split(":")
        if not sep or _BEGIN + old + _END != block(configured, helper=helper):
            raise ValueError("Портал не заменяет изменённый PAM-блок")
        content = prefix + suffix
    if md5(content, usedforsecurity=False).hexdigest() != expected or content.count(_INCLUDE) != 1:
        raise ValueError("PAM-файл OpenSSH отличается от штатного Debian")
    return content.replace(_INCLUDE, _INCLUDE + block(names, helper=helper), 1)


def _read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        content = stream.read(16385)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or not 1 <= len(content) <= 16384:
        raise ValueError("Недопустимый PAM-файл")
    return content, stat.S_IMODE(info.st_mode)


def _current_hash():
    result = subprocess.run(("/usr/bin/dpkg-query", "--showformat=${Conffiles}", "--show", "openssh-server"),
                            check=True, capture_output=True, timeout=5, stdin=subprocess.DEVNULL)
    matches = re.findall(rb"^ /etc/pam\.d/sshd ([0-9a-f]{32})$", result.stdout, re.M | re.ASCII)
    if len(matches) != 1:
        raise ValueError("Не удалось подтвердить штатный PAM OpenSSH")
    return matches[0].decode("ascii")


def _write(path, content, mode):
    stage = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".portal-ssh-", delete=False) as handle:
            stage = Path(handle.name)
            os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(stage, path)
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if stage:
            stage.unlink(missing_ok=True)


@contextmanager
def install(names, *, path=PAM, helper=HELPER):
    before, mode = _read(path)
    after = transform(before, names, _current_hash(), helper=helper)
    if names:
        # Привилегированный вызов идёт до чтения пользовательского
        # pam_env из sshd. Отдельные окружения/подключения из common-* не поддерживаем.
        for included in COMMON:
            standard, _ = _read(included)
            if re.search(rb"^[ \t]*(?:@include|[^#\r\n]*\bpam_(?:env|exec)\.so|[^#\r\n]*\b(?:include|substack)\s)", standard, re.M):
                raise ValueError("Не подтверждён порядок окружения PAM")
    if after != before:
        if _read(path)[0] != before:
            raise ValueError("PAM-файл одновременно изменён")
        _write(path, after, mode)
    try:
        yield
    except BaseException:
        if after != before and _read(path)[0] == after:
            _write(path, before, mode)
        raise
