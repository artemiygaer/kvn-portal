"""Выбор только проверенных локальных SSH-учёток и отдельный cgroup сеанса."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

if not __package__:  # Вызов из PAM выполняется через изолированный интерпретатор.
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from v5.core.maintenance.ssh_accounts import Accounts, AccountError, LOGIN, MARK
from v5.core.private_files import read_private

SLICE = "portal-ssh.slice"
SLICE_PATH = "portal.slice/portal-ssh.slice"
PLAN = Path("/var/lib/kvn-v5/provision/relay-settings.json")
ARMED = Path("/run/portal-relay/ssh-scope.json")
PORTAL_ADMIN = Path("/etc/kvn-v5/web/config.json")
UNITS = ("ssh.service", "sshd.service")
SSHD_EXEC = frozenset({"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session"})
MAX_SELECTED = 24
_ENV = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}


def _protected(name, administrator):
    return (not isinstance(name, str) or not LOGIN.fullmatch(name) or name in {"root", "admin", administrator}
            or name.startswith(("portal-", "kvn-", "ssh-")))


def admin_login(path=PORTAL_ADMIN):
    try:
        # Конфигурация web поставляется root и может читаться отдельной web-группой.
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            owner = os.fstat(stream.fileno())
            if not stat.S_ISREG(owner.st_mode) or owner.st_uid != 0 or owner.st_mode & 0o022:
                raise ValueError("Недопустимый владелец конфигурации")
            raw = stream.read(65537)
        if not 1 <= len(raw) <= 65536:
            raise ValueError("Недопустимый размер конфигурации")
        name = json.loads(raw)["login"]
        if not isinstance(name, str):
            raise ValueError("Недопустимый логин администратора")
        return name
    except (OSError, KeyError) as exc:
        raise ValueError("Нельзя подтвердить логин администратора") from exc


class ScopeUnavailable(ValueError):
    """Механизм проверки недоступен, это не смена учётной записи."""


def _sudo_privilege(name):
    path = "/usr/bin/sudo"
    if not Path(path).exists():
        return False
    try:
        result = subprocess.run((path, "-n", "-l", "-U", name), capture_output=True,
                                stdin=subprocess.DEVNULL, env=_ENV, timeout=4, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScopeUnavailable("Не удалось проверить sudoers") from exc
    # Debian sudo может вернуть 0, даже если проверяемый пользователь не имеет
    # разрешений. Принимаем только однозначную строку для точного имени.
    refusal = rb"User " + re.escape(name.encode("ascii")) + rb" is not allowed to run sudo on [^\r\n]+\."
    if result.returncode in (0, 1) and re.fullmatch(refusal, (result.stdout + result.stderr).strip()):
        return False
    granted = rb"^User " + re.escape(name.encode("ascii")) + rb" may run the following commands on [^\r\n]+:"
    if result.returncode == 0 and not result.stderr and re.search(granted, result.stdout, re.M | re.ASCII):
        return True
    raise ScopeUnavailable("Проверка sudoers не дала однозначного результата")


def selections(names, *, accounts=None, administrator=None, direct_sudo=_sudo_privilege):
    if (type(names) not in (list, tuple) or len(names) > MAX_SELECTED
            or any(not isinstance(name, str) for name in names) or len(set(names)) != len(names)):
        raise ValueError("Нужны неповторяющиеся имена управляемых SSH-учёток")
    if not names:
        return ()
    registry = accounts if accounts is not None else Accounts()
    administrator = admin_login() if administrator is None else administrator
    saved = registry.load()
    result = []
    for name in names:
        if _protected(name, administrator) or name not in saved:
            raise ValueError("Выбранная SSH-учётка не управляется панелью или защищена")
        row = saved[name]
        try:
            entry = registry.account(name, row)
            if registry.status(name) != "active" or direct_sudo(name):
                raise ValueError
        except ScopeUnavailable:
            raise
        except (AccountError, OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ValueError("Нельзя доказать, что SSH-учётка активна и непривилегированна") from exc
        result.append({"login": name, "uid": entry.pw_uid, "mark": row["mark"]})
    return tuple(result)


def identity_list(rows):
    if (type(rows) is not list or len(rows) > MAX_SELECTED
            or any(type(row) is not dict or set(row) != {"login", "uid", "mark"}
                   or not isinstance(row["login"], str) or not LOGIN.fullmatch(row["login"])
                   or type(row["uid"]) is not int or not 1000 <= row["uid"] < 60000
                   or not isinstance(row["mark"], str) or not MARK.fullmatch(row["mark"]) for row in rows)
            or len({row["login"] for row in rows}) != len(rows)):
        raise ValueError("Повреждён список SSH-маршрутизации")
    return tuple(rows)


def saved_selections(path=PLAN):
    try:
        rows = json.loads(read_private(path, 16384))
    except FileNotFoundError:
        return ()
    if path == PLAN:
        if type(rows) is not dict:
            raise ValueError("Повреждена клиентская политика")
        # При выключенных правилах даже выбранные учётки используют обычный SSH.
        rows = rows.get("clients", {}).get("ssh", []) if rows.get("enabled") is True else []
    return identity_list(rows)


def rechecked(rows, **kwargs):
    """Запись с тем же именем/UID, но иным mark никогда не наследует отбор."""
    for row in rows:
        try:
            current, = selections((row["login"],), **kwargs)
        except ScopeUnavailable:
            raise
        except ValueError:
            continue
        if current == row:
            yield row


def proc_cgroup(pid):
    raw = Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii").splitlines()
    if len(raw) != 1 or not raw[0].startswith("0::/"):
        raise ValueError("Требуется единый cgroup v2")
    return raw[0][3:]


def _pid_is_sshd(pid):
    if pid <= 1:
        return False
    base = Path(f"/proc/{pid}")
    if os.readlink(base / "exe") not in SSHD_EXEC:
        return False
    with (base / "status").open(encoding="ascii") as stream:
        return any(line.startswith("Uid:") and line.split()[1:] == ["0"] * 4 for line in stream)


def attach(pid):
    if not _pid_is_sshd(pid):
        raise ValueError("PAM вызван вне подтверждённого дочернего процесса OpenSSH")
    scope = f"portal-ssh-{pid}.scope"
    subprocess.run(("/usr/bin/busctl", "--system", "--timeout=5s", "call", "org.freedesktop.systemd1",
                    "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit",
                    "ssa(sv)a(sa(sv))", scope, "fail", "2", "Slice", "s", SLICE,
                    "PIDs", "au", "1", str(pid), "0"), check=True, timeout=6, env=_ENV,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    path = "/" + SLICE_PATH + "/" + scope
    for _ in range(50):
        if proc_cgroup(pid) == path:
            return
        time.sleep(.04)
    raise ValueError("systemd не подтвердил отдельный cgroup SSH")


def pam(configured):
    if os.geteuid() != 0 or os.getenv("PAM_SERVICE") != "sshd" or os.getenv("PAM_TYPE") != "open_session":
        return 0
    name = os.getenv("PAM_USER", "")
    if _protected(name, None) or name not in configured:
        return 0
    # Входы администратора и невыбранных пользователей не получают проверку,
    # зависящую от сети, cgroup и работоспособности контроллера.
    try:
        candidate = next((row for row in saved_selections() if row["login"] == name), None)
    except (OSError, ValueError):
        return 1
    if candidate is None:
        return 0
    try:
        if not tuple(rechecked((candidate,))):
            return 0
        active = saved_selections(ARMED)
        if candidate not in active:
            raise ValueError("Выбранная клиентская политика ещё не применена")
        attach(os.getppid())
    except (OSError, ValueError, subprocess.SubprocessError):
        return 1
    return 0


if __name__ == "__main__":
    approved = tuple(sys.argv[1].split(":")) if len(sys.argv) == 2 else ()
    raise SystemExit(pam(approved))
