"""Владение HTTP-входом. Никогда не останавливаем чужой процесс по номеру порта."""

from pathlib import Path
import shutil
import subprocess

from v5.core.tls.access import load_access

VENDOR = "nginx.service"
GATEWAY = "kvn-v5-gateway.service"
AGENT = "kvn-v5-agent.service"
WEB = "kvn-v5-web.service"
CONFIG = Path("/etc/kvn-v5")
SYSTEMCTL = "/usr/bin/systemctl"
NGINX = ("/usr/sbin/nginx", "-t", "-c", str(CONFIG / "gateway/nginx.conf"))


def _call(*args, timeout=6):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False,
                          text=True, errors="replace", env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})


def units():
    result = _call(SYSTEMCTL, "show", "-p", "Id,ActiveState,UnitFileState,FragmentPath,DropInPaths,MainPID",
                   VENDOR, GATEWAY, WEB, AGENT)
    rows = (dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            for block in result.stdout.split("\n\n"))
    return {row["Id"]: row for row in rows if "Id" in row}


def pristine():
    """Только штатная конфигурация Debian без дополнительных сайтов и модулей."""
    root = Path("/etc/nginx")
    enabled = root / "sites-enabled"
    if (any((root / "conf.d").iterdir()) or list(enabled.iterdir()) != [enabled / "default"]
            or not (enabled / "default").is_symlink()
            or (enabled / "default").resolve() != root / "sites-available/default"):
        return False
    # Сравнение с установленным пакетом, не с текстом из сети.
    report = _call("/usr/bin/dpkg", "--verify", "nginx-common", "nginx")
    return report.returncode == 0 and not report.stdout.strip() and not report.stderr.strip()


def protect(*, takeover=False):
    """Миграция 5.1: не присваиваем включённые, активные или изменённые службы."""
    row = units().get(VENDOR, {})
    if (CONFIG / "container-mode").exists() and not Path("/usr/sbin/nginx").exists():
        return True
    if row.get("UnitFileState") == "masked" and row.get("ActiveState") == "inactive":
        return True
    if (row.get("FragmentPath") not in ("/lib/systemd/system/nginx.service", "/usr/lib/systemd/system/nginx.service")
            or row.get("DropInPaths", "") or row.get("UnitFileState") not in ("disabled", "enabled")
            or row.get("ActiveState") not in ("inactive", "failed", "active")
            or not takeover and (row["UnitFileState"] != "disabled" or row["ActiveState"] == "active")
            or not pristine()):
        return False
    if takeover and _call(*NGINX).returncode:
        return False
    command = [SYSTEMCTL, "mask"]
    if takeover:
        command.append("--now")
    if _call(*command, VENDOR, timeout=35).returncode:
        return False
    return units().get(VENDOR, {}).get("UnitFileState") == "masked"


def migrate():
    try:
        if not protect():
            return "Проверьте штатный nginx: его настройки не изменены."
    except (OSError, subprocess.SubprocessError):
        return "Не удалось проверить nginx. Выполните диагностику шлюза."
    return None


def listeners():
    ports = {80, 443, 8443, load_access().port}
    result = {}
    for family in ("tcp", "tcp6"):
        path = Path("/proc/net") / family
        if not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            fields = line.split()
            port = int(fields[1].split(":")[1], 16)
            if fields[3] == "0A" and port in ports:
                result.setdefault(port, set()).add(fields[9])
    return result


def _sockets(row):
    pid = row.get("MainPID", "0")
    if pid == "0" or not pid.isdecimal():
        return set()
    try:
        sockets = set()
        for fd in Path("/proc", pid, "fd").iterdir():
            try:
                link = str(fd.readlink())
                if link.startswith("socket:["):
                    sockets.add(link[8:-1])
            except OSError:
                continue
        return sockets
    except OSError:
        return set()


def valid():
    from v5.core.tls.probe import check_nginx
    try:
        check_nginx(CONFIG / "gateway/nginx.conf")
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def report(*, local=True):
    state = units()
    sockets = listeners()
    own = _sockets(state.get(GATEWAY, {}))
    if local and (CONFIG / "container-mode").is_file():
        from .containers import DOCKER, own as owned_name
        try:
            pid = _call(*DOCKER, "inspect", "--type=container", "--format", "{{.State.Pid}}",
                        owned_name("gateway"), timeout=15).stdout.strip()
            own = _sockets({"MainPID": pid})
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass
    vendor = _sockets(state.get(VENDOR, {}))
    return {"services": {name.replace("kvn-v5-", "portal-"): state.get(name, {}).get("ActiveState", "unknown")
                         for name in (GATEWAY, WEB, AGENT, VENDOR)},
            "mask": state.get(VENDOR, {}).get("UnitFileState", "unknown"),
            "ports": [{"port": port, "owner": "portal-gateway" if values <= own else
                       "nginx.service" if values & vendor else "не определён"}
                      for port, values in sorted(sockets.items())],
            "docker": (CONFIG / "container-mode").is_file(),
            "free": shutil.disk_usage("/").free, "config": valid() if local else None}


def check(*, restart=False, recover=False):
    from .access import wait_login
    from .core_update import Systemd, UpdateError
    container = (CONFIG / "container-mode").is_file()
    if recover and container:
        _call(SYSTEMCTL, "start", AGENT, WEB, GATEWAY, timeout=90)
    if not container and not valid():
        raise RuntimeError("Конфигурация шлюза отклонена")
    if restart and not container:
        if _call(SYSTEMCTL, "restart", GATEWAY, timeout=40).returncode:
            raise RuntimeError("Не удалось перезапустить шлюз")
    for attempt in range(2 if recover else 1):
        try:
            wait_login(CONFIG, timeout=90 if recover else 15)
            if container and not valid():
                raise RuntimeError("Проверка nginx в контейнере не пройдена")
            Systemd(CONFIG).verify_agent()
            if 80 not in listeners():
                raise RuntimeError("Нет HTTP-входа")
            return
        except (RuntimeError, OSError, UpdateError) as exc:
            if attempt or not recover:
                raise RuntimeError("Вход или агент недоступны") from exc
            _call(SYSTEMCTL, "reset-failed", GATEWAY, AGENT, WEB)
            _call(SYSTEMCTL, "start", AGENT, WEB, GATEWAY, timeout=45)
