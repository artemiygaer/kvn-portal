"""Две собственные группы Fail2ban; существующие правила администратора не редактируем."""

import ast
import json
from ipaddress import ip_address
from pathlib import Path
import subprocess
import sys
import time

from .access import _replace
from v5.core.tls.access import load_access

CLIENT = "/usr/bin/fail2ban-client"
ROOT = Path("/etc/fail2ban")
FILE = ROOT / "jail.d/99-portal.local"
FILTER = ROOT / "filter.d/portal-web.conf"
MARK = "# portal-guard: "
DEFAULTS = {"ssh": False, "web": False, "attempts": 5, "window": 10, "duration": 60,
            "ssh_port": 22, "trusted": ""}
JAILS = ("portal-ssh", "portal-web")
FILTER_TEXT = r"""# portal-guard
[Definition]
journalmatch = _SYSTEMD_UNIT=kvn-v5-web.service
failregex = ^\s*(?:\S+\s+)?(?:[\w.-]+(?:\[\d+\])?:\s+)?portal-auth (?:failed|limited) ip=<HOST> user=[\w.@+-]{1,64}\s*$
"""
ERRORS = (OSError, ValueError, subprocess.SubprocessError)


def address(raw):
    if not isinstance(raw, str) or "%" in raw:
        raise ValueError
    return str(ip_address(raw))


def validate(data):
    if not isinstance(data, dict) or set(data) != set(DEFAULTS):
        raise ValueError
    if not all(type(data[k]) is bool for k in ("ssh", "web")):
        raise ValueError
    for key, low, high in (("attempts", 3, 50), ("window", 1, 1440),
                           ("duration", 1, 10080), ("ssh_port", 1, 65535)):
        if type(data[key]) is not int or not low <= data[key] <= high:
            raise ValueError
    value = data["trusted"]
    if not isinstance(value, str) or len(value) > 700:
        raise ValueError
    ips = list(dict.fromkeys(address(v) for v in value.replace(",", " ").split()))
    if len(ips) > 16:
        raise ValueError
    return {**data, "trusted": " ".join(ips)}


def render(data, port, fresh):
    values = validate(data)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError
    base = MARK + json.dumps([values, port, fresh], sort_keys=True) + "\n"
    if fresh:
        # Только для чистой установки: не включать второе штатное правило Debian.
        base += "\n[sshd]\nenabled = false\n"
    for role, listen in (("ssh", values["ssh_port"]), ("web", port)):
        match = ("filter = sshd\njournalmatch = _UID=0 _COMM=sshd + _UID=0 _COMM=sshd-session + _UID=0 _COMM=sshd-auth"
                 if role == "ssh" else "filter = portal-web")
        base += f"""
[portal-{role}]
enabled = {str(values[role]).lower()}
{match}
backend = systemd
usedns = no
port = {listen}
protocol = tcp
banaction = nftables-multiport
maxretry = {values['attempts']}
findtime = {values['window'] * 60}
bantime = {values['duration'] * 60}
ignoreip = 127.0.0.0/8 ::1 {values['trusted']}
"""
    return base.encode()


def settings():
    for path in (ROOT, FILE.parent, FILTER.parent, FILE, FILTER):
        if path.is_symlink():
            raise ValueError
    if FILTER.exists() and FILTER.read_bytes() != FILTER_TEXT.encode():
        raise ValueError
    if not FILE.exists():
        return DEFAULTS.copy(), False
    raw = FILE.read_text()
    if not raw.startswith(MARK):
        raise ValueError
    data, port, fresh = json.loads(raw[len(MARK):].splitlines()[0])
    if type(fresh) is not bool or render(data, port, fresh) != raw.encode():
        raise ValueError
    return data, fresh


def run(*args, timeout=16):
    return subprocess.check_output(args, timeout=timeout, text=True, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})


def status():
    installed = Path(CLIENT).is_file()
    state = {"installed": installed, "active": False, "rules": {}, "editable": True,
             "port": load_access().port, "other": False}
    try:
        state["settings"], _ = settings()
    except ERRORS:
        state.update(editable=False, settings=DEFAULTS.copy())
    if not installed:
        return state
    try:
        # Один запрос для всех групп, без зависимости от языка команды status.
        raw = run(CLIENT, "banned", timeout=9)
        if len(raw) > 512 * 1024:
            raise ValueError
        groups = ast.literal_eval(raw)
        if not isinstance(groups, list):
            raise ValueError
        for group in groups:
            if not isinstance(group, dict) or len(group) != 1:
                raise ValueError
            jail, ips = next(iter(group.items()))
            if jail not in JAILS:
                state["other"] = True
            elif isinstance(ips, list):
                state["rules"][jail] = {"ips": [address(ip) for ip in ips[:100]], "count": len(ips)}
            else:
                raise ValueError
        state["active"] = True
    except subprocess.CalledProcessError:
        state["unavailable"] = run("/usr/bin/systemctl", "show", "fail2ban.service",
                                   "-p", "ActiveState", "--value").strip() != "inactive"
    except (*ERRORS, SyntaxError):
        state["unavailable"] = True
    return state


def install():
    if Path(CLIENT).exists():
        return "present"
    if ROOT.exists() and (not FILE.exists() or not settings()[1]):
        return "manual"
    if not ROOT.exists():
        (ROOT / "jail.d").mkdir(parents=True, mode=0o755)
        _replace(FILE, render(DEFAULTS, load_access().port, True), 0)
    # Обновляем только списки пакетов. Состав и параметры команды не берём из формы.
    run("/usr/bin/apt-get", "-o", "Acquire::Retries=1", "update", timeout=80)
    run("/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l",
        "/usr/bin/apt-get", "-y", "--no-install-recommends", "--no-remove", "--no-upgrade",
        "install", "fail2ban", "python3-systemd", "nftables", timeout=95)
    return "installed" if Path(CLIENT).is_file() else "failed"


def configure(data):
    _, fresh = settings()
    body = render(data, load_access().port, fresh)
    if not Path(CLIENT).is_file() or not Path("/usr/sbin/nft").exists():
        return "manual"
    previous = {p: p.read_bytes() if p.exists() else None for p in (FILTER, FILE)}
    systemctl = "/usr/bin/systemctl"
    active = run(systemctl, "show", "fail2ban.service", "-p", "ActiveState", "--value").strip() == "active"
    enabled = any(data[k] for k in ("web", "ssh"))
    applied = False
    try:
        _replace(FILTER, FILTER_TEXT.encode(), 0)
        _replace(FILE, body, 0)
        run(CLIENT, "-t")
        applied = True
        if active:
            run(CLIENT, "reload")
        elif enabled:
            run(systemctl, "start", "fail2ban.service")
        if enabled or active:
            for attempt in range(5):
                state = status()
                if state["active"] and not state.get("unavailable") and all(
                        data[k] == ("portal-" + k in state["rules"]) for k in ("ssh", "web")):
                    break
                time.sleep(0.5)
            else:
                raise ValueError
        if enabled and run(systemctl, "show", "fail2ban.service", "-p", "UnitFileState",
                           "--value").strip() != "enabled":
            run(systemctl, "enable", "fail2ban.service", timeout=55)
    except ERRORS:
        for path, old in previous.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                _replace(path, old, 0)
        if applied:
            if active:
                run(CLIENT, "reload")
            elif enabled:
                run(systemctl, "stop", "fail2ban.service")
        return "reverted"
    return "saved"


def unban(jail, ip):
    if jail not in JAILS:
        raise ValueError
    return "unbanned" if run(CLIENT, "set", jail, "unbanip", address(ip)).strip() == "1" else "absent"


def dispatch(action, params):
    if action == "unban":
        return {"code": unban(params["jail"], params["ip"])}
    if action == "save":
        params = validate(params)
    elif action != "install":
        raise ValueError
    opts = ["PrivateTmp=yes", "ProtectHome=yes", "UMask=0022", "ProtectKernelTunables=yes",
            "InaccessiblePaths=-/run/docker.sock -/run/containerd/containerd.sock"]
    if action == "save":
        opts += ["NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/etc/fail2ban",
                 "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"]
    args = ["/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit=portal-guard",
            "--working-directory=/usr/local/lib/kvn-v5", "-p", "RuntimeMaxSec=205s",
            *(arg for item in opts for arg in ("-p", item)),
            "/usr/bin/python3", "-B", "-m", "v5.core.maintenance.guard", action]
    result = subprocess.run(args, input=json.dumps(params).encode(), timeout=215, check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    code = result.stdout.decode("ascii").strip()
    if code not in ("installed", "present", "manual", "failed", "saved", "reverted"):
        raise ValueError
    return {"code": code}


if __name__ == "__main__":
    try:
        result = install() if sys.argv[1:] == ["install"] else configure(json.loads(sys.stdin.buffer.read(4096)))
    except ERRORS:
        result = "failed"
    print(result)
