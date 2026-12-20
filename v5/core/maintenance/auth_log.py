"""Разбор событий входа. За границу RPC выходят только нормализованные поля."""

from datetime import datetime, timezone
from ipaddress import ip_address
import json
import re
import subprocess
import sys

WEB = "kvn-v5-web.service"
SSH = ("sshd", "sshd-session", "sshd-auth")
_LOGIN = r"[\w.@+-]{1,64}"
_WEB = re.compile(rf"portal-auth (ok|failed|limited) ip=([0-9A-Fa-f:.]+) user=({_LOGIN})")
_SSH = re.compile(rf"^(Accepted|Failed) [a-zA-Z0-9_./-]+ for (?:invalid user )?({_LOGIN}) "
                  r"from ([0-9A-Fa-f:.]+) port \d+\b")


def record(address, login, outcome):
    """Шлюз подменяет адрес. Не допускаем инъекций строк и произвольного текста."""
    try:
        ip = ip_address(address)
    except ValueError:
        return
    if outcome not in ("ok", "failed", "limited") or "%" in str(ip):
        return
    user = login if re.fullmatch(_LOGIN, login) else "-"
    print(f"portal-auth {outcome} ip={ip} user={user}", file=sys.stderr, flush=True)


def event(row):
    message = row.get("MESSAGE")
    if not isinstance(message, str):
        return
    if row.get("_SYSTEMD_UNIT") == WEB:
        match = _WEB.fullmatch(message)
        if not match:
            return
        result, ip, user = match.groups()
        source = "web"
    elif row.get("_COMM") in SSH and row.get("_UID") == "0":
        match = _SSH.match(message)
        if not match:
            return
        status, user, ip = match.groups()
        result = "ok" if status == "Accepted" else "failed"
        source = "ssh"
    else:
        return
    try:
        stamp = int(row["__REALTIME_TIMESTAMP"])
        when = datetime.fromtimestamp(stamp / 1e6, timezone.utc).strftime("%d.%m.%Y %H:%M:%S")
        return {"source": source, "result": result, "ip": str(ip_address(ip)), "user": user,
                "time": when, "stamp": stamp}
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        return


def recent(source, result):
    if source not in ("all", "ssh", "web") or result not in ("all", "ok", "failed"):
        raise ValueError
    rows = []
    partial = False
    for name, selectors in (("web", [f"_SYSTEMD_UNIT={WEB}"]),
                            ("ssh", ["_UID=0", *(f"_COMM={cmd}" for cmd in SSH)])):
        if source not in ("all", name):
            continue
        try:
            raw = subprocess.check_output(
                ["/usr/bin/journalctl", "--no-pager", "--since=-24h", "--lines=500", "--output=json",
                 "--output-fields=MESSAGE,_COMM,_UID,_SYSTEMD_UNIT", *selectors],
                timeout=6, stderr=subprocess.DEVNULL)
            for line in raw.splitlines():
                item = event(json.loads(line))
                if item and (result == "all" or (result == "ok") == (item["result"] == "ok")):
                    rows.append(item)
        except (ValueError, OSError, subprocess.SubprocessError):
            partial = True
    rows.sort(key=lambda row: row["stamp"], reverse=True)
    return {"rows": rows[:100], "partial": partial}
