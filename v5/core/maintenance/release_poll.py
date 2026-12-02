"""Фоновая проверка GitHub без скачивания или установки пакетов."""

import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from v5.core.packages.manifest import PackageError
from v5.core.private_files import private_directory, read_private, write_private
from v5.core.release import LIVE, installed_version, stable_version

from .core_bundle import MAX_BUNDLE
from .core_github import GitHubCore, MAX_ROWS, release_title
from .portal_store import UpdateStoreError

STATE = Path("/var/lib/kvn-v5/provision/core-release.json")
UNIT = "portal-core-release-check"
_V5010_UNIT = "kvn-v5-core-release-check"
TAG = re.compile(r"v5\.[0-9]{1,9}\.[0-9]{1,9}\Z", re.ASCII)
INTERVAL = 6 * 3600
MIN_CHECK_GAP = 45
MAX_STATE = 32 * 1024
ERRORS = frozenset({"limited", "unavailable", "invalid"})


def _read(path):
    try:
        state = json.loads(read_private(path, MAX_STATE))
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def _items(state):
    rows = state.get("items")
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        return []
    checked = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        tag, title, size = row.get("tag"), row.get("title"), row.get("size")
        if (isinstance(tag, str) and TAG.fullmatch(tag) and type(size) is int and 0 < size <= MAX_BUNDLE):
            try:
                stable_version(tag[1:])
            except ValueError:
                continue
            checked[tag] = {"tag": tag, "title": release_title(title, tag), "size": size}
    return sorted(checked.values(), key=lambda row: stable_version(row["tag"][1:]), reverse=True)


def _fresh(timestamp, now):
    return type(timestamp) is int and 0 <= now - timestamp <= INTERVAL * 2


def catalog(current, path=STATE, *, clock=time.time):
    state, now = _read(path), clock()
    checked, as_of, status = state.get("checked"), state.get("as_of"), state.get("status")
    if status not in ("ok", *ERRORS) or not _fresh(checked, now):
        return {"status": "unknown", "checked": None, "as_of": None, "items": []}
    if not _fresh(as_of, now):
        return {"status": status, "checked": checked, "as_of": None, "items": []}
    try:
        version = stable_version(current)
        releases = [row for row in _items(state) if stable_version(row["tag"][1:]) > version]
    except (TypeError, ValueError):
        releases = []
    return {"status": status, "checked": checked, "as_of": as_of, "items": releases}


def snapshot(current, path=STATE, *, clock=time.time):
    state = _read(path)
    if "items" in state:
        data = catalog(current, path, clock=clock)
        if data["items"]:
            return {"status": "available", "tag": data["items"][0]["tag"], "checked": data["as_of"]}
        return {"status": {"ok": "current", "unknown": "unknown"}.get(data["status"], "unavailable")}
    # Сохранить результат фоновой проверки прежней версии до первого нового опроса.
    tag, checked = state.get("tag"), state.get("checked")
    if not _fresh(checked, clock()):
        return {"status": "unknown"}
    if tag is None:
        return {"status": "unavailable"}
    if not isinstance(tag, str) or not TAG.fullmatch(tag) or current is None:
        return {"status": "unknown"}
    try:
        newer = stable_version(tag[1:]) > stable_version(current)
    except ValueError:
        return {"status": "unknown"}
    return {"status": "available" if newer else "current", "tag": tag, "checked": checked}


def refresh(path=STATE, *, source=None, clock=time.time):
    source = source if source is not None else GitHubCore()
    private_directory(path.parent)
    fp = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
    with os.fdopen(fp, "rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        previous, now = _read(path), int(clock())
        checked = previous.get("checked")
        if "items" in previous and type(checked) is int and 0 <= now - checked < MIN_CHECK_GAP:
            return False
        try:
            incoming = source.releases()
            if not isinstance(incoming, list) or len(incoming) > MAX_ROWS:
                raise UpdateStoreError("core_github_metadata")
            items = _items({"items": incoming})
            as_of, status = int(clock()), "ok"
        except (OSError, PackageError, UpdateStoreError, ValueError) as exc:
            status = ("unavailable" if isinstance(exc, OSError) else
                      {"github_rate_limited": "limited", "github_unavailable": "unavailable",
                       "core_github_timeout": "unavailable"}.get(str(exc), "invalid"))
            as_of = previous.get("as_of")
            items = _items(previous) if _fresh(as_of, now) else []
            if not _fresh(as_of, now):
                as_of = None
        state = {"items": items, "as_of": as_of, "status": status, "checked": int(clock())}
        write_private(path, json.dumps(state, ensure_ascii=False).encode("utf-8"))
    return True


def schedule(*, run=subprocess.run):
    args = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "timeout": 5}
    if run(("/usr/bin/systemctl", "is-active", "--quiet", f"{UNIT}.timer", f"{_V5010_UNIT}.timer"),
           **args).returncode == 0:
        return
    run(("/usr/bin/systemd-run", "--quiet", "--no-block", "--collect", f"--unit={UNIT}",
         "--on-active=45s", "--on-unit-active=6h", "--timer-property=PartOf=kvn-v5-agent.service",
         f"--working-directory={LIVE}", "-p", "StateDirectory=kvn-v5/provision", "-p", "StateDirectoryMode=0700",
         "-p", "UMask=0077", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes",
         "-p", "NoNewPrivileges=yes", "-p", "CapabilityBoundingSet=", "-p", "RuntimeMaxSec=60s",
         "/usr/bin/python3", "-B", "-m", "v5.core.maintenance.release_poll", "refresh"), check=True, **args)


if __name__ == "__main__":
    if sys.argv[1:] == ["schedule"]:
        schedule()
    elif sys.argv[1:] == ["refresh"]:
        refresh()
    else:
        raise SystemExit(2)
