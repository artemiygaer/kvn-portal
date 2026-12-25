"""Ежесуточная проверка пары геобаз. Включается только администратором."""

import json
import subprocess
import time

from v5.core.packages.github import GitHubPackages
from v5.core.packages.manifest import PackageError
from v5.core.private_files import write_private
from .relay_control import RelayStore, auto_status, enrollment, enrollment_document, enrollment_lock, local_enrollment
from .relay_geodata import KINDS, _stage, download, validated
from .relay_lists import list_lock

API = "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest"
UNIT = "portal-geo-refresh"


def schedule(*, force=False, run=subprocess.run):
    if not force and not auto_status(RelayStore().config).get("enabled"):
        return
    if run(("/usr/bin/systemctl", "is-active", "--quiet", UNIT + ".timer"), timeout=5).returncode == 0:
        if force:
            run(("/usr/bin/systemctl", "start", "--no-block", UNIT + ".service"), timeout=5, check=True)
        return
    options = ("RuntimeMaxSec=200s", "UMask=0077", "ProtectSystem=strict", "ProtectHome=yes",
               "ConfigurationDirectory=kvn-v5/relay", "ConfigurationDirectoryMode=0700",
               "NoNewPrivileges=yes", "PrivateTmp=yes", "MemoryMax=180M", "TasksMax=5",
               "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
    run(("/usr/bin/systemd-run", "--quiet", "--no-block", "--collect", "--unit=" + UNIT,
         "--on-active=3s", "--on-unit-active=24h", "--timer-property=PartOf=kvn-v5-agent.service",
         "--working-directory=/usr/local/lib/kvn-v5", *(part for item in options for part in ("-p", item)),
         "/usr/bin/python3", "-B", "-m", "v5.core.network.relay_refresh"), check=True, timeout=5)


def configure(store, enabled):
    if type(enabled) is not bool:
        raise ValueError
    with enrollment_lock(store.config):
        write_private(store.config.parent / "geo-auto.json", json.dumps({"enabled": enabled}).encode())
    return {"saved": True}


def latest(net):
    with net._open(API) as response:
        raw = response.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError
    doc = json.loads(raw)
    if doc["draft"] is not False or doc["prerelease"] is not False:
        raise ValueError
    version = doc["tag_name"]
    result = {}
    for kind in KINDS:
        item, = (a for a in doc["assets"] if a["name"] == kind + ".dat")
        if item["state"] != "uploaded" or not item["digest"].startswith("sha256:"):
            raise ValueError
        digest = item["digest"][7:]
        validated(kind, version, digest)
        result[kind] = {"version": version, "sha256": digest, "source": "loyalsoldier"}
    return result


def refresh(store, net):
    if not auto_status(store.config).get("enabled"):
        return True
    previous = enrollment(store.config) or local_enrollment()
    ok = False
    try:
        target = latest(net)
        state, policy = store.desired(previous)
        for kind, row in target.items():
            if row == previous.geo.get(kind):
                continue
            body = download(kind, row["version"], row["sha256"], transport=net)
            with enrollment_lock(store.config):
                if enrollment_document(store.config)["geo"] != previous.geo:
                    raise ValueError
                _stage(kind, row["version"], row["sha256"], body, store, row["source"], previous, policy)
            del body
        with enrollment_lock(store.config), list_lock(store.root, exclusive=True):
            current = enrollment_document(store.config)
            if (not auto_status(store.config).get("enabled") or current["geo"] != previous.geo
                    or state != store.desired(previous)[0]):
                raise ValueError
            if target != previous.geo:
                current["geo"] = target
                write_private(store.config, json.dumps(current).encode())
            ok = True
    except (AttributeError, OSError, TypeError, KeyError, ValueError, PackageError):
        pass
    with enrollment_lock(store.config):
        if auto_status(store.config).get("enabled"):
            write_private(store.config.parent / "geo-auto.json",
                          json.dumps({"enabled": True, "checked": int(time.time()), "ok": ok}).encode())
    return ok


if __name__ == "__main__":
    if not refresh(RelayStore(), GitHubPackages()):
        raise SystemExit("Геобазы не обновлены: предыдущая пара сохранена.")
