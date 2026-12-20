"""Смена названия и реестра адресов панели без переустановки и удаления ключей."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import syslog
import unicodedata

from v5.core.private_files import write_private
from v5.core.tls.access import load_access
from v5.core.tls.controller import GatewayController
from v5.core.tls.gateway import admin_hosts
from v5.core.tls.identity import TLSIdentity
from v5.core.tls.probe import check_nginx, reload_nginx, verify_gateway_revision, verify_pair
from v5.core.tls.queue import registry, TLSQueue, TLS_QUEUE
from v5.core.tls.transaction import CertificateStore, GatewayApplyError, publish_gateway
from .access import _replace, _sync_dir
from .backup import read_owned


RESULTS = frozenset({
    "saved", "busy", "changed", "check_https", "current", "invalid", "failed", "in_use",
    "duplicate", "limit", "missing", "no_certificate", "registry_mismatch", "permission",
    "config_invalid", "apply_rolled_back", "rollback_unconfirmed", "job_failed", "timeout",
})


def revision(hosts, title):
    return sha256(json.dumps([hosts, title], ensure_ascii=True).encode()).hexdigest()


def validate(action, value):
    if not isinstance(value, str) or not isinstance(action, str) or len(value) > 254:
        raise ValueError
    if action == "title":
        if len(value.strip()) > 60 or any(unicodedata.category(c).startswith("C") for c in value):
            raise ValueError
        return value.strip()
    if action not in ("add", "remove", "primary"):
        raise ValueError
    return TLSIdentity(value, False).name


def run_job(params):
    from .portal_apply import install_location
    install = install_location()
    validate(params["action"], params["value"])
    # Только системный nginx -t открывает PID-файл и проверяет привязку TCP/80,443.
    native_test = params["action"] != "title" and not Path("/etc/kvn-v5/container-mode").is_file()
    runtime = " /run/kvn-v5-gateway" if native_test else ""
    bind = " CAP_NET_BIND_SERVICE" if native_test else ""
    options = ("Type=exec", "RuntimeMaxSec=200s", "UMask=0077", "ProtectSystem=strict", "ProtectHome=read-only",
               f"ReadWritePaths={install} /etc/kvn-v5/gateway /etc/kvn-v5/web /var/lib/kvn-v5/packages {TLS_QUEUE}{runtime}",
               "PrivateTmp=yes", "NoNewPrivileges=yes", "ProtectKernelModules=yes", "ProtectKernelTunables=yes",
               "InaccessiblePaths=-/run/docker.sock -/run/containerd/containerd.sock", "MemoryMax=80M", "TasksMax=12",
               "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "CapabilityBoundingSet=CAP_CHOWN" + bind)
    command = ("/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--unit=portal-names",
               "--working-directory=/usr/local/lib/kvn-v5", *(part for item in options for part in ("-p", item)),
               "/usr/bin/python3", "-B", "-m", "v5.core.maintenance.names")
    try:
        result = subprocess.run(command, input=json.dumps(params).encode(), timeout=215, check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"code": "timeout"}
    except (OSError, subprocess.SubprocessError):
        return {"code": "job_failed"}
    code = result.stdout.strip().decode("ascii")
    if code not in RESULTS:
        raise ValueError
    return {"code": code}


def apply(params, install, root, gid):
    action = params["action"]
    value = validate(action, params["value"])
    web = root / "web/config.json"
    gateway = root / "gateway"
    source, record = gateway / "identities.json", install / "identity.json"
    old_web = read_owned(web, 0o640, gid=gid, maximum=16384)
    config = json.loads(old_web)
    if revision(config["allowed_hosts"], config.get("portal_title", "")) != params["revision"]:
        return "changed"
    if action == "title":
        config["portal_title"] = value
        _replace(web, json.dumps(config).encode(), gid)
        _sync_dir(web.parent)
        return "saved"
    access = load_access(root / "access.json")
    ids, ipv6 = registry(source)
    if config["allowed_hosts"] != admin_hosts(ids, access):
        return "registry_mismatch"
    old_ids, old_record = read_owned(source, 0o600), read_owned(record, 0o600)
    item = TLSIdentity(value, False)
    names = list(ids[1:])
    if action == "add":
        if item in names:
            return "duplicate"
        if len(names) >= 16:
            return "limit"
        names.append(item)
    else:
        if item not in names:
            return "missing"
        if action == "remove" and params["origin"] == f"{value}:{access.port}":
            return "current"
        names.remove(item)
        if action == "primary":
            names.insert(0, item)
    updated = (ids[0], *names)
    controller = GatewayController(gateway / "nginx.conf", CertificateStore(gateway / "certs"), ids, ipv6=ipv6)
    original, index, network = controller._snapshot()
    if action == "add" and any(route.route.sni == value for route in network.routes):
        return "in_use"
    old_active = None
    if action == "remove":
        if any(route.route.sni == value for route in network.routes):
            return "in_use"
        old_active = index.pop(item.slot, None)
    if action == "primary" or (action == "remove" and old_active):
        target = item if action == "primary" else updated[1] if names else updated[0]
        if target.slot not in index:
            return "no_certificate"
        try:
            verify_pair(controller.store.load(target, index[target.slot]))
        except (ValueError, OSError):
            return "check_https"
    next_gateway = GatewayController(controller.config, controller.store, updated, ipv6=ipv6)
    candidate = next_gateway._render(index, network, next_gateway._pairs(index))
    config["allowed_hosts"] = admin_hosts(updated, access)
    identity = {"ip": ids[0].name, "names": [entry.name for entry in names]}
    def save():
        verify_gateway_revision(candidate, gateway / "bootstrap.crt")
        try:
            write_private(record, json.dumps(identity).encode())
            write_private(source, json.dumps({**identity, "ipv6": ipv6}).encode())
            _replace(web, json.dumps(config).encode(), gid)
            _sync_dir(web.parent)
        except BaseException:
            write_private(record, old_record)
            write_private(source, old_ids)
            _replace(web, old_web, gid)
            raise
    publish_gateway(controller.config, candidate, check=check_nginx, reload=reload_nginx, verify_live=save,
                    verify_restored=lambda: verify_gateway_revision(original, gateway / "bootstrap.crt"),
                    expected=original)
    return "saved"


def main():
    import grp
    from .__main__ import locked
    from .portal_apply import install_location
    from v5.core.packages.lock import runtime_lock
    from v5.core.tls.queue import QueueBusy
    params = json.loads(sys.stdin.buffer.read(4097))
    install = install_location()
    queue = TLSQueue()
    try:
        with locked(install), runtime_lock(Path("/var/lib/kvn-v5/packages")), queue.exclusive():
            if queue.pending.exists():
                return "busy"
            return apply(params, install, Path("/etc/kvn-v5"), grp.getgrnam("kvn-v5-web").gr_gid)
    except (QueueBusy, BlockingIOError):
        return "busy"
    except GatewayApplyError as exc:
        return "changed" if exc.code == "revision_changed" else exc.code
    except PermissionError:
        return "permission"
    except subprocess.TimeoutExpired:
        return "timeout"
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
        return "failed"


if __name__ == "__main__":
    code = main()
    if code not in ("saved", "busy", "duplicate", "limit", "missing", "no_certificate", "current"):
        syslog.openlog("portal-names")
        syslog.syslog(syslog.LOG_WARNING, "Результат изменения адресов: " + code)
    print(code)
