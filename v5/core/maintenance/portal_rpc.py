"""Ограниченный RPC подготовки и отдельного запуска обновления ядра."""

import argparse
import json
import re
import socket
import struct
import subprocess
import tarfile
from tempfile import TemporaryFile

from v5.core.contracts import CORE_API_VERSION
from v5.core import audit
from v5.core.console.upgrade import control as console_control
from v5.core.lifecycle.controller import LifecycleError
from v5.core.packages.manifest import PackageError, json_object
from v5.core.packages.debian_provision import ProvisionError
from v5.core.packages.provision_state import ProvisionJournal
from v5.core.release import installed_version, stable_version

from .core_github import GitHubCore
from .portal_store import LIFETIME, PortalUpdateStore, TICKET, UpdateStoreError
from .ssh_accounts import MAX_REQUEST as SSH_MAX_REQUEST, SCHEMAS as SSH_SCHEMAS
from . import release_poll, system_updates
from v5.core.network.relay_configure import MAX_REQUEST as RELAY_MAX_REQUEST
from v5.core.network.geodata import MAX_DATA
from v5.core.network.relay_control import RelayStore
from v5.core.network.relay_sources import installed_modules
from v5.core.network.relay_ssh_scope import admin_login, _protected

SOCKET = "/run/kvn-v5-core-update.sock"
_PEER = struct.Struct("3i")
_METHODS = {"core.status": frozenset(), "core.upload": frozenset({"size"}),
            "core.github": frozenset({"tag"}), "core.release_check": frozenset(), "core.start": frozenset({"ticket"}),
            "core.discard": frozenset({"ticket"}), "core.reconcile": frozenset({"ticket"}),
            "core.provision_status": frozenset(), "core.provision_start": frozenset({"module"}),
            "core.forwarding_status": frozenset(), "core.forwarding_enable": frozenset({"module"})}
_METHODS.update({f"ssh.{action}": fields for action, fields in SSH_SCHEMAS.items()})
_METHODS.update({"core.system_status": frozenset(), "core.system_check": frozenset(),
                 "core.system_install": frozenset({"plan", "confirm"}), "core.system_reboot": frozenset({"confirm"})})
_METHODS["core.shell_control"] = frozenset({"action", "confirm"})
_METHODS["core.diagnose"] = frozenset()
_METHODS.update({"core.guard_status": frozenset(), "core.guard_install": frozenset(),
                 "core.guard_unban": frozenset(("jail", "ip")),
                 "core.guard_save": frozenset(("ssh", "web", "attempts", "window", "duration", "ssh_port", "trusted")),
                 "core.auth_log": frozenset(("source", "result"))})
_METHODS["core.names"] = frozenset(("action", "value", "revision", "origin"))
_METHODS["core.module_catalog"] = frozenset()
_METHODS.update({"core.relay_status": frozenset(),
                 "core.relay_choices": frozenset(),
                 "core.relay_dns": frozenset({"form"}),
                 "core.relay_list": frozenset({"name", "source", "url", "size"}),
                 "core.relay_auto": frozenset({"enabled"}),
                 "core.relay_geo": frozenset({"kind", "version", "digest", "size", "source"}),
                 "core.relay_sources": frozenset({"interfaces", "xray", "ssh", "revision"}),
                 "core.relay_preview": frozenset({"address", "name", "revision"}),
                 "core.relay_draft": frozenset({"address", "name", "revision", "rules", "priority"}),
                 "core.relay_save": frozenset({"rules", "priority", "enabled", "revision"})})


def _relay_configure(params, source_edit=None):
    payload = json.dumps({**params, "source_edit": source_edit}).encode("ascii")
    if len(payload) > RELAY_MAX_REQUEST:
        raise UpdateStoreError("invalid_request")
    options = ("Type=exec", "RuntimeMaxSec=55s", "UMask=0077", "ProtectSystem=strict", "ProtectHome=yes",
               "ReadWritePaths=/etc/pam.d /var/lib/kvn-v5/provision", "NoNewPrivileges=yes", "PrivateTmp=yes",
               "ProtectKernelModules=yes", "ProtectKernelTunables=yes", "ProtectControlGroups=yes",
               "MemoryMax=128M", "TasksMax=12", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
               "InaccessiblePaths=-/run/docker.sock -/run/containerd/containerd.sock",
               "CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE")
    command = ("/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--unit=portal-relay-scope-save",
               "--working-directory=/usr/local/lib/kvn-v5", *(part for item in options for part in ("-p", item)),
               "/usr/bin/python3", "-B", "-m", "v5.core.network.relay_configure")
    try:
        result = subprocess.run(command, input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=60)
        if json_object(result.stdout) == {"saved": True}:
            return {"saved": True}
    except (OSError, ValueError, subprocess.SubprocessError, PackageError):
        pass
    raise UpdateStoreError("relay_scope_unavailable")


def _relay_manage(operation, params, stream):
    size = params.get("size", 0)
    if type(size) is not int or not 0 <= size <= MAX_DATA:
        raise UpdateStoreError("invalid_request")
    options = ("Type=exec", "RuntimeMaxSec=95s", "UMask=0077", "ProtectSystem=strict", "ProtectHome=yes",
               "ConfigurationDirectory=kvn-v5/relay", "ConfigurationDirectoryMode=0700",
               "NoNewPrivileges=yes", "PrivateTmp=yes",
               "ProtectKernelModules=yes", "ProtectKernelTunables=yes", "ProtectControlGroups=yes",
               "MemoryMax=180M", "TasksMax=5", "CapabilityBoundingSet=",
               "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" if params.get("source") in ("loyalsoldier", "url")
               else "PrivateNetwork=yes")
    command = ("/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--unit=portal-relay-data-save",
               "--working-directory=/usr/local/lib/kvn-v5", *(part for item in options for part in ("-p", item)),
               "/usr/bin/python3", "-B", "-m", "v5.core.network.relay_manage")
    try:
        with TemporaryFile() as staging:
            staging.write(json.dumps({**params, "operation": operation}).encode("ascii") + b"\n")
            remaining = size
            while remaining:
                data = stream.read(min(remaining, 65536))
                if not data:
                    raise ValueError
                staging.write(data)
                remaining -= len(data)
            if operation in ("geo", "list") and stream.read(1):
                raise ValueError
            staging.seek(0)
            result = subprocess.run(command, stdin=staging, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    check=True, timeout=100)
        return json_object(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError, PackageError):
        raise UpdateStoreError("relay_data_rejected") from None


def _start_relay_policy():
    # Только фиксированная служба; не принимает unit или команду из RPC.
    try:
        subprocess.run(("/usr/bin/systemctl", "--no-block", "enable", "--now", "portal-relay-policy.service"),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateStoreError("relay_activation_pending") from exc


def _ssh_accounts(action, params):
    # Не расширяем права RPC-службы и не меняем набор unit-файлов подписанного архива.
    # Секреты передаются только по одноразовому stdin, не в аргументах или журнале.
    runtime = 105 if action in ("export", "import") else 22
    command = ["/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--unit=kvn-v5-ssh-account",
               "--working-directory=/usr/local/lib/kvn-v5",
               "-p", "Type=exec", "-p", f"RuntimeMaxSec={runtime}s", "-p", "UMask=0077",
               "-p", "ProtectSystem=strict", "-p", "ReadWritePaths=/etc /home",
               "-p", "ReadOnlyPaths=/etc/kvn-v5 /etc/systemd /etc/ssh",
               "-p", "StateDirectory=kvn-v5/ssh-accounts", "-p", "StateDirectoryMode=0700",
               "-p", "NoNewPrivileges=yes", "-p", "PrivateTmp=yes",
               "-p", "PrivateNetwork=yes", "-p", "RestrictAddressFamilies=AF_UNIX",
               "-p", "ProtectKernelTunables=yes", "-p", "ProtectKernelModules=yes",
               "-p", "ProtectControlGroups=yes", "-p", "MemoryMax=64M", "-p", "TasksMax=8",
               "-p", "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE",
               "-p", "InaccessiblePaths=/root -/run/user -/run/docker.sock -/run/containerd/containerd.sock -/run/systemd/private -/run/dbus/system_bus_socket",
               "/usr/bin/python3", "-B", "-m", "v5.core.maintenance.ssh_accounts"]
    try:
        result = subprocess.run(command, input=json.dumps({"action": action, "params": params}).encode("ascii"),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=runtime + 3)
        response = json_object(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError, PackageError):
        raise UpdateStoreError("ssh_unavailable") from None
    if response.get("ok") is True and isinstance(response.get("result"), dict):
        return response["result"]
    raise UpdateStoreError(response.get("error", "ssh_unavailable"))


def _forwarding_status():
    from pathlib import Path
    value = Path('/proc/sys/net/ipv4/ip_forward').read_bytes().strip()
    if value not in (b'0', b'1'):
        raise UpdateStoreError('forwarding_state_unavailable')
    result = subprocess.run(['/usr/bin/systemctl', 'is-enabled', '--quiet', 'kvn-v5-forwarding.service'],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=8, check=False)
    if result.returncode not in (0, 1):
        raise UpdateStoreError('forwarding_state_unavailable')
    return {'active': value == b'1', 'persistent': result.returncode == 0}


def _enable_forwarding(module):
    from v5.core.packages.registry import PackageRegistry
    from v5.core.packages.signature import load_publisher
    from v5.core.packages.status import PACKAGE_STATE
    from v5.modules.host_tunnel.state import MODULES_ROOT, State, TUNNELS
    if module not in ('wireguard', 'amneziawg'):
        raise UpdateStoreError('invalid_request')
    packages = PackageRegistry(PACKAGE_STATE, load_publisher())
    with packages.runtime_guard():
        packages.require_network_idle()
        if not any(row['module'] == module for row in packages.installed()):
            raise UpdateStoreError('module_not_installed')
        packages.verified_install(module)
        try:
            state = State.load(TUNNELS[module], MODULES_ROOT / module / 'settings.json')
        except FileNotFoundError:
            raise UpdateStoreError('forwarding_egress_required') from None
        if not state.settings.egress:
            raise UpdateStoreError('forwarding_egress_required')
        for action in ('start', 'enable'):
            result = subprocess.run(['/usr/bin/systemctl', action, 'kvn-v5-forwarding.service'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=25, check=False)
            if result.returncode:
                raise UpdateStoreError('forwarding_enable_unconfirmed')
    status = _forwarding_status()
    if not status['active'] or not status['persistent']:
        raise UpdateStoreError('forwarding_enable_unconfirmed')
    return status


def _start(ticket):
    if not isinstance(ticket, str) or TICKET.fullmatch(ticket) is None:
        raise UpdateStoreError("core_ticket_invalid")
    try:
        result = subprocess.run(["/usr/bin/systemctl", "start", "--no-block", f"kvn-v5-core-apply@{ticket}.service"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateStoreError("core_start_unavailable") from exc
    if result.returncode:
        raise UpdateStoreError("core_start_unavailable")


def _unit_active(ticket, template):
    if not isinstance(ticket, str) or TICKET.fullmatch(ticket) is None:
        raise UpdateStoreError("core_ticket_invalid")
    try:
        result = subprocess.run(["/usr/bin/systemctl", "show", f"{template}@{ticket}.service",
                                 "--property=LoadState", "--property=ActiveState", "--property=Job"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=5, check=False)
        if result.returncode:
            return None
        fields = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines() if "=" in line)
        if fields.get("Job"):
            return True
        if fields.get("ActiveState") in ("active", "activating", "reloading", "deactivating"):
            return True
        if fields.get("ActiveState") in ("inactive", "failed") and fields.get("LoadState") in ("loaded", "not-found"):
            return False
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def _job_active(ticket):
    return _unit_active(ticket, "kvn-v5-core-apply")


def _provision_active(ticket):
    return _unit_active(ticket, "kvn-v5-provision")


def _start_provision(ticket):
    if not isinstance(ticket, str) or TICKET.fullmatch(ticket) is None:
        raise ProvisionError("invalid_provision_request")
    try:
        busy = subprocess.run(["/usr/bin/systemctl", "list-units", "--no-legend", "--plain",
                               "--state=active,activating,deactivating", "kvn-v5-core-apply@*.service"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=5, check=False)
        if busy.returncode or busy.stdout.strip():
            raise ProvisionError("provision_busy")
        result = subprocess.run(["/usr/bin/systemctl", "start", "--no-block", f"kvn-v5-provision@{ticket}.service"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
        if result.returncode:
            raise ProvisionError("provision_unconfirmed")
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProvisionError("provision_unconfirmed") from exc


class PortalUpdateApplication:
    def __init__(self, uid, store, *, github=None, launch=_start, probe=_job_active,
                 provision=None, provision_launch=_start_provision, provision_probe=_provision_active,
                 forwarding_status=_forwarding_status, forwarding_enable=_enable_forwarding,
                 ssh_accounts=_ssh_accounts):
        self.uid, self.store = uid, store
        self.github = github if github is not None else GitHubCore()
        self.launch = launch
        self.probe = probe
        self.provision = provision if provision is not None else ProvisionJournal()
        self.provision_launch, self.provision_probe = provision_launch, provision_probe
        self.forwarding_status, self.forwarding_enable = forwarding_status, forwarding_enable
        self.ssh_accounts = ssh_accounts

    def dispatch(self, request, stream):
        if (not isinstance(request, dict) or set(request) != {"version", "method", "params"}
                or type(request["version"]) is not int or request["version"] != CORE_API_VERSION
                or not isinstance(request["method"], str) or request["method"] not in _METHODS
                or not isinstance(request["params"], dict)
                or request["params"].keys() != _METHODS[request["method"]]):
            raise UpdateStoreError("invalid_request")
        method, params = request["method"], request["params"]
        if method not in ("core.upload", "core.relay_geo", "core.relay_list") and stream.read(1):
            raise UpdateStoreError("invalid_request")
        if method == "core.auth_log":
            from .auth_log import recent
            return recent(**params)
        if method.startswith("core.guard_"):
            from . import guard
            if method == "core.guard_status":
                return guard.status()
            return guard.dispatch(method.removeprefix("core.guard_"), params)
        if method == "core.module_catalog":
            return {"items": self.github.modules()}
        if method == "core.names":
            from .names import run_job
            try:
                return run_job(params)
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                raise UpdateStoreError("invalid_request") from exc
        if method == "core.diagnose":
            from .gateway_guard import report
            return report(local=False)
        if method == "core.system_status":
            version = installed_version(self.store.live)
            return {**system_updates.status(), "version": version, "portal_release": release_poll.snapshot(version)}
        if method == "core.relay_status":
            return RelayStore().status()
        if method == "core.relay_auto":
            from v5.core.network.relay_refresh import schedule
            result = _relay_manage("auto", params, stream)
            if params["enabled"] is True:
                try:
                    schedule(force=True)
                except (OSError, subprocess.SubprocessError) as exc:
                    raise UpdateStoreError("relay_activation_pending") from exc
            return result
        if method in ("core.relay_geo", "core.relay_dns", "core.relay_list"):
            result = _relay_manage(method.removeprefix("core.relay_"), params, stream)
            if method == "core.relay_dns" and params["form"] is not None and result.get("saved") is True:
                _start_relay_policy()
            return result
        if method == "core.relay_choices":
            administrator = admin_login()
            result = self.ssh_accounts("list", {})
            return {"eligible": [row["login"] for row in result["accounts"]
                                 if row["status"] == "active" and not _protected(row["login"], administrator)],
                    "modules": sorted(installed_modules())}
        if method == "core.relay_sources":
            store = RelayStore()
            current = store.status()
            if current.get("revision") != params["revision"]:
                raise UpdateStoreError("relay_invalid")
            sources = {key: params[key] for key in ("interfaces", "xray", "ssh")}
            state = current["settings"]
            return _relay_configure({"rules": state["rules"], "priority": state["priority"], "revision": params["revision"],
                                     "enabled": state["enabled"]}, sources)
        if method in ("core.relay_preview", "core.relay_draft"):
            try:
                return RelayStore().preview(**params)
            except (OSError, ValueError) as exc:
                raise UpdateStoreError("relay_preview_unavailable") from exc
        if method == "core.relay_save":
            ok = False
            try:
                store = RelayStore()
                if "clients" in store.status().get("settings", {}):
                    result = _relay_configure(params)
                    if params["enabled"] is True:
                        _start_relay_policy()
                else:
                    result = store.save(**params)
                ok = True
                return result
            except ValueError as exc:
                raise UpdateStoreError("relay_invalid") from exc
            finally:
                audit.record(method, ok)
        if method == "core.shell_control":
            return console_control(**params)
        if method.startswith("core.system_"):
            return system_updates.launch(method.removeprefix("core.system_"), params)
        if method.startswith("ssh."):
            ok = False
            try:
                reply = self.ssh_accounts(method.removeprefix("ssh."), params)
                ok = True
                return reply
            finally:
                audit.record(method, ok)
        if method == "core.status":
            records = self.store.records()
            current = installed_version(self.store.live)
            for record in records:
                if record["status"] == "ready" and self.store.clock() - record["created"] >= LIFETIME:
                    record["status"] = "expired"
                elif (record["status"] == "ready" and current is not None
                      and stable_version(record["version"]) <= stable_version(current)):
                    record["status"] = "obsolete"
                elif record["status"] in ("queued", "running"):
                    record["job_active"] = self.probe(record["ticket"])
            return {"current": current, "records": records, "release_catalog": release_poll.catalog(current)}
        if method == "core.upload":
            return self.store.prepare(stream, params["size"])
        if method == "core.forwarding_status":
            return self.forwarding_status()
        if method == "core.forwarding_enable":
            if params['module'] not in ('wireguard', 'amneziawg'):
                raise UpdateStoreError('invalid_request')
            try:
                status = self.forwarding_enable(params['module'])
            except (PackageError, UpdateStoreError, LifecycleError, OSError, ValueError, subprocess.SubprocessError):
                audit.record('core.forwarding_enable', False, params['module'])
                raise
            audit.record('core.forwarding_enable', True, params['module'])
            return status
        if method == "core.provision_status":
            record = self.provision.get()
            if record and record["status"] in ("queued", "running"):
                active = self.provision_probe(record["ticket"])
                if active is False and self.provision.clock() - record["updated"] >= 10:
                    try:
                        record = self.provision.transition(record["ticket"], record["status"], "failed",
                                                           "provision_unconfirmed")
                    except ProvisionError:
                        record = self.provision.get()
            if record:
                record = {key: record[key] for key in ("module", "status", "code", "updated")}
            return {"job": record}
        if method == "core.provision_start":
            record = self.provision.queue(params["module"])
            try:
                self.provision_launch(record["ticket"])
            except (ProvisionError, OSError, subprocess.SubprocessError) as exc:
                code = 'provision_busy' if isinstance(exc, ProvisionError) and str(exc) == 'provision_busy' else 'provision_unconfirmed'
                self.provision.transition(record["ticket"], "queued", "failed", code)
                raise ProvisionError(code) from None
            return {"module": record["module"], "status": "queued"}
        if method == "core.github":
            return self.github.prepare(self.store, params["tag"])
        if method == "core.release_check":
            return {"checked": release_poll.refresh(source=self.github)}
        if method == "core.discard":
            self.store.discard(params["ticket"])
            return {"discarded": True}
        if method == "core.reconcile":
            ticket = params["ticket"]
            with self.store.locked():
                record = self.store.record(ticket)
                if (record["status"] not in ("queued", "running") or self.store.clock() - record["updated"] < 10
                        or self.probe(ticket) is not False):
                    raise UpdateStoreError("core_update_busy")
                self.store.set_status(ticket, "failed")
            return {"status": "failed"}
        ticket = params["ticket"]
        with self.store.locked():
            record = self.store.record(ticket)
            if record["status"] != "ready" or self.store.clock() - record["created"] >= LIFETIME:
                raise UpdateStoreError("core_not_ready")
            current = installed_version(self.store.live)
            if current is not None and stable_version(record["version"]) <= stable_version(current):
                raise UpdateStoreError("core_version_not_newer")
            self.store.set_status(ticket, "queued")
        try:
            self.launch(ticket)
        except (OSError, ValueError, subprocess.SubprocessError):
            with self.store.locked():
                if self.store.record(ticket)["status"] == "queued":
                    self.store.set_status(ticket, "ready")
            raise UpdateStoreError("core_start_unavailable") from None
        return {"ticket": ticket, "status": "queued"}

    def handle(self, connection):
        connection.settimeout(12)
        try:
            _, uid, _ = _PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER.size))
            if uid != self.uid:
                raise UpdateStoreError("forbidden")
            with connection.makefile("rb") as stream:
                line = stream.readline(SSH_MAX_REQUEST + 1)
                if len(line) > SSH_MAX_REQUEST or not line.endswith(b"\n"):
                    raise UpdateStoreError("invalid_request")
                request = json_object(line)
                if len(line) > 4096 and request.get("method") != "ssh.import":
                    raise UpdateStoreError("invalid_request")
                result = self.dispatch(request, stream)
            response = {"ok": True, "result": result}
        except (PackageError, UpdateStoreError, ProvisionError, LifecycleError) as exc:
            code = str(exc)
            response = {"ok": False, "error": code if re.fullmatch(r"[a-z0-9_]{1,64}", code) else "core_update_unavailable"}
        except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError, RecursionError):
            response = {"ok": False, "error": "core_update_unavailable"}
        try:
            connection.sendall(json.dumps(response, separators=(",", ":")).encode() + b"\n")
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--web-uid", type=int, required=True)
    options = parser.parse_args()
    with socket.socket(fileno=0) as connection:
        PortalUpdateApplication(options.web_uid, PortalUpdateStore(options.web_uid)).handle(connection)


if __name__ == "__main__":
    main()
