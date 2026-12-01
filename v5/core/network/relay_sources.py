"""Подготовить только управляемые источники и пересчитать живые идентичности SSH."""

import json
from pathlib import Path
import re

from v5.core.maintenance.ssh_accounts import ROOT as SSH_ACCOUNTS
from v5.core.packages.manifest import PackageError
from v5.core.packages.status import package_status
from v5.core.private_files import private_directory, write_private

from .relay_control import CLIENT_INTERFACES
from .relay_nft import ClientScope, XRAY_CGROUP
from .relay_ssh_scope import ARMED, PORTAL_ADMIN, SLICE, SLICE_PATH, rechecked

_SYSTEMCTL = "/usr/bin/systemctl"
_CGROUPS = Path("/sys/fs/cgroup")
_DOCKER_SCOPE = re.compile(r"docker-[0-9a-f]{64}\.scope", re.ASCII)
MODULE_INTERFACES = {"wg0": "wireguard", "awg0": "amneziawg"}
_IDENTITY_FILES = (Path("/etc/passwd"), Path("/etc/group"), Path("/etc/shadow"), Path("/etc/sudoers"),
                   SSH_ACCOUNTS / "accounts.json", PORTAL_ADMIN)


def _signature(path):
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def identity_stamp():
    sudoers = Path("/etc/sudoers.d")
    try:
        files = sorted(sudoers.iterdir())[:128]
    except FileNotFoundError:
        files = ()
    return tuple(_signature(path) for path in (*_IDENTITY_FILES, sudoers, *files))


def installed_modules():
    try:
        return {row["module"] for row in package_status()["installed"] if row["module"] in
                (*MODULE_INTERFACES.values(), "xray")}
    except PackageError as exc:
        raise ValueError("Не удалось прочитать реестр установленных модулей") from exc


def ensure_module_ownership(clients, installed):
    declared = {MODULE_INTERFACES[item] for item in clients["interfaces"]}
    if clients["xray"]:
        declared.add("xray")
    if not declared <= installed:
        raise ValueError("Выбранный модуль не установлен в панели")


def resolve(legacy, clients, identities, *, installed=None):
    if clients is None:
        return legacy
    fixed = legacy.uids if legacy else ()
    if clients["xray"] and 65532 in fixed:
        raise ValueError("Широкий ручной UID конфликтует с отдельным источником Xray")
    manual = (item for item in legacy.interfaces if item not in CLIENT_INTERFACES) if legacy else ()
    interfaces = (*manual, *(name for name in clients["interfaces"] if installed is None or
                             MODULE_INTERFACES[name] in installed))
    xray = clients["xray"] and (installed is None or "xray" in installed)
    ssh_uids = tuple(item["uid"] for item in identities)
    if not (interfaces or fixed or ssh_uids or xray):
        return None
    return ClientScope(interfaces, fixed, ssh_uids, xray)


def prepare_slices(scope, run, *, cgroups=_CGROUPS):
    paths = []
    if scope.ssh_uids:
        paths.append((SLICE, SLICE_PATH))
    if scope.xray:
        paths.append(("portal-xray.slice", XRAY_CGROUP))
    if not paths:
        return
    if not (cgroups / "cgroup.controllers").is_file():
        raise ValueError("Для выбранных входов требуется cgroup v2")
    run((_SYSTEMCTL, "start", *(name for name, _ in paths)))
    if not all((cgroups / path / "cgroup.procs").is_file() for _, path in paths):
        raise ValueError("Системный источник не выделен")


def verify_xray_source(run, *, cgroups=_CGROUPS):
    status = run((_SYSTEMCTL, "is-active", "kvn-v5-module-xray.service"), check=False)
    if status.returncode != 0:
        if status.stdout.strip() not in (b"inactive", b"failed", b"unknown", b"activating"):
            raise ValueError("Не подтверждено состояние модуля Xray")
        # Невключённый модуль не даёт пакетов этому источнику.
        return
    children = (cgroups / XRAY_CGROUP).iterdir()
    if not any(_DOCKER_SCOPE.fullmatch(path.name) and (path / "cgroup.procs").read_text().strip() for path in children):
        raise ValueError("Работающий Xray не выделен: требуется штатно переприменить модуль")


class ActiveSources:
    def __init__(self, path=ARMED, *, modules=installed_modules):
        self.path = path
        self.modules = modules
        self.key = None
        self.identities = ()

    def evaluate(self, state, enrolled):
        declared = state.get("clients")
        requested = declared["ssh"] if state["enabled"] and declared else []
        key = (requested, identity_stamp()) if requested else None
        if self.key != key:
            self.identities = tuple(rechecked(requested))
            self.key = key
        if not state["enabled"]:
            return None, ()
        installed = self.modules() if declared and (declared["interfaces"] or declared["xray"]) else None
        return resolve(enrolled.scope, declared, self.identities, installed=installed), self.identities

    def publish(self, identities):
        if identities:
            private_directory(self.path.parent)
            write_private(self.path, json.dumps(identities, separators=(",", ":")).encode())
        else:
            self.path.unlink(missing_ok=True)
