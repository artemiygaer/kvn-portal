"""Поддерживаемые имена для администратора при неизменном контракте v5.0.10."""

import hashlib
import os
from pathlib import Path
import stat
import subprocess
from tempfile import NamedTemporaryFile

from v5.core.release import UNIT_FILES

UNIT_ROOT = Path("/etc/systemd/system")
NAMES = {f"portal-{unit.removeprefix('kvn-v5-')}": unit for unit in UNIT_FILES}
POLICY = "portal-relay-policy.service"
# Меняем только точные копии опубликованных служб, не локальные правки.
_V5010_POLICY = "04974ebd5f7a9320ccd7973f9ff0d10ec7f55baaabf3541e63197b32bd92661e"
_V510_POLICY = "133c285d177f84677b7c1d7b2e895f270723ea727cff7e6440a61176bd2e1d98"


def _safe_info(path, kind):
    info = path.lstat()
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f"Недопустимый системный файл: {path.name}")
    return info


def _plan_aliases(root):
    missing = {}
    for alias, unit in NAMES.items():
        target = root / unit
        # При атомарной установке сначала ставятся все 33 units; проверяем до записи.
        _safe_info(target, stat.S_ISREG)
        path = root / alias
        try:
            info = path.lstat()
        except FileNotFoundError:
            missing[path] = unit
            continue
        if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or os.readlink(path) not in (unit, str(target)):
            raise ValueError(f"Имя службы уже занято: {alias}")
    return missing


def _migrate_policy(root):
    path = root / POLICY
    try:
        info = _safe_info(path, stat.S_ISREG)
    except FileNotFoundError:
        info = None
    except ValueError:
        return False
    if info is not None and (not 0 < info.st_size <= 4096
                             or hashlib.sha256(path.read_bytes()).hexdigest() not in (_V5010_POLICY, _V510_POLICY)):
        return False
    sample = Path(__file__).parents[1] / "network" / (POLICY + ".conf")
    stage = None
    try:
        with NamedTemporaryFile("wb", prefix=".portal-unit-", dir=root, delete=False) as out:
            stage = Path(out.name)
            os.fchmod(out.fileno(), 0o644 if info is None else stat.S_IMODE(info.st_mode))
            out.write(sample.read_bytes())
            out.flush()
            os.fsync(out.fileno())
        if info is None:
            os.link(stage, path)
        else:
            os.replace(stage, path)
    finally:
        if stage is not None:
            stage.unlink(missing_ok=True)
    # Не перезапускаем ни политику, ни TUN: новые параметры войдут в силу
    # при штатном перезапуске политики или при следующей загрузке.
    return True


def reconcile(root=UNIT_ROOT, *, reload=None):
    _safe_info(root, stat.S_ISDIR)
    missing = _plan_aliases(root)
    added = []
    try:
        for path, target in missing.items():
            path.symlink_to(target)
            added.append(path)
        policy = _migrate_policy(root)
        if added or policy:
            (reload or _reload)()
    except (OSError, ValueError, subprocess.SubprocessError):
        for path in added:
            path.unlink(missing_ok=True)
        raise
    return len(added), policy


def _reload():
    subprocess.run(("/usr/bin/systemctl", "daemon-reload"), stdin=subprocess.DEVNULL,
                   timeout=15, check=True)


if __name__ == "__main__":
    reconcile()
    from .gateway_guard import migrate
    warning = migrate()
    if warning:
        import sys
        sys.stderr.write(warning + "\n")
