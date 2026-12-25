"""Подготовить геобазу по SHA-256, не меняя файл предыдущей ревизии."""

from hashlib import sha256
import json
import re
import time

from v5.core.packages.github import GitHubPackages
from v5.core.private_files import private_directory, read_private, write_private

from .geodata import MAX_DATA, load_ips, load_sites
from .relay_control import RelayStore, enrollment, enrollment_document, enrollment_lock, local_enrollment

KINDS = {"geoip": (load_ips, "ru"), "geosite": (load_sites, "category-ru")}
_DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)
_VERSION = re.compile(r"[a-zA-Z0-9._-]{1,64}", re.ASCII)
_RELEASE = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download"


def validated(kind, version, digest):
    if (type(kind) is not str or kind not in KINDS or type(version) is not str or not _VERSION.fullmatch(version)
            or version in (".", "..") or type(digest) is not str or not _DIGEST.fullmatch(digest)):
        raise ValueError("Недопустимый вид, версия или SHA-256 геобазы")


def download(kind, version, digest, *, transport=None):
    validated(kind, version, digest)
    net = transport if transport is not None else GitHubPackages()
    received = bytearray()
    deadline = time.monotonic() + 55
    with net._open(f"{_RELEASE}/{version}/{kind}.dat", binary=True) as response:
        while chunk := response.read1(min(65536, MAX_DATA + 1 - len(received))):
            received.extend(chunk)
            if len(received) > MAX_DATA or time.monotonic() > deadline:
                raise ValueError("Превышен размер или время загрузки геобазы")
    return bytes(received)


def _stage(kind, version, digest, body, store, source, enrolled, policy):
    validated(kind, version, digest)
    if (source not in ("upload", "loyalsoldier")
            or type(body) is not bytes or not 1 <= len(body) <= MAX_DATA or sha256(body).hexdigest() != digest):
        raise ValueError("Геобаза или SHA-256 не прошли проверку")
    parser, preset = KINDS[kind]
    selected = frozenset({preset} | {tag for rule in policy.rules if rule.enabled for tag in getattr(rule, kind)})
    parser(body, selected, digest)
    root = store.config.parent / "geodata"
    root.mkdir(mode=0o700, exist_ok=True)
    private_directory(root)
    path = root / f"{kind}-{digest}.dat"
    try:
        present = read_private(path, MAX_DATA)
        if sha256(present).hexdigest() != digest:
            raise ValueError("Повреждён существующий файл геобазы")
    except FileNotFoundError:
        prune(root, kind, enrolled.geo.get(kind, {}).get("sha256"))
        write_private(path, body, replace=False)
    return {"sha256": digest, "version": version, "source": source}


def publish(kind, version, digest, body, *, store=None, source="upload"):
    store = store if store is not None else RelayStore()
    with enrollment_lock(store.config):
        enrolled = enrollment(store.config) or local_enrollment()
        _, policy = store.desired(enrolled)
        state = enrollment_document(store.config)
        state["geo"][kind] = _stage(kind, version, digest, body, store, source, enrolled, policy)
        write_private(store.config, json.dumps(state, ensure_ascii=True).encode("ascii"))
    return {"kind": kind, "version": version, "sha256": digest}


def prune(root, kind, active):
    files = sorted((p for p in root.glob(kind + "-*.dat") if _DIGEST.fullmatch(p.stem[len(kind) + 1:])
                    and p.stem != f"{kind}-{active}"), key=lambda p: p.stat().st_mtime_ns, reverse=True)
    for path in files[1:]:
        path.unlink()
