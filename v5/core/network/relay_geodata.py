"""Подготовить геобазу по SHA-256, не меняя файл предыдущей ревизии."""

from hashlib import sha256
import json
import re

from v5.core.private_files import private_directory, read_private, write_private

from .geodata import MAX_DATA, load_ips, load_sites
from .relay_control import RelayStore, enrollment, enrollment_lock

KINDS = {"geoip": (load_ips, "ru"), "geosite": (load_sites, "category-ru")}
_DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)
_VERSION = re.compile(r"[a-zA-Z0-9._-]{1,64}", re.ASCII)


def publish(kind, version, digest, body, *, store=None):
    if (type(kind) is not str or kind not in KINDS or type(version) is not str or not _VERSION.fullmatch(version)
            or type(digest) is not str or not _DIGEST.fullmatch(digest)
            or type(body) is not bytes or not 1 <= len(body) <= MAX_DATA or sha256(body).hexdigest() != digest):
        raise ValueError("Геобаза или SHA-256 не прошли проверку")
    store = store if store is not None else RelayStore()
    parser, preset = KINDS[kind]
    with enrollment_lock(store.config):
        enrolled = enrollment(store.config)
        if enrolled is None:
            raise ValueError("Сначала зарегистрируйте выход")
        _, policy = store.desired(enrolled)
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
            write_private(path, body, replace=False)
        state = json.loads(read_private(store.config, 16384))
        state["geo"][kind] = {"sha256": digest, "version": version}
        write_private(store.config, json.dumps(state, ensure_ascii=True).encode("ascii"))
    return {"kind": kind, "version": version, "sha256": digest}
