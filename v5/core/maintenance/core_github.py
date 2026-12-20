"""Загрузка только пакета ядра из фиксированного GitHub Releases."""

import hashlib
import hmac
import re
import time
import unicodedata

from v5.core.packages.github import GitHubPackages, _API, _Download, _META_LIMIT, _REPO, _release_tag
from v5.core.packages.manifest import SHA256, json_value
from v5.core.release import stable_version

from .core_bundle import MAX_BUNDLE, NAME, PUBLIC_NAME
from .portal_store import UpdateStoreError

PAGE_SIZE = 20
MAX_PAGES = 3
MAX_ROWS = 32


def release_title(value, tag):
    if not isinstance(value, str):
        return tag
    title = "".join(" " if char.isspace() else char for char in value[:160]
                    if char.isspace() or not unicodedata.category(char).startswith("C"))
    return " ".join(title.split())[:100] or tag


def _asset(release, tag=None):
    if (not isinstance(release, dict) or release.get("draft") is not False or release.get("prerelease") is not False
            or not _release_tag(release.get("tag_name"))
            or tag is not None and tag != release["tag_name"] or not isinstance(release.get("assets"), list)):
        raise UpdateStoreError("core_github_metadata")
    assets = [item for item in release["assets"] if isinstance(item, dict)]
    # Старое имя остаётся допустимым для уже опубликованных выпусков.
    matches = ([item for item in assets if item.get("name") == PUBLIC_NAME]
               or [item for item in assets if item.get("name") == NAME])
    if len(matches) != 1:
        raise UpdateStoreError("core_github_asset_missing")
    asset = matches[0]
    asset_id, size, digest = asset.get("id"), asset.get("size"), asset.get("digest")
    if (asset.get("state") != "uploaded" or type(asset_id) is not int or not 0 < asset_id < 2**63
            or type(size) is not int or not 0 < size <= MAX_BUNDLE or not isinstance(digest, str)
            or not digest.startswith("sha256:") or SHA256.fullmatch(digest[7:]) is None):
        raise UpdateStoreError("core_github_metadata")
    return release["tag_name"], asset_id, size, digest[7:]


class _VerifiedDownload:
    def __init__(self, source, digest):
        self.source, self.digest, self.hasher = source, digest, hashlib.sha256()

    def read(self, amount):
        chunk = self.source.read(amount)
        if chunk:
            self.hasher.update(chunk)
        elif not hmac.compare_digest(self.hasher.hexdigest(), self.digest):
            raise UpdateStoreError("core_github_digest")
        return chunk


class GitHubCore:
    def __init__(self, transport=None):
        self.transport = transport if transport is not None else GitHubPackages()

    def _fetch(self, resource, deadline):
        if time.monotonic() > deadline:
            raise UpdateStoreError("core_github_timeout")
        with self.transport._open(f"{_API}{_REPO}/releases{resource}") as response:
            raw = bytearray()
            while True:
                if time.monotonic() > deadline:
                    raise UpdateStoreError("core_github_timeout")
                chunk = response.read1(min(65536, _META_LIMIT + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > _META_LIMIT:
                    raise UpdateStoreError("core_github_metadata")
        return json_value(bytes(raw))

    def _metadata(self, tag=None):
        if tag is not None and not _release_tag(tag):
            raise UpdateStoreError("core_github_tag")
        resource = f"/tags/{tag}" if tag is not None else "/latest"
        return _asset(self._fetch(resource, time.monotonic() + 25), tag)

    def releases(self):
        """Ограниченный список с проверкой состава ответа до записи в кэш."""
        deadline = time.monotonic() + 27
        rows = {}
        for page in range(1, MAX_PAGES + 1):
            values = self._fetch(f"?per_page={PAGE_SIZE}&page={page}", deadline)
            if not isinstance(values, list) or len(values) > PAGE_SIZE:
                raise UpdateStoreError("core_github_metadata")
            for value in values:
                try:
                    tag, _, size, _ = _asset(value)
                except UpdateStoreError:
                    continue
                rows.setdefault(tag, {"tag": tag, "title": release_title(value.get("name"), tag), "size": size})
            if len(values) < PAGE_SIZE:
                break
        return sorted(rows.values(), key=lambda row: stable_version(row["tag"][1:]), reverse=True)[:MAX_ROWS]

    def modules(self):
        """Релизы ядра могут не включать пакетов: ищем версии в стабильных выпусках."""
        from v5.core.contracts import MODULE_IDS
        from v5.core.packages.manifest import VERSION, MAX_PACKAGE, version_key
        deadline = time.monotonic() + 27
        found = {}
        for page in range(1, MAX_PAGES + 1):
            batch = self._fetch(f"?per_page={PAGE_SIZE}&page={page}", deadline)
            if not isinstance(batch, list) or len(batch) > PAGE_SIZE:
                raise UpdateStoreError("core_github_metadata")
            for entry in batch:
                if (not isinstance(entry, dict) or entry.get("draft") is not False
                        or entry.get("prerelease") is not False or not _release_tag(entry.get("tag_name"))
                        or not isinstance(entry.get("assets"), list)):
                    continue
                for asset in entry["assets"]:
                    if not isinstance(asset, dict) or asset.get("state") != "uploaded":
                        continue
                    match = re.fullmatch(r"kvn-module-([a-z0-9]+)-([0-9.]+)\.tar\.gz", str(asset.get("name")))
                    if (not match or match[1] not in MODULE_IDS or not VERSION.fullmatch(match[2])
                            or type(asset.get("size")) is not int or not 0 < asset["size"] <= MAX_PACKAGE):
                        continue
                    found.setdefault((match[1], match[2]), entry["tag_name"])
            if len(batch) < PAGE_SIZE:
                break
        return [{"module": m, "version": v, "tag": found[m, v]}
                for m, v in sorted(found, key=lambda x: version_key(x[1]), reverse=True)[:48]]

    def latest(self):
        """Прочитать только метаданные; пакет всё равно проверяется при явной загрузке."""
        return self._metadata()[0]

    def prepare(self, store, tag=None):
        version, asset_id, size, digest = self._metadata(tag)
        with self.transport._open(f"{_API}{_REPO}/releases/assets/{asset_id}", binary=True) as response:
            source = _Download(response, size, time.monotonic() + 180)
            return store.prepare(_VerifiedDownload(source, digest), size, expected_version=version[1:])
