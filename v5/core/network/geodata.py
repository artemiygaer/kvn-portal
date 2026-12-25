"""Чтение выбранных категорий GeoIP/GeoSite из ограниченного формата .dat."""

from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
import re

from .relay_policy import domain

MAX_DATA = 32 * 1024 * 1024
_TAG = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)


class GeoDataError(ValueError):
    """Отклонить базу до применения, не раскрывая её содержимое."""


def _uint(buf, offset):
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(buf):
            break
        byte = buf[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80 and value < 2**64:
            return value, offset
    raise GeoDataError("Некорректное целое поле геобазы")


def _fields(buf):
    offset = 0
    while offset < len(buf):
        key, offset = _uint(buf, offset)
        field, kind = divmod(key, 8)
        if not 1 <= field < 2**29:
            raise GeoDataError("Некорректное поле геобазы")
        if kind == 0:
            item, offset = _uint(buf, offset)
            yield field, item
            continue
        if kind == 2:
            length, offset = _uint(buf, offset)
        elif kind in (1, 5):
            length = 8 if kind == 1 else 4
        else:
            raise GeoDataError("Неподдерживаемое поле геобазы")
        end = offset + length
        if end > len(buf):
            raise GeoDataError("Геобаза оборвана")
        yield field, buf[offset:end]
        offset = end


def _text(value, limit=512):
    if not isinstance(value, memoryview) or not 1 <= len(value) <= limit:
        raise GeoDataError("Некорректная строка геобазы")
    try:
        text = value.tobytes().decode("utf-8")
    except UnicodeError as exc:
        raise GeoDataError("Некорректная кодировка геобазы") from exc
    if any(ord(char) < 32 for char in text):
        raise GeoDataError("Некорректная строка геобазы")
    return text


def _selected(data, tags, digest):
    if (not isinstance(data, bytes) or not 1 <= len(data) <= MAX_DATA or not isinstance(digest, str)
            or not _SHA.fullmatch(digest) or sha256(data).hexdigest() != digest):
        raise GeoDataError("Не совпадает SHA-256 геобазы")
    if (not isinstance(tags, frozenset) or len(tags) > 64
            or any(not isinstance(tag, str) or not _TAG.fullmatch(tag) for tag in tags)):
        raise GeoDataError("Некорректные категории геобазы")
    seen = set()
    for field, entry in _fields(memoryview(data)):
        if field != 1:
            continue
        if not isinstance(entry, memoryview):
            raise GeoDataError("Некорректная категория геобазы")
        code = next((_text(value, 64).lower() for key, value in _fields(entry) if key == 1), None)
        if code not in tags:
            continue
        if code in seen:
            raise GeoDataError("Категория геобазы повторяется")
        seen.add(code)
        yield code, entry
    if seen != tags:
        raise GeoDataError("Запрошенная категория отсутствует в геобазе")


@dataclass(frozen=True)
class DomainSet:
    suffixes: frozenset[str]
    names: frozenset[str]
    substrings: tuple[str, ...]
    patterns: tuple

    def matches(self, name):
        host = domain(name)
        labels = host.split(".")
        if host in self.names or any(".".join(labels[index:]) in self.suffixes for index in range(len(labels))):
            return True
        try:
            return any(item in host for item in self.substrings) or any(
                pattern.search(host, timeout=0.01) is not None for pattern in self.patterns)
        except TimeoutError as exc:
            raise GeoDataError("Шаблон GeoSite не уложился в лимит") from exc


def load_sites(data: bytes, tags: frozenset[str], digest: str) -> dict[str, DomainSet]:
    selected = {}
    for code, entry in _selected(data, tags, digest):
        names, suffixes, substrings, patterns = set(), set(), set(), []
        count = 0
        for key, item in _fields(entry):
            if key != 2:
                continue
            count += 1
            if count > 60_000 or not isinstance(item, memoryview):
                raise GeoDataError("Слишком большая категория GeoSite")
            fields = {k: v for k, v in _fields(item) if k in (1, 2)}
            kind, value = fields.get(1, 0), _text(fields.get(2))
            if kind == 0:
                substrings.add(value.lower())
            elif kind in (2, 3):
                (suffixes if kind == 2 else names).add(domain(value))
            elif kind == 1 and len(patterns) < 64:
                try:
                    import regex
                except ImportError as exc:
                    raise GeoDataError("Для регулярных выражений GeoSite нужен python3-regex") from exc
                try:
                    patterns.append(regex.compile(value))
                except regex.error as exc:
                    raise GeoDataError("Неподдерживаемый шаблон GeoSite") from exc
            else:
                raise GeoDataError("Неподдерживаемое условие GeoSite")
        if not count:
            raise GeoDataError("Категория GeoSite пуста")
        selected[code] = DomainSet(frozenset(suffixes), frozenset(names), tuple(sorted(substrings)), tuple(patterns))
    return selected


def _ranges(entry):
    count = 0
    for key, item in _fields(entry):
        if key == 3 and item != 0:
            raise GeoDataError("Инверсные категории GeoIP не поддерживаются")
        if key != 2:
            continue
        count += 1
        if count > 100_000 or not isinstance(item, memoryview):
            raise GeoDataError("Слишком большая категория GeoIP")
        # Обычный CIDR в protobuf: bytes ip (4/16 байт), затем однобайтный префикс.
        if len(item) in (8, 20) and item[0] == 10 and item[1] == len(item) - 4 and item[-2] == 16 and item[-1] < 128:
            address, prefix = item[2:-2], item[-1]
        else:
            fields = dict(_fields(item))
            address, prefix = fields.get(1), fields.get(2, 0)
            if not isinstance(address, memoryview) or len(address) not in (4, 16) or type(prefix) is not int:
                raise GeoDataError("Некорректный адрес GeoIP")
        shift = len(address) * 8 - prefix
        if shift < 0 or int.from_bytes(address, "big") & ((1 << shift) - 1):
            raise GeoDataError("Некорректная сеть GeoIP")
        yield address, prefix
    if not count:
        raise GeoDataError("Категория GeoIP пуста")


def load_ips(data: bytes, tags: frozenset[str], digest: str) -> dict[str, tuple[str, ...]]:
    return {code: tuple(f"{ip_address(raw.tobytes())}/{prefix}" for raw, prefix in _ranges(entry))
            for code, entry in _selected(data, tags, digest)}


def match_ips(data, tags, digest, address):
    """Проверить один IP без построения всех строк CIDR. Проверяем и хвост после совпадения."""
    expected, width = int(address), len(address.packed)
    selected = {}
    for code, entry in _selected(data, tags, digest):
        matched = False
        for raw, prefix in _ranges(entry):
            if not matched and len(raw) == width:
                matched = (int.from_bytes(raw, "big") ^ expected) >> (8 * width - prefix) == 0
        selected[code] = matched
    return selected
