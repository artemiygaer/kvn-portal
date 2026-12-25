"""Семантика правил выхода клиентов, независимая от входного протокола."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
import re

Address = IPv4Address | IPv6Address
Network = IPv4Network | IPv6Network
_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}", re.ASCII)
_GEO = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
A = "direct"
BLOCK = "block"


def domain(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 254:
        raise ValueError("Некорректное DNS-имя")
    try:
        ascii_name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Некорректное DNS-имя") from exc
    if len(ascii_name) > 253 or not all(_LABEL.fullmatch(part) for part in ascii_name.split(".")):
        raise ValueError("Некорректное DNS-имя")
    return ascii_name


def _names(values: tuple[str, ...], pattern: re.Pattern, limit: int) -> None:
    if (not isinstance(values, tuple) or len(values) > limit
            or any(not isinstance(value, str) or not pattern.fullmatch(value) for value in values)
            or len(set(values)) != len(values)):
        raise ValueError("Некорректные или повторяющиеся идентификаторы")


@dataclass(frozen=True, slots=True)
class Rule:
    target: str
    cidrs: tuple[str, ...] = ()
    suffixes: tuple[str, ...] = ()
    geoip: tuple[str, ...] = ()
    geosite: tuple[str, ...] = ()
    enabled: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.target, str) or not _ID.fullmatch(self.target) or type(self.enabled) is not bool:
            raise ValueError("Некорректный маршрут правила")
        if (not isinstance(self.cidrs, tuple) or len(self.cidrs) > 4096
                or any(not isinstance(item, str) or "%" in item for item in self.cidrs)
                or not isinstance(self.suffixes, tuple) or len(self.suffixes) > 4096):
            raise ValueError("Некорректный список адресов или доменов")
        ranges = tuple(str(ip_network(item, strict=True)) for item in self.cidrs)
        names = tuple(domain(item) for item in self.suffixes)
        _names(self.geoip, _GEO, 32)
        _names(self.geosite, _GEO, 32)
        if not (ranges or names or self.geoip or self.geosite):
            raise ValueError("У правила должно быть хотя бы одно условие")
        if len(set(ranges)) != len(ranges) or len(set(names)) != len(names):
            raise ValueError("Условия правила повторяются")
        object.__setattr__(self, "cidrs", ranges)
        object.__setattr__(self, "suffixes", names)

    def matches(self, address: Address | None, name: str | None,
                has_ip: Callable[[str, Address], bool], has_domain: Callable[[str, str], bool]) -> bool:
        # Условия одной карточки объединены через ИЛИ, а не через И.
        return (address is not None and (any(address in ip_network(item) for item in self.cidrs)
                or any(has_ip(tag, address) for tag in self.geoip))
                or name is not None and (
                    any(name == suffix or name.endswith("." + suffix) for suffix in self.suffixes)
                    or any(has_domain(tag, name) for tag in self.geosite)))


@dataclass(frozen=True, slots=True)
class ExitGroup:
    id: str
    peers: tuple[str, ...]

    def __post_init__(self) -> None:
        _names((self.id,), _ID, 1)
        _names(self.peers, _ID, 8)
        if self.id in (A, BLOCK) or not self.peers:
            raise ValueError("Группа должна содержать хотя бы один узел и иметь собственное имя")


@dataclass(frozen=True, slots=True)
class Decision:
    action: str
    rule: int | None = None
    group: str | None = None
    peer: str | None = None


@dataclass(frozen=True, slots=True)
class Policy:
    rules: tuple[Rule, ...]
    groups: tuple[ExitGroup, ...]
    default: str

    def __post_init__(self) -> None:
        if (not isinstance(self.rules, tuple) or len(self.rules) > 128
                or any(not isinstance(rule, Rule) for rule in self.rules)
                or not isinstance(self.groups, tuple) or len(self.groups) > 16
                or any(not isinstance(group, ExitGroup) for group in self.groups)):
            raise ValueError("Некорректная схема политики")
        group_ids = {group.id for group in self.groups}
        if (not isinstance(self.default, str) or self.default not in group_ids | {A, BLOCK}
                or len(group_ids) != len(self.groups)
                or any(rule.target not in group_ids | {A, BLOCK} for rule in self.rules)):
            raise ValueError("Неизвестная группа выхода")

    def decide(self, address: str | None, *, client: bool, ready: Mapping[str, bool], name: str | None = None,
               has_ip: Callable[[str, Address], bool], has_domain: Callable[[str, str], bool]) -> Decision:
        """Вне клиентского потока не применять ни открытие, ни блокировку."""
        if not client:
            return Decision("untouched")
        destination = ip_address(address) if address is not None else None
        host = domain(name) if name is not None else None
        target, matched = self.default, None
        for index, rule in enumerate(self.rules):
            if rule.enabled and rule.matches(destination, host, has_ip, has_domain):
                target, matched = rule.target, index
                break
        if target in (A, BLOCK):
            return Decision(target, matched)
        group = next(group for group in self.groups if group.id == target)
        peer = next((peer for peer in group.peers if ready.get(peer) is True), None)
        return Decision("tunnel" if peer else BLOCK, matched, group.id, peer)
