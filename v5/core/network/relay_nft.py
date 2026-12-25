"""Компиляция клиентской политики в отдельную таблицу nftables."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from ipaddress import collapse_addresses, ip_network
import re

from .nft import NftPlan, Nftables
from .relay_policy import A, BLOCK, Policy
from .relay_ssh_scope import SLICE_PATH as SSH_CGROUP

TABLE = "portal_client_routes"
_OWNER = "portal:client-routes:"
_PREFIX = f"inet {TABLE}"
MARK_MASK = "0xff000000"
GROUP_MARK_RANGE = "0x51000000-0x60000000"
RELAY_INTERFACES = "{ " + ", ".join(f'"tun{index}"' for index in range(40, 80)) + " }"
_INTERFACE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", re.ASCII)
_TUN = re.compile(r"tun[4-7][0-9]", re.ASCII)
XRAY_CGROUP = "portal.slice/portal-xray.slice"


class ClientNftables(Nftables):
    table = TABLE
    marker = re.compile(re.escape(_OWNER) + r"[0-9a-f]{64}")

    def update_egress(self, commands: bytes) -> None:
        self._call("-f", "-", data=commands)

    def counters(self):
        """Читаем только цепочку выбора, без содержимого больших наборов IP."""
        totals = {}
        for item in self._document("list", "chain", "inet", self.table, "select"):
            rule = item.get("rule", {})
            match = re.fullmatch(r"portal-hit:(default|[1-9][0-9]{0,2})", str(rule.get("comment")))
            if not match:
                continue
            for expr in rule.get("expr", ()):
                data = expr.get("counter")
                if isinstance(data, dict) and all(type(data.get(k)) is int and data[k] >= 0
                                                  for k in ("packets", "bytes")):
                    row = totals.setdefault(match[1], {"packets": 0, "bytes": 0})
                    for key in row:
                        row[key] += data[key]
        return totals


def empty_policy() -> NftPlan:
    return NftPlan((), 0, table=TABLE, owner=_OWNER)


@dataclass(frozen=True, slots=True)
class ClientScope:
    interfaces: tuple[str, ...] = ()
    uids: tuple[int, ...] = ()
    ssh_uids: tuple[int, ...] = ()
    xray: bool = False

    def __post_init__(self) -> None:
        if (not isinstance(self.interfaces, tuple) or len(self.interfaces) > 32
                or any(not isinstance(item, str) or not _INTERFACE.fullmatch(item)
                       or item == "lo" or _TUN.fullmatch(item) for item in self.interfaces)
                or len(set(self.interfaces)) != len(self.interfaces)):
            raise ValueError("Некорректные входные интерфейсы клиентов")
        if (not isinstance(self.uids, tuple) or len(self.uids) > 64
                or any(type(uid) is not int or not 100 <= uid < 2**32 - 1 for uid in self.uids)
                or len(set(self.uids)) != len(self.uids)
                or not isinstance(self.ssh_uids, tuple) or len(self.ssh_uids) > 24
                or any(type(uid) is not int or not 1000 <= uid < 60000 for uid in self.ssh_uids)
                or len(set(self.ssh_uids)) != len(self.ssh_uids) or set(self.uids) & set(self.ssh_uids)
                or type(self.xray) is not bool
                or not (self.interfaces or self.uids or self.ssh_uids or self.xray)):
            raise ValueError("Нужен выделенный клиентский интерфейс или непривилегированный UID")


@dataclass(frozen=True, slots=True)
class RouteTable:
    group: str
    mark: str
    table_id: int
    preference: int
    device: str | None

    def __post_init__(self) -> None:
        if (type(self.table_id) is not int or not 18400 <= self.table_id < 18416
                or type(self.preference) is not int or self.preference != self.table_id
                or self.mark != f"0x{(0x51 + self.table_id - 18400) << 24:08x}"
                or (self.device is not None and (not isinstance(self.device, str) or not _TUN.fullmatch(self.device)))):
            raise ValueError("Некорректные параметры таблицы выхода")

    def seed(self, family: int) -> tuple[tuple[str, ...], ...]:
        """План первого применения после проверки, что номер таблицы и priority свободны."""
        if type(family) is not int or family not in (4, 6):
            raise ValueError("Неизвестное семейство IP")
        ip = ("/usr/sbin/ip", f"-{family}")
        table = str(self.table_id)
        # Ядро не должно продолжать поиск по main, даже если TUN исчез.
        return (ip + ("route", "replace", "unreachable", "default", "table", table, "metric", "32767"),
                ip + ("rule", "add", "priority", str(self.preference), "fwmark", f"{self.mark}/{MARK_MASK}",
                      "lookup", table))

    def select(self, family: int) -> tuple[str, ...]:
        if type(family) is not int or family not in (4, 6):
            raise ValueError("Неизвестное семейство IP")
        base = ("/usr/sbin/ip", f"-{family}", "route", "replace")
        table = ("table", str(self.table_id), "metric", "10")
        if self.device is None or family == 6:
            return (*base, "unreachable", "default", *table)
        return (*base, "default", "dev", self.device, *table)


def tables(policy: Policy, interfaces: Mapping[str, str], ready: Mapping[str, bool]) -> tuple[RouteTable, ...]:
    """Одна таблица на группу; для пустой группы нет обычного маршрута."""
    required = {peer for group in policy.groups for peer in group.peers}
    if (not required <= interfaces.keys()
            or any(not isinstance(interfaces[peer], str) or not _TUN.fullmatch(interfaces[peer]) for peer in required)
            or len({interfaces[peer] for peer in required}) != len(required)):
        raise ValueError("Выходам нужны уникальные управляемые TUN-интерфейсы")
    return tuple(RouteTable(group.id, f"0x{(0x51 + index) << 24:08x}", 18400 + index, 18400 + index,
                            next((interfaces[peer] for peer in group.peers if ready.get(peer) is True), None))
                 for index, group in enumerate(policy.groups))


def compile_policy(policy: Policy, scope: ClientScope, routes: tuple[RouteTable, ...],
                   geoip: Mapping[str, Iterable[str]]) -> NftPlan:
    """Список правил компилируется без доступа к сети. DNS-наборы пополняются отдельно."""
    if not isinstance(scope, ClientScope) or len(routes) != len(policy.groups):
        raise ValueError("Неполный план выхода")
    for index, (route, group) in enumerate(zip(routes, policy.groups)):
        if (not isinstance(route, RouteTable) or route.group != group.id
                or route.mark != f"0x{(0x51 + index) << 24:08x}"
                or (route.device is not None and (not isinstance(route.device, str) or not _TUN.fullmatch(route.device)))):
            raise ValueError("Некорректный маршрут выхода")
    by_group = {route.group: route for route in routes}
    commands = [f"add chain {_PREFIX} select", f"add chain {_PREFIX} incoming {{ type filter hook prerouting priority mangle; }}",
                f"add chain {_PREFIX} local {{ type route hook output priority mangle; }}",
                f"add chain {_PREFIX} guard {{ type filter hook postrouting priority -110; }}",
                f"add chain {_PREFIX} source {{ type nat hook postrouting priority srcnat; }}"]
    rules = [f"add rule {_PREFIX} incoming ct direction reply return", f"add rule {_PREFIX} local ct direction reply return",
             f"add rule {_PREFIX} select fib daddr type local return"]
    if scope.interfaces:
        devices = ", ".join(f'"{item}"' for item in scope.interfaces)
        rules.append(f"add rule {_PREFIX} incoming iifname {{ {devices} }} jump select")
        # Подтверждение выбранного TUN для собственного firewall WG/AWG, до его цепочки forward.
        commands.append(f"add chain {_PREFIX} transit {{ type filter hook forward priority -10; }}")
    if scope.uids:
        uids = ", ".join(str(uid) for uid in scope.uids)
        rules.append(f"add rule {_PREFIX} local meta skuid {{ {uids} }} jump select")
    if scope.ssh_uids:
        uids = ", ".join(str(uid) for uid in scope.ssh_uids)
        rules.append(f'add rule {_PREFIX} local meta skuid {{ {uids} }} socket cgroupv2 level 2 "{SSH_CGROUP}" jump select')
    if scope.xray:
        rules.append(f'add rule {_PREFIX} local socket cgroupv2 level 2 "{XRAY_CGROUP}" jump select')

    def action(target: str) -> str:
        if target == A:
            return "return"
        if target == BLOCK:
            return "drop"
        return f"meta mark set (meta mark & 0x00ffffff) | {by_group[target].mark} return"

    for index, rule in enumerate(policy.rules):
        if not rule.enabled:
            continue
        values = [ip_network(item) for item in rule.cidrs]
        try:
            for tag in rule.geoip:
                for entry in geoip[tag]:
                    values.append(ip_network(entry, strict=True))
                    if len(values) > 100_000:
                        raise ValueError("Слишком большая геобаза правила")
        except KeyError as exc:
            raise ValueError("Категория GeoIP не найдена") from exc
        for version, family in ((4, "ip"), (6, "ip6")):
            nets = tuple(collapse_addresses(item for item in values if item.version == version))
            if nets:
                name = f"ip_{index}_{version}"
                commands.append(f"add set {_PREFIX} {name} {{ type ipv{version}_addr; flags interval; }}")
                for start in range(0, len(nets), 256):
                    elements = ", ".join(map(str, nets[start:start + 256]))
                    commands.append(f"add element {_PREFIX} {name} {{ {elements} }}")
                rules.append(f'add rule {_PREFIX} select {family} daddr @{name} counter {action(rule.target)} '
                             f'comment "portal-hit:{index + 1}"')
            if rule.suffixes or rule.geosite:
                name = f"dns_{index}_{version}"
                commands.append(f"add set {_PREFIX} {name} {{ type ipv{version}_addr; flags timeout; timeout 15m; size 8192; }}")
                rules.append(f'add rule {_PREFIX} select {family} daddr @{name} counter {action(rule.target)} '
                             f'comment "portal-hit:{index + 1}"')
    rules.append(f'add rule {_PREFIX} select counter {action(policy.default)} comment "portal-hit:default"')
    for index, route in enumerate(routes):
        # Смена активного интерфейса не пересоздаёт DNS-наборы.
        name = f"allowed_{index}"
        commands.append(f"add set {_PREFIX} {name} {{ type ifname; size 1; }}")
        condition = f"meta mark & {MARK_MASK} == {route.mark}"
        rules.append(f"add rule {_PREFIX} guard {condition} oifname != @{name} drop")
        if scope.interfaces:
            rules.append(f"add rule {_PREFIX} transit iifname {{ {devices} }} ct direction original "
                         f"{condition} oifname @{name} ct mark set (ct mark & 0x00ffffff) | {route.mark}")
        # Выходной узел принимает только адрес парного конца TUN, не сети клиентов A.
        rules.append(f"add rule {_PREFIX} source {condition} oifname @{name} masquerade")
    return NftPlan(tuple(commands + rules), len(rules), table=TABLE, owner=_OWNER)


def select_egress(policy: Policy, routes: tuple[RouteTable, ...]) -> bytes:
    """Заменить разрешённые выходы атомарно, не трогая наборы GeoSite/DNS."""
    if len(routes) != len(policy.groups):
        raise ValueError("Неполный план выхода")
    commands = []
    for index, (route, group) in enumerate(zip(routes, policy.groups)):
        if (not isinstance(route, RouteTable) or route.group != group.id
                or (route.device is not None and (not isinstance(route.device, str) or not _TUN.fullmatch(route.device)))):
            raise ValueError("Некорректный маршрут выхода")
        set_name = f"allowed_{index}"
        commands.append(f"flush set {_PREFIX} {set_name}")
        if route.device is not None:
            commands.append(f'add element {_PREFIX} {set_name} {{ "{route.device}" }}')
    return ("\n".join(commands) + "\n").encode("ascii")
