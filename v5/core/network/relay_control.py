"""Закрытая конфигурация маршрутизации и безопасное представление для портала."""

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import fcntl
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import time

from v5.core.private_files import private_directory, read_private, write_private

from .geodata import MAX_DATA, load_sites, match_ips
from .relay_nft import ClientScope
from . import relay_lists
from .relay_policy import A, BLOCK, ExitGroup, Policy, Rule
from .relay_ssh_scope import identity_list, selections

ENROLLMENT = Path("/etc/kvn-v5/relay/enrollment.json")
PROVISION = Path("/var/lib/kvn-v5/provision")
MAX_RULES = 2300
DEFAULT_RULES = "a: geoip:ru geosite:category-ru domain:ru domain:рф"
CLIENT_INTERFACES = ("wg0", "awg0")
_ID = re.compile(r"[a-z][a-z0-9-]{0,15}", re.ASCII)
_TUN = re.compile(r"tun[4-7][0-9]", re.ASCII)


@contextmanager
def enrollment_lock(path):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    private_directory(path.parent)
    fd = os.open(path.parent / "enrollment.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
    with os.fdopen(fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


@dataclass(frozen=True, slots=True)
class Peer:
    id: str
    device: str
    probe: str
    port: int

    def __post_init__(self):
        if (not isinstance(self.id, str) or not _ID.fullmatch(self.id)
                or not isinstance(self.device, str) or not _TUN.fullmatch(self.device)
                or not isinstance(self.probe, str) or "%" in self.probe
                or type(self.port) is not int or not 0 <= self.port <= 65535):
            raise ValueError("Неверная карточка туннеля")
        address = ip_address(self.probe)
        if address.is_unspecified or address.is_loopback or address.is_multicast:
            raise ValueError("Неверный адрес проверки туннеля")

    @property
    def unit(self):
        return "portal-relay-" + self.id + ".service"


@dataclass(frozen=True, slots=True)
class Enrollment:
    peers: tuple[Peer, ...]
    scope: ClientScope | None
    dns: dict | None
    geo: dict


def local_enrollment():
    """Пустая регистрация для локальных правил; чтение не создаёт файлов."""
    return Enrollment((), None, None, {})


def enrollment_document(path):
    try:
        return json.loads(read_private(path, 16384))
    except FileNotFoundError:
        return {"peers": [], "scope": {"interfaces": [], "uids": []}, "dns": None, "geo": {}}


def enrollment(path=ENROLLMENT):
    try:
        doc = json.loads(read_private(path, 16384))
    except FileNotFoundError:
        return None
    if (type(doc) is not dict or set(doc) != {"peers", "scope", "dns", "geo"}
            or type(doc["peers"]) is not list or len(doc["peers"]) > 8
            or type(doc["scope"]) is not dict or set(doc["scope"]) != {"interfaces", "uids"}
            or any(type(doc["scope"][field]) is not list for field in ("interfaces", "uids"))
            or type(doc["geo"]) is not dict or not doc["geo"].keys() <= {"geoip", "geosite"}
            or doc["dns"] is not None and type(doc["dns"]) is not dict):
        raise ValueError("Неверный файл регистрации маршрутизации")
    if any(type(row) is not dict or set(row) != {"id", "device", "probe", "port"} for row in doc["peers"]):
        raise ValueError("Неверная карточка туннеля")
    peers = tuple(Peer(**row) for row in doc["peers"])
    if len({row.id for row in peers}) != len(peers) or len({row.device for row in peers}) != len(peers):
        raise ValueError("Повторяется имя или интерфейс туннеля")
    for row in doc["geo"].values():
        if (type(row) is not dict or set(row) not in ({"sha256", "version"}, {"sha256", "version", "source"})
                or row.get("source", "legacy") not in ("legacy", "upload", "loyalsoldier")
                or not isinstance(row["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"], re.ASCII)
                or not isinstance(row["version"], str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", row["version"], re.ASCII)):
            raise ValueError("Неверные метаданные геобазы")
    scope = (ClientScope(tuple(doc["scope"]["interfaces"]), tuple(doc["scope"]["uids"]))
             if any(doc["scope"].values()) else None)
    return Enrollment(peers, scope, doc["dns"], doc["geo"])


def parse_rules(source):
    return _parse_policy(source, ENROLLMENT)[0]


def _parse_policy(source, config):
    if not isinstance(source, str) or len(source.encode("utf-8")) > MAX_RULES:
        raise ValueError("Список правил слишком большой")
    names = {"a": A, "block": BLOCK, "tunnel": "exits"}
    keys = {"ip": "cidrs", "domain": "suffixes", "geoip": "geoip", "geosite": "geosite"}
    result = []
    fallback = None
    expanded = 0
    for number, line in enumerate(source.splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        target, sep, values = text.partition(":")
        kind = target.strip()
        enabled = not kind.startswith("!")
        args = {key: [] for key in keys.values()}
        try:
            if kind == "default" and sep and fallback is None:
                fallback = names[values.strip()]
                continue
            if not sep or len(result) >= 32:
                raise ValueError
            tokens = []
            for item in values.split():
                if item.startswith("list:"):
                    name = item[5:]
                    if not relay_lists.NAME.fullmatch(name):
                        raise ValueError
                    tokens.extend(relay_lists.load(config, name))
                else:
                    tokens.append(item)
                if expanded + len(tokens) > relay_lists.MAX_ITEMS:
                    raise ValueError
            expanded += len(tokens)
            for token in tokens:
                key, separator, value = token.partition(":")
                if not separator or not value:
                    raise ValueError
                args[keys[key]].append(value)
            result.append(Rule(names[kind.removeprefix("!")], enabled=enabled,
                               **{key: tuple(value) for key, value in args.items()}))
        except (KeyError, ValueError) as exc:
            raise ValueError(f"Строка {number}: неверное правило") from exc
    return tuple(result), fallback


def client_assignment(value):
    if (type(value) is not dict or set(value) != {"interfaces", "xray", "ssh"}
            or type(value["interfaces"]) is not list
            or any(item not in CLIENT_INTERFACES for item in value["interfaces"])
            or len(set(value["interfaces"])) != len(value["interfaces"]) or type(value["xray"]) is not bool):
        raise ValueError("Некорректный выбор клиентских входов")
    ssh = sorted(identity_list(value["ssh"]), key=lambda item: item["login"])
    if len({item["uid"] for item in ssh}) != len(ssh):
        raise ValueError("SSH-учётки должны использовать собственные UID")
    return {"interfaces": [item for item in CLIENT_INTERFACES if item in value["interfaces"]],
            "xray": value["xray"], "ssh": ssh}


def has_sources(enrolled, clients):
    legacy = enrolled.scope
    if clients is None:
        return legacy is not None
    return bool(any(clients.values()) or (legacy and
                (legacy.uids or any(name not in CLIENT_INTERFACES for name in legacy.interfaces))))


def settings(source, priority, enabled, enrolled, *, clients=None, local=False, config=ENROLLMENT):
    rows, fallback = _parse_policy(source, config)
    if not isinstance(priority, str) or len(priority) > 160 or type(enabled) is not bool:
        raise ValueError("Неверные параметры маршрутизации")
    selected = tuple(item for item in re.split(r"[,\s]+", priority.strip()) if item)
    known = tuple(peer.id for peer in enrolled.peers)
    if type(local) is not bool:
        raise ValueError("Неизвестный режим маршрутизации")
    local = not known or (local and not selected)
    if len(selected) != len(set(selected)) or not set(selected) <= set(known) or enabled and not (local or selected):
        raise ValueError("Укажите неповторяющиеся зарегистрированные выходы")
    if local and (fallback == "exits" or any(row.target == "exits" for row in rows)):
        raise ValueError("Для действия «В туннель» укажите хотя бы один подключённый выход")
    if clients is not None:
        clients = client_assignment(clients)
    if enabled and not has_sources(enrolled, clients):
        raise ValueError("Сначала выделите входы клиентского трафика")
    groups = () if local else (ExitGroup("exits", selected or known),)
    policy = Policy(rows, groups, fallback or (A if local else "exits"))
    result = {"rules": source, "priority": ", ".join(selected), "enabled": enabled}
    if local:
        result["local"] = True
    if clients is not None:
        result["clients"] = clients
    return result, policy


def auto_status(config):
    try:
        record = json.loads(read_private(config.parent / "geo-auto.json", 1024))
    except (FileNotFoundError, ValueError):
        return {}
    if not isinstance(record, dict):
        return {}
    return {"enabled": record.get("enabled") is True,
            "checked": record.get("checked") if type(record.get("checked")) is int else None,
            "ok": record.get("ok") is True}


class RelayStore:
    def __init__(self, root=PROVISION, config=ENROLLMENT):
        self.root, self.config = root, config
        self._parsed = None

    def _read(self, name, default):
        try:
            data = json.loads(read_private(self.root / name, 16384))
        except FileNotFoundError:
            return default
        if type(data) is not dict:
            raise ValueError("Файл состояния повреждён")
        return data

    def desired(self, enrolled):
        state = self._read("relay-settings.json", {"rules": DEFAULT_RULES if enrolled.peers else "",
                           "priority": ", ".join(peer.id for peer in enrolled.peers), "enabled": False})
        # Набор под существующим именем неизменяем, пока на него ссылаются правила.
        token = None
        if "list:" in str(state.get("rules")):
            try:
                token = (self.config.parent / "lists").stat().st_mtime_ns
            except FileNotFoundError:
                pass
        if self._parsed and (state, enrolled, token) == self._parsed[:3]:
            return self._parsed[3]
        result = settings(state.get("rules"), state.get("priority"), state.get("enabled"), enrolled,
                          clients=state.get("clients"), local=state.get("local", False), config=self.config)
        self._parsed = state, enrolled, token, result
        return result

    def data(self, enrolled, policy, kind, parser):
        tags = frozenset(key for rule in policy.rules if rule.enabled for key in getattr(rule, kind))
        if not tags:
            return {}
        if kind not in enrolled.geo:
            raise ValueError("Не установлена геобаза")
        digest = enrolled.geo[kind]["sha256"]
        try:
            data = read_private(self.config.parent / "geodata" / (f"{kind}-{digest}.dat"), MAX_DATA)
        except FileNotFoundError:
            data = read_private(self.config.parent / (kind + ".dat"), MAX_DATA)
        return parser(data, tags, digest)

    def preview(self, *, address, name, revision, rules=None, priority=None):
        if (type(address) is not str or len(address) > 45 or "%" in address
                or type(name) is not str or len(name) > 254 or not (address or name)):
            raise ValueError("Укажите IP или доменное имя")
        enrolled = enrollment(self.config) or local_enrollment()
        state, policy = self.desired(enrolled)
        if self.revision(state) != revision:
            raise ValueError("Правила изменились; обновите страницу")
        if rules is not None:
            _, policy = settings(rules, priority, False, enrolled, local=state.get("local", False), config=self.config)
        ip = ip_address(address) if address else None
        ips = self.data(enrolled, policy, "geoip", lambda *args: match_ips(*args, ip)) if ip else {}
        sites = self.data(enrolled, policy, "geosite", load_sites) if name else {}
        observed = self.status()["observed"]
        ready = observed.get("ready", {}) if observed.get("revision") == revision and not observed["error"] else {}
        decision = policy.decide(address or None, name=name or None, client=True, ready=ready,
                                 has_ip=lambda tag, addr: ips[tag],
                                 has_domain=lambda tag, host: sites[tag].matches(host))
        target = policy.rules[decision.rule].target if decision.rule is not None else policy.default
        ipv6_unsupported = ip is not None and ip.version == 6 and target == "exits"
        return {"match": decision.rule + 1 if decision.rule is not None else None,
                "target": "tunnel" if target == "exits" else target,
                "peer": None if ipv6_unsupported else decision.peer,
                "ipv6_blocked": bool(ipv6_unsupported)}

    @staticmethod
    def revision(state):
        return sha256(json.dumps(state, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

    def status(self):
        enrolled = enrollment(self.config) or local_enrollment()
        state, _ = self.desired(enrolled)
        observed = self._read("relay-observed.json", {})
        now = int(time.time())
        known = {peer.id for peer in enrolled.peers}
        current = {}
        if type(observed.get("checked")) is int and 0 <= now - observed["checked"] < 90:
            raw = observed.get("ready")
            current = {"checked": observed["checked"], "armed": observed.get("armed") is True,
                       "active": observed.get("active") if isinstance(observed.get("active"), str)
                       and observed["active"] in known else None,
                       "ready": {key: value for key, value in raw.items() if key in known and type(value) is bool}
                       if type(raw) is dict else {},
                       "error": observed.get("error") == "apply_failed", "dns": observed.get("dns") is True,
                       "revision": observed.get("revision") if isinstance(observed.get("revision"), str)
                       and re.fullmatch(r"[0-9a-f]{64}", observed["revision"], re.ASCII) else None}
        revision = self.revision(state)
        if current.get("revision") == revision and current["armed"] and not current["error"]:
            counters = observed.get("counters")
            if type(counters) is dict:
                current["counters"] = {
                    key: {k: row[k] for k in ("packets", "bytes")}
                    for key, row in counters.items()
                    if re.fullmatch(r"default|[1-9][0-9]?", key) and type(row) is dict
                    and all(type(row.get(k)) is int and row[k] >= 0 for k in ("packets", "bytes"))
                }
        clients = state.get("clients", {"interfaces": [], "xray": False, "ssh": []})
        public = {**state}
        if "clients" in state:
            public["clients"] = {"interfaces": clients["interfaces"], "xray": clients["xray"],
                                 "ssh": [item["login"] for item in clients["ssh"]]}
        return {"enrolled": bool(enrolled.peers), "settings": public, "revision": revision, "observed": current,
                "peers": [{"id": peer.id, "interface": peer.device, "health_kind": "tun" if not peer.port else "tcp"}
                          for peer in enrolled.peers], "scoped": has_sources(enrolled, state.get("clients")),
                "legacy_interfaces": [item for item in (enrolled.scope.interfaces if enrolled.scope else ())
                                      if item in CLIENT_INTERFACES],
                "geo": {kind: row["version"] for kind, row in enrolled.geo.items()}, "dns": enrolled.dns is not None,
                "geo_details": enrolled.geo, "dns_settings": enrolled.dns,
                "lists": relay_lists.catalog(self.config),
                "auto_geo": auto_status(self.config)}

    def save(self, *, rules, priority, enabled, revision, source_edit=None, select_ssh=selections, prepare=None):
        private_directory(self.root)
        fd = os.open(self.root / "relay-settings.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
        with os.fdopen(fd, "rb") as lock, relay_lists.list_lock(self.root):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            enrolled = enrollment(self.config) or local_enrollment()
            current, _ = self.desired(enrolled)
            if self.revision(current) != revision:
                raise ValueError("Настройки изменились: обновите страницу")
            clients = current.get("clients")
            if source_edit is not None:
                if type(source_edit) is not dict or set(source_edit) != {"interfaces", "xray", "ssh"}:
                    raise ValueError("Некорректный выбор клиентских входов")
                clients = client_assignment({**source_edit, "ssh": list(select_ssh(source_edit["ssh"]))})
                # Снятие последнего источника выключает только применение правил, не их содержимое.
                enabled = enabled and has_sources(enrolled, clients)
            candidate, _ = settings(rules, priority, enabled, enrolled, clients=clients,
                                    local=current.get("local", False), config=self.config)
            with prepare(current, candidate) if prepare is not None else nullcontext():
                write_private(self.root / "relay-settings.json", json.dumps(candidate, ensure_ascii=False).encode("utf-8"))
        return {"saved": True}
