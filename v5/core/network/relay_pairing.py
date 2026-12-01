"""Открытые приглашения SSH TUN: строгая схема, срок действия и pin ключей."""

import base64
from hashlib import sha256
import hmac
from ipaddress import IPv4Address, IPv4Network
import json
import re
import secrets
import time

from v5.core.packages.manifest import json_object

from .ssh_tun import ed25519, validate_port

TTL = 3600
PEER_ID = re.compile(r"[a-z][a-z0-9-]{0,15}", re.ASCII)
NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
NET = IPv4Network("10.249.0.0/16")
OFFER = {"kind", "id", "created", "from", "to", "port", "network", "key"}
ANSWER = {"kind", "id", "offer", "tun", "key"}


class PairInputError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def ipv4(value):
    if not isinstance(value, str) or len(value) > 15:
        raise ValueError("Нужен IPv4 узла")
    address = IPv4Address(value)
    if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local:
        raise ValueError("Недопустимый IPv4 узла")
    return str(address)


def wire(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def fingerprint(key):
    body = base64.b64decode(ed25519(key).split()[1], validate=True)
    return "SHA256:" + base64.b64encode(sha256(body).digest()).decode("ascii").rstrip("=")


def _check_fingerprint(key, pin):
    if not isinstance(pin, str) or not pin.isascii() or not hmac.compare_digest(fingerprint(key), pin.strip()):
        raise PairInputError("fingerprint", "Отпечаток открытого ключа не совпадает")


def _object(source, fields, kind):
    if not isinstance(source, str) or not 1 <= len(source) <= 1400 or not source.isascii():
        raise ValueError("Некорректный код обмена")
    result = json_object(source.encode("ascii"))
    if (result.keys() != fields or result["kind"] != kind or not isinstance(result["id"], str)
            or not NONCE.fullmatch(result["id"])):
        raise ValueError("Некорректный код обмена")
    ed25519(result["key"])
    return result


def invitation(key, source, target, port_number, *, clock=time.time):
    if ipv4(source) == ipv4(target):
        raise ValueError("Узлы A и B должны иметь разные адреса")
    prefix = IPv4Network((int(NET.network_address) + secrets.randbelow(16384) * 4, 30))
    return {"kind": "portal-ssh-tun-offer/1", "id": secrets.token_hex(16), "created": int(clock()), "from": source,
            "to": target, "port": validate_port(port_number), "network": str(prefix), "key": ed25519(key)}


def parse_invitation(source, pin, *, clock=time.time):
    result = _object(source, OFFER, "portal-ssh-tun-offer/1")
    if type(result["created"]) is not int or not -120 <= clock() - result["created"] < TTL:
        raise PairInputError("expired", "Истёк срок приглашения")
    if ipv4(result["from"]) == ipv4(result["to"]):
        raise ValueError("Адреса A и B совпадают")
    validate_port(result["port"])
    prefix = IPv4Network(result["network"])
    if prefix.prefixlen != 30 or not prefix.subnet_of(NET):
        raise ValueError("Недопустимая сеть TUN")
    _check_fingerprint(result["key"], pin)
    return result


def response(offer, key, tun):
    if type(tun) is not int or not 40 <= tun <= 79:
        raise ValueError("Неверный интерфейс TUN")
    return {"kind": "portal-ssh-tun-answer/1", "id": offer["id"], "offer": sha256(wire(offer).encode()).hexdigest(),
            "tun": tun, "key": ed25519(key)}


def parse_response(source, pin, offer, *, clock=time.time):
    parse_invitation(wire(offer), fingerprint(offer["key"]), clock=clock)
    answer = _object(source, ANSWER, "portal-ssh-tun-answer/1")
    if answer != response(offer, answer["key"], answer["tun"]):
        raise ValueError("Ответ не относится к этому приглашению")
    _check_fingerprint(answer["key"], pin)
    return answer
