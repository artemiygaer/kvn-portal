"""Пользовательские наборы: импорт без редиректов и повторного разрешения DNS."""

from contextlib import contextmanager
import fcntl
import http.client
from ipaddress import ip_address, ip_network
import os
import re
import socket
import ssl
from urllib.parse import urlsplit

from v5.core.private_files import private_directory, read_private, write_private
from .relay_policy import domain

LIMIT = 128 * 1024
MAX_ITEMS = 4096
NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}", re.ASCII)


def fetch(url):
    if (type(url) is not str or len(url) > 1024 or not url.isascii()
            or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url):
        raise ValueError("Нужен адрес HTTPS")
    parsed = urlsplit(url)
    host = parsed.hostname
    if (parsed.scheme != "https" or not host or parsed.netloc.lower() not in (host, host + ":443")
            or parsed.fragment or domain(host) != host or "." not in host):
        raise ValueError("Нужен адрес HTTPS без пароля и нестандартного порта")
    answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    for _, _, _, _, endpoint in answers:
        ip = ip_address(endpoint[0])
        if (not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None)
                or ip.version == 6 and (ip not in ip_network("2000::/3") or ip.sixtofour or ip.teredo)
                or str(ip) == "168.63.129.16"):
            raise ValueError("Разрешены только публичные адреса")
    if not answers:
        raise ValueError("Нет адреса")
    family, kind, proto, _, endpoint = answers[0]
    client = http.client.HTTPSConnection(host, timeout=10)
    try:
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(10)
            sock.connect(endpoint)
            client.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            path = parsed.path or "/"
            client.request("GET", path + ("?" + parsed.query if parsed.query else ""))
            with client.getresponse() as response:
                if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
                    raise ValueError("Не удалось получить список")
                data = response.read(LIMIT + 1)
                if response.length or len(data) > LIMIT:
                    raise ValueError("Неверный размер ответа")
                return data
    finally:
        client.close()


def entries(body):
    if not 0 < len(body) <= LIMIT:
        raise ValueError("Превышен размер списка")
    result = {}
    for raw in body.decode("utf-8-sig").splitlines():
        value = raw.partition("#")[0].strip()
        if not value:
            continue
        if "%" in value or len(result) >= MAX_ITEMS:
            raise ValueError("Проверьте размер и формат списка")
        try:
            token = "ip:" + str(ip_network(value.removeprefix("ip:"), strict=True))
        except ValueError:
            name = domain(value.removeprefix("domain:").removeprefix("*.").removeprefix("."))
            if name.split(".")[-1].isdigit():
                raise ValueError("Некорректный адрес")
            token = "domain:" + name
        result[token] = None
    if not result:
        raise ValueError("Пустой список")
    return tuple(result)


def load(config, name):
    if not NAME.fullmatch(name):
        raise ValueError("Недопустимое имя списка")
    try:
        return entries(read_private(config.parent / "lists" / name, LIMIT))
    except FileNotFoundError as exc:
        raise ValueError("Нет списка " + name) from exc


def catalog(config):
    root = config.parent / "lists"
    return sorted(item.name for item in root.glob("*") if NAME.fullmatch(item.name))


@contextmanager
def list_lock(root, *, exclusive=False):
    # Один и тот же inode доступен и в read-only окружении службы импорта.
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_NB | (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH))
        yield
    finally:
        os.close(fd)


def change(store, name, body):
    if type(name) is not str or not NAME.fullmatch(name):
        raise ValueError("Недопустимое имя списка")
    folder = store.config.parent / "lists"
    folder.mkdir(mode=0o700, exist_ok=True)
    private_directory(folder)
    with list_lock(store.root, exclusive=True):
        if body is None:
            current = store._read("relay-settings.json", {}).get("rules", "")
            if any("list:" + name in line.partition(":")[2].split() for line in current.splitlines()):
                raise ValueError("Список используется")
            (folder / name).unlink()
        else:
            if len(catalog(store.config)) >= 16:
                raise ValueError("Достигнут предел списков")
            entries(body)
            write_private(folder / name, body, replace=False)
    return {"saved": True}
