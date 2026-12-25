"""Явные административные операции над геобазами и закрытым DNS."""

from ipaddress import ip_address, ip_network
import json
import os
import sys

from v5.core.packages.manifest import PackageError
from v5.core.private_files import write_private

from .geodata import MAX_DATA
from .relay_control import RelayStore, enrollment, enrollment_document, enrollment_lock, local_enrollment
from .relay_dns import dns_available
from .relay_geodata import download, publish
from . import relay_lists

MAX_HEADER = 8192
_LAN = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def _closed(network):
    return network.is_loopback or any(network.version == lane.version and network.subnet_of(lane) for lane in _LAN)


def dns_settings(form):
    fields = {"listen", "upstream", "port", "sources"}
    if (type(form) is not dict or form.keys() != fields
            or any(type(form[key]) is not str for key in ("listen", "upstream", "sources"))
            or any(len(form[key]) > 45 or "%" in form[key] for key in ("listen", "upstream"))
            or type(form["port"]) is not int or not 1 <= form["port"] <= 65535 or len(form["sources"]) > 1024):
        raise ValueError("Не удалось проверить настройки DNS")
    address, upstream = ip_address(form["listen"]), ip_address(form["upstream"])
    network = ip_network(str(address))
    sources = tuple(dict.fromkeys(ip_network(item) for item in form["sources"].replace(",", " ").split()))
    if (not _closed(network) or not 1 <= len(sources) <= 16
            or any(not _closed(item) or item.version != address.version for item in sources)
            or address.is_loopback and any(not item.is_loopback for item in sources)
            or not any(address in item for item in sources)
            or upstream.is_unspecified or upstream.is_multicast or upstream.is_link_local
            or upstream == address and form["port"] == 53):
        raise ValueError("DNS должен быть привязан к своей закрытой подсети")
    return {"listen": str(address), "upstream": str(upstream), "port": form["port"], "sources": list(map(str, sources))}


def save_dns(form, *, store=None):
    store = store if store is not None else RelayStore()
    candidate = dns_settings(form) if form is not None else None
    if candidate is not None and not dns_available():
        raise ValueError("Для DNS нужен python3-dnspython")
    with enrollment_lock(store.config):
        enrolled = enrollment(store.config) or local_enrollment()
        state, policy = store.desired(enrolled)
        if candidate is None and state["enabled"] and any(
                item.enabled and (item.suffixes or item.geosite) for item in policy.rules):
            raise ValueError("Активным правилам нужен DNS")
        previous = enrollment_document(store.config)
        previous["dns"] = candidate
        write_private(store.config, json.dumps(previous, ensure_ascii=True).encode("ascii"))
    return {"saved": True}


def main():
    if os.geteuid() != 0:
        raise SystemExit(2)
    stream = sys.stdin.buffer
    try:
        raw = stream.readline(MAX_HEADER + 1)
        if not raw.endswith(b"\n") or len(raw) > MAX_HEADER:
            raise ValueError
        job = json.loads(raw)
        op = job.pop("operation")
        if op == "dns" and job.keys() == {"form"} and not stream.read(1):
            result = save_dns(job["form"])
        elif op == "auto" and job.keys() == {"enabled"} and not stream.read(1):
            from .relay_refresh import configure
            result = configure(RelayStore(), job["enabled"])
        elif op == "list" and job.keys() == {"name", "source", "url", "size"}:
            size = job["size"]
            if type(size) is not int or not 0 <= size <= relay_lists.LIMIT:
                raise ValueError
            body = stream.read(size + 1)
            if len(body) != size:
                raise ValueError
            if job["source"] == "url" and not size:
                body = relay_lists.fetch(job["url"])
            elif job["source"] == "delete" and not size:
                body = None
            elif job["source"] != "upload" or not size:
                raise ValueError
            result = relay_lists.change(RelayStore(), job["name"], body)
        elif op == "geo" and job.keys() == {"kind", "version", "digest", "size", "source"}:
            size, source = job.pop("size"), job.pop("source")
            if source == "upload" and type(size) is int and 0 < size <= MAX_DATA:
                body = stream.read(size + 1)
                if len(body) != size:
                    raise ValueError
            elif source == "loyalsoldier" and size == 0 and not stream.read(1):
                body = download(**job)
            else:
                raise ValueError
            result = publish(**job, body=body, source=source)
        else:
            raise ValueError
    except (AttributeError, OSError, TypeError, ValueError, KeyError, PackageError):
        raise SystemExit(2) from None
    sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
