"""Закрытый резолвер: публикует DNS-наборы до возврата ответа клиенту."""

from ipaddress import ip_address, ip_network
import socket
import socketserver
import struct
from threading import Lock, Thread
import time

from .geodata import GeoDataError
from .relay_nft import TABLE
from .relay_policy import domain

MAX_TTL = 900
MAX_LEARNED = 4096


class DNSBook:
    def __init__(self, policy, geosite, publish, *, clock=time.monotonic):
        self.rules = tuple((index, rule) for index, rule in enumerate(policy.rules)
                           if rule.enabled and (rule.suffixes or rule.geosite))
        if any(tag not in geosite for _, rule in self.rules for tag in rule.geosite):
            raise GeoDataError("Нет данных для правила GeoSite")
        self.geosite, self.publish, self.clock = geosite, publish, clock
        self.suffixes = {index: frozenset(rule.suffixes) for index, rule in self.rules}
        self.learned = {}
        self.lock = Lock()

    def observe(self, queried: str, addresses: tuple[str, ...], ttl: int):
        if type(ttl) is not int or ttl < 0 or len(addresses) > 256:
            raise ValueError("Некорректный ответ DNS")
        host = domain(queried)
        ips = tuple(ip_address(item) for item in addresses)
        ttl = max(1, min(ttl, MAX_TTL))
        parts = host.split(".")
        suffixes = {".".join(parts[i:]) for i in range(len(parts))}
        matches = [index for index, rule in self.rules
                   if (not self.suffixes[index].isdisjoint(suffixes)
                       or any(self.geosite[tag].matches(host) for tag in rule.geosite))]
        if not matches or not ips:
            return ttl
        with self.lock:
            now = int(self.clock())
            state = {key: expiry for key, expiry in self.learned.items() if expiry > now}
            changed = set()
            for index in matches:
                for address in ips:
                    if address.is_multicast or address.is_unspecified or address.is_loopback or address.is_link_local:
                        continue
                    key = (index, address.version, address)
                    if state.get(key, 0) < now + ttl:
                        changed.add(key[:2])
                        state[key] = now + ttl
            if len(state) > MAX_LEARNED:
                raise GeoDataError("Лимит адресов управляемого DNS исчерпан")
            commands = []
            for index, version in sorted(changed):
                name = f"inet {TABLE} dns_{index}_{version}"
                commands.append(f"flush set {name}")
                entries = [f"{address} timeout {expiry - now}s" for (rule, family, address), expiry in state.items()
                           if (rule, family) == (index, version)]
                for start in range(0, len(entries), 128):
                    batch = ", ".join(entries[start:start + 128])
                    commands.append(f"add element {name} {{ {batch} }}")
            if commands:
                self.publish(("\n".join(commands) + "\n").encode("ascii"))
            self.learned = state
        return ttl


class ManagedDNS:
    def __init__(self, book: DNSBook, upstream: str, sources: tuple[str, ...], *, port=53, resolver=None):
        self.book, self.upstream = book, str(ip_address(upstream))
        self.sources = tuple(ip_network(item, strict=True) for item in sources)
        if (not self.sources or len(self.sources) > 32 or any(not net.is_private or net.prefixlen == 0 for net in self.sources)
                or type(port) is not int or not 1 <= port <= 65535):
            raise ValueError("DNS должен быть ограничен закрытыми клиентскими сетями")
        self.port, self.resolver = port, resolver

    def permits(self, address):
        return any(ip_address(address) in net for net in self.sources)

    def answer(self, wire, address, *, tcp=False):
        if not self.permits(address) or not 12 <= len(wire) <= 4096:
            return None
        import dns.exception
        import dns.flags
        import dns.message
        import dns.opcode
        import dns.query
        import dns.rcode
        import dns.rdataclass
        import dns.rdatatype

        try:
            query = dns.message.from_wire(wire)
        except dns.exception.DNSException:
            return None
        if (query.flags & dns.flags.QR or query.opcode() != dns.opcode.QUERY or len(query.question) != 1
                or query.question[0].rdclass != dns.rdataclass.IN or query.tsig is not None):
            return None
        try:
            if self.resolver is not None:
                response = self.resolver(query)
            else:
                response, _ = dns.query.udp_with_fallback(query, self.upstream, port=self.port, timeout=2)
            if not query.is_response(response):
                raise ValueError("DNS вернул ответ на другой запрос")
            question = query.question[0]
            if (response.rcode() == dns.rcode.NOERROR and not response.flags & dns.flags.TC
                    and question.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA)):
                chain = response.resolve_chaining()
                if chain.answer is not None and chain.answer.rdtype == question.rdtype:
                    # Дополнительная секция и чужие RR не определяют маршрут.
                    addresses = tuple(item.address for item in chain.answer)
                    limit = self.book.observe(question.name.to_text(), addresses, chain.minimum_ttl)
                    for rrset in response.answer:
                        rrset.ttl = min(rrset.ttl, limit)
        except (dns.exception.DNSException, OSError, ValueError):
            response = dns.message.make_response(query)
            response.set_rcode(dns.rcode.SERVFAIL)
        capacity = 65535 if tcp else min(1232, max(query.payload, 512))
        return response.to_wire(max_size=capacity, prefer_truncation=not tcp)


def bind_dns(get_resolver, *, listen: str, port: int, freebind=False):
    """Занять обе выбранные привязки до смены действующего резолвера."""
    resolver = get_resolver()
    local = ip_address(listen)
    if (not local.is_private or local.is_unspecified or local.is_multicast or "%" in listen or type(port) is not int
            or not 1 <= port <= 65535 or (str(local), port) == (resolver.upstream, resolver.port)):
        raise ValueError("Укажите отдельный закрытый адрес DNS")

    class Scoped:
        address_family = socket.AF_INET if local.version == 4 else socket.AF_INET6

        def verify_request(self, request, client_address):
            return get_resolver().permits(client_address[0])

        def server_bind(self):
            if freebind:
                # Linux: разрешить привязку до поднятия выделенного интерфейса.
                level, option = (socket.IPPROTO_IP, 15) if local.version == 4 else (socket.IPPROTO_IPV6, 78)
                self.socket.setsockopt(level, option, 1)
            super().server_bind()

    class UDP(Scoped, socketserver.UDPServer):
        max_packet_size = 4097

    class TCP(Scoped, socketserver.TCPServer):
        request_queue_size = 8
        allow_reuse_address = True

    class UDPHandler(socketserver.BaseRequestHandler):
        def handle(self):
            payload = get_resolver().answer(self.request[0], self.client_address[0])
            if payload:
                self.request[1].sendto(payload, self.client_address)

    class TCPHandler(socketserver.StreamRequestHandler):
        timeout = 2

        def handle(self):
            try:
                header = self.rfile.read(2)
                length = struct.unpack("!H", header)[0] if len(header) == 2 else 0
                if 12 <= length <= 4096:
                    payload = get_resolver().answer(self.rfile.read(length), self.client_address[0], tcp=True)
                    if payload:
                        self.wfile.write(struct.pack("!H", len(payload)) + payload)
            except OSError:
                pass

    datagrams = UDP((str(local), port), UDPHandler)
    try:
        streams = TCP((str(local), port), TCPHandler)
    except OSError:
        datagrams.server_close()
        raise
    return datagrams, streams


class DNSListener:
    def __init__(self, resolver, *, listen, port):
        self.resolver = resolver
        self.endpoint = (listen, port)
        self.servers = bind_dns(lambda: self.resolver, listen=listen, port=port, freebind=True)
        self.workers = ()

    def start(self):
        self.workers = tuple(Thread(target=server.serve_forever, kwargs={"poll_interval": .2},
                                    daemon=True, name="portal-relay-dns") for server in self.servers)
        for worker in self.workers:
            worker.start()

    def close(self):
        for index, server in enumerate(self.servers):
            if self.workers and self.workers[index].is_alive():
                server.shutdown()
            server.server_close()


def dns_available():
    try:
        from dns.message import from_wire
    except ImportError:
        return False
    return callable(from_wire)


def serve_dns(resolver: ManagedDNS, *, listen: str, port: int, ready=lambda: None):
    datagrams, streams = bind_dns(lambda: resolver, listen=listen, port=port)
    with datagrams, streams:
        worker = Thread(target=datagrams.serve_forever, daemon=True)
        worker.start()
        try:
            ready()
            streams.serve_forever()
        finally:
            datagrams.shutdown()
            worker.join(timeout=3)
