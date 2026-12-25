"""Формат геобаз и подтверждённые DNS-ответы клиентских правил."""

from hashlib import sha256
from importlib.util import find_spec
from io import BytesIO
from ipaddress import ip_address
import json
import multiprocessing
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from v5.core.network.geodata import GeoDataError, load_ips, load_sites, match_ips
from v5.core.network import relay_lists, relay_refresh
from v5.core.network.relay_control import RelayStore, enrollment
from v5.core.network.relay_geodata import download, publish
from v5.core.network.relay_dns import DNSBook, ManagedDNS, serve_dns
from v5.core.network.relay_manage import dns_settings, save_dns
from v5.core.network.relay_policy import A, ExitGroup, Policy, Rule
from v5.core.network.relay_runtime import Runtime
from v5.core.private_files import write_private


def field(tag, value):
    if isinstance(value, int):
        return bytes([tag * 8, value])
    assert len(value) < 128
    return bytes([tag * 8 + 2, len(value)]) + value


def dat(tag, *rows):
    return field(1, field(1, tag.encode()) + b"".join(field(2, row) for row in rows))


class GeoDataTests(unittest.TestCase):
    def test_preview_streams_ip_ranges_without_skipping_invalid_tail(self):
        first = field(1, ip_address("192.0.2.0").packed) + field(2, 24)
        last = field(1, ip_address("2001:db8::1").packed) + bytes([16, 128, 1])
        raw = dat("RU", first, last)
        args = raw, frozenset({"ru"}), sha256(raw).hexdigest()
        for value, expected in (("192.0.2.255", True), ("192.0.3.0", False), ("2001:db8::1", True),
                                ("2001:db8::2", False), ("::ffff:192.0.2.1", False)):
            self.assertEqual(match_ips(*args, ip_address(value)), {"ru": expected})
        for bad in (first[:-1] + bytes([33]), field(1, ip_address("192.0.2.1").packed) + field(2, 24)):
            broken = dat("RU", first, bad)
            for fn, extra in ((load_ips, ()), (match_ips, (ip_address("192.0.2.1"),))):
                with self.assertRaises(GeoDataError):
                    fn(broken, frozenset({"ru"}), sha256(broken).hexdigest(), *extra)

    def test_auto_refresh_changes_both_or_neither(self):
        ip = dat("RU", field(1, ip_address("192.0.2.0").packed) + field(2, 24))
        site = dat("CATEGORY-RU", field(1, 2) + field(2, b"example.ru"))
        with TemporaryDirectory() as work:
            path = Path(work)
            store = RelayStore(path, path / "enrollment.json")
            relay_refresh.configure(store, True)
            for content, expected in ((b"bad", False), (site, True)):
                net = Mock()
                assets = [{"name": k + ".dat", "digest": "sha256:" + sha256(v).hexdigest(), "state": "uploaded"}
                          for k, v in (("geoip", ip), ("geosite", site))]
                doc = {"draft": False, "prerelease": False, "tag_name": "20261222", "assets": assets}
                net._open.side_effect = [BytesIO(json.dumps(doc).encode()), BytesIO(ip), BytesIO(content)]
                self.assertEqual(relay_refresh.refresh(store, net), expected)
                self.assertEqual(len(store.status()["geo"]), 2 if expected else 0)
            relay_refresh.configure(store, False)
            self.assertTrue(relay_refresh.refresh(store, net))

    def test_lists_validate_public_https_and_lock_used_name(self):
        for url in ("http://example.org", "https://a:b@example.org", "https://example.org:9000"):
            with self.assertRaises(ValueError):
                relay_lists.fetch(url)
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaises(ValueError):
                relay_lists.fetch("https://example.org")
        with TemporaryDirectory() as work:
            store = RelayStore(Path(work), Path(work) / "enrollment.json")
            relay_lists.change(store, "work", "192.0.2.0/24\nпример.рф # домен".encode())
            store.save(rules="a:list:work\ndefault: block", priority="", enabled=False,
                       revision=store.status()["revision"])
            for address, name in (("192.0.2.8", ""), ("", "тест.пример.рф")):
                row = store.preview(address=address, name=name, revision=store.status()["revision"])
                self.assertEqual((row["match"], row["target"]), (1, "direct"))
            with self.assertRaises(ValueError):
                relay_lists.change(store, "work", None)
            with self.assertRaises(FileExistsError):
                relay_lists.change(store, "work", b"example.org")

    def test_publish_data_on_single_node(self):
        with TemporaryDirectory() as work:
            path = Path(work)
            store = RelayStore(path, path / "enrollment.json")
            geo = dat("RU", field(1, ip_address("192.0.2.0").packed) + field(2, 24))
            publish("geoip", "2026-12-03", sha256(geo).hexdigest(), geo, store=store)
            from unittest.mock import patch
            with patch("v5.core.network.relay_manage.dns_available", return_value=True):
                save_dns({"listen": "127.0.0.1", "port": 2053, "upstream": "9.9.9.9",
                          "sources": "127.0.0.1/32"}, store=store)
            state = store.status()
            self.assertFalse(state["enrolled"])
            self.assertTrue(state["dns"])
            self.assertIn("geoip", state["geo"])

    def test_remote_base_has_fixed_source_and_tag(self):
        body = b"fixture database"
        digest = sha256(body).hexdigest()
        transport = Mock()
        transport._open.return_value = BytesIO(body)
        self.assertEqual(download("geosite", "20261201", digest, transport=transport), body)
        transport._open.assert_called_once_with(
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/20261201/geosite.dat", binary=True)
        for invalid in ("../latest", "a%2fb", "..", "https://other.invalid"):
            with self.assertRaises(ValueError):
                download("geosite", invalid, digest, transport=transport)
        self.assertEqual(transport._open.call_count, 1)

    def test_dns_configuration_requires_an_explicit_closed_network(self):
        settings = {"listen": "10.0.8.1", "upstream": "9.9.9.9", "sources": "10.0.8.0/24", "port": 53}
        self.assertEqual(dns_settings(settings)["sources"], ["10.0.8.0/24"])
        for extra in ({"listen": "0.0.0.0"}, {"listen": "203.0.113.1"}, {"sources": "0.0.0.0/0"},
                      {"sources": "10.0.9.0/24"}, {"upstream": "224.1.1.1"}, {"upstream": "10.0.8.1"},
                      {"port": True}, {"listen": "127.0.0.1", "sources": "127.0.0.0/8 10.1.0.0/24"}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                dns_settings({**settings, **extra})

    def test_parse_cidrs_and_selected_geosite(self):
        raw = dat("RU", field(1, ip_address("192.0.2.0").packed) + field(2, 24),
                  field(1, ip_address("2001:db8::").packed) + field(2, 32))
        self.assertEqual(load_ips(raw, frozenset({"ru"}), sha256(raw).hexdigest())["ru"],
                         ("192.0.2.0/24", "2001:db8::/32"))
        data = dat("CATEGORY-RU", field(1, 2) + field(2, b"example.com"),
                   field(1, 3) + field(2, b"api.example.net"), field(2, b"marker"))
        group = load_sites(data, frozenset({"category-ru"}), sha256(data).hexdigest())["category-ru"]
        self.assertTrue(group.matches("sub.example.com"))
        self.assertTrue(group.matches("api.example.net"))
        self.assertTrue(group.matches("a-marker.example"))
        self.assertFalse(group.matches("notexample.com"))
        self.assertFalse(group.matches("sub.api.example.net"))

    def test_fail_before_publish_on_missing_or_corrupt_data(self):
        raw = dat("RU", field(1, ip_address("192.0.2.0").packed) + field(2, 24))
        for data, tag, digest in ((raw, "ru", "0" * 64), (raw, "none", sha256(raw).hexdigest()),
                                  (raw[:-1], "ru", sha256(raw[:-1]).hexdigest())):
            with self.assertRaises(GeoDataError):
                load_ips(data, frozenset({tag}), digest)

    def test_publication_preserves_previous_digest_on_rejected_input(self):
        with TemporaryDirectory() as work:
            path = Path(work)
            store = RelayStore(path, path / "enrollment.json")
            write_private(store.config, json.dumps({"scope": {"interfaces": [], "uids": []},
                "dns": None, "geo": {}, "peers": [{"id": "b", "port": 0, "device": "tun40",
                                                    "probe": "192.0.2.3"}]}).encode())
            good = dat("RU", field(1, ip_address("192.0.2.0").packed) + field(2, 24))
            digest = sha256(good).hexdigest()
            publish("geoip", "2026-12-01", digest, good, store=store)
            previous = store.config.read_bytes()
            invalid = dat("OTHER", field(1, ip_address("198.51.100.0").packed) + field(2, 24))
            with self.assertRaises(GeoDataError):
                publish("geoip", "next", sha256(invalid).hexdigest(), invalid, store=store)
            self.assertEqual(store.config.read_bytes(), previous)
            known = enrollment(store.config)
            self.assertEqual(store.data(known, store.desired(known)[1], "geoip", load_ips),
                             {"ru": ("192.0.2.0/24",)})


@unittest.skipUnless(find_spec("dns"), "требуется python3-dnspython")
class DNSRelayTests(unittest.TestCase):
    def setUp(self):
        raw = dat("category-ru", field(1, 2) + field(2, b"selected.org"))
        sites = load_sites(raw, frozenset({"category-ru"}), sha256(raw).hexdigest())
        policy = Policy((Rule(A, suffixes=("ru", "рф"), geosite=("category-ru",)),),
                        (ExitGroup("out", ("b",)),), "out")
        self.commands = []
        self.book = DNSBook(policy, sites, self.commands.append, clock=lambda: 100.0)

    def test_scoped_dns_records_domain_idna_and_geosite(self):
        import dns.message
        import dns.rrset

        def upstream(q):
            response = dns.message.make_response(q)
            name = q.question[0].name
            v6 = q.question[0].rdtype == 28
            response.answer.append(dns.rrset.from_text(name, 3600, "IN", "CNAME", "destination.example."))
            response.answer.append(dns.rrset.from_text("destination.example.", 2000, "IN",
                                                       "AAAA" if v6 else "A", "2001:db8::4" if v6 else "192.0.2.4"))
            response.additional.append(dns.rrset.from_text("ignored.example.", 300, "IN", "A", "198.51.100.9"))
            return dns.message.from_wire(response.to_wire())

        handler = ManagedDNS(self.book, "127.0.0.1", ("10.20.0.0/24",), resolver=upstream)
        for name, record in (("example.ru", "A"), ("пример.рф", "AAAA"), ("api.selected.org", "A")):
            wire = dns.message.make_query(name, record).to_wire()
            self.assertIsNone(handler.answer(wire, "192.0.2.2"))
            answer = dns.message.from_wire(handler.answer(wire, "10.20.0.7"))
            self.assertEqual(answer.answer[-1].ttl, 900)
        rendered = b"".join(self.commands)
        self.assertIn(b"dns_0_4 { 192.0.2.4 timeout 900s }", rendered)
        self.assertIn(b"dns_0_6 { 2001:db8::4 timeout 900s }", rendered)
        self.assertNotIn(b"198.51.100.9", rendered)

    def test_no_unclassified_answer_after_kernel_failure(self):
        import dns.message
        import dns.rcode
        import dns.rrset

        def fail(_):
            raise OSError("недоступен nftables")

        def upstream(q):
            response = dns.message.make_response(q)
            response.answer.append(dns.rrset.from_text("example.ru.", 60, "IN", "A", "192.0.2.5"))
            return dns.message.from_wire(response.to_wire())

        self.book.publish = fail
        handler = ManagedDNS(self.book, "127.0.0.1", ("127.0.0.0/8",), resolver=upstream)
        query = dns.message.make_query("example.ru", "A")
        response = dns.message.from_wire(handler.answer(query.to_wire(), "127.0.0.2"))
        self.assertEqual(response.rcode(), dns.rcode.SERVFAIL)
        self.assertEqual(self.book.learned, {})

    def test_real_udp_and_tcp_listener(self):
        import dns.message
        import dns.query
        import dns.rrset

        def upstream(query):
            answer = dns.message.make_response(query)
            answer.answer.append(dns.rrset.from_text(query.question[0].name, 17, "IN", "A", "192.0.2.7"))
            return dns.message.from_wire(answer.to_wire())

        handler = ManagedDNS(self.book, "127.0.0.53", ("127.0.0.0/8",), resolver=upstream)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        context = multiprocessing.get_context("fork")
        ready = context.Event()
        service = context.Process(target=serve_dns, args=(handler,), kwargs={"listen": "127.0.0.1", "port": port,
                                                                            "ready": ready.set})
        service.start()
        try:
            self.assertTrue(ready.wait(timeout=4))
            query = dns.message.make_query("пример.рф", "A")
            for send in (dns.query.udp, dns.query.tcp):
                reply = send(query, "127.0.0.1", port=port, timeout=4)
                self.assertEqual(reply.answer[0][0].address, "192.0.2.7")
                self.assertEqual(reply.answer[0].ttl, 17)
        finally:
            service.terminate()
            service.join(timeout=5)

    def test_runtime_keeps_bound_listener_after_conflicting_dns_change(self):
        with socket.socket() as available, socket.socket() as occupied:
            available.bind(("127.0.0.1", 0))
            port = available.getsockname()[1]
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            available.close()
            old = {"listen": "127.0.0.1", "port": port, "upstream": "127.0.0.53",
                   "sources": ["127.0.0.0/8"]}
            enrolled = Mock(peers=(), dns=old)
            runtime = Runtime(Mock(), enrolled)
            listener, resolver, token = runtime._prepare_dns(old)
            self.addCleanup(listener.close)
            runtime._use_dns(listener, resolver, token)
            with self.assertRaises(OSError):
                runtime._prepare_dns({**old, "port": occupied.getsockname()[1]})
            self.assertIs(runtime.dns_listener, listener)
            current, candidate, new_token = runtime._prepare_dns({**old, "sources": ["127.0.0.0/24"]})
            self.assertIs(current, listener)
            runtime._use_dns(current, candidate, new_token)
            self.assertFalse(candidate.permits("127.1.0.1"))
            with self.assertRaises(ValueError):
                resolver.book.observe("example.ru", ("192.0.2.4",), 30)
