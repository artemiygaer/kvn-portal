"""Разрешённые входы мастера, одноразовые коды и отсутствие закрытых ключей в ответах."""

import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import Mock

from v5.core.credentials import hash_admin_password
from v5.core.network.relay_pair_jobs import PairJobs, validated
from v5.core.network.relay_pair_setup import firewall
from v5.core.network.relay_pairing import fingerprint, invitation, parse_invitation, parse_response, response, wire
from v5.portal.app import create_app
from v5.portal.rpc import AgentRejected


def key(num):
    return "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([num]) * 32).decode()


class PairingTests(TestCase):
    def test_background_ack_does_not_wait_for_launch(self):
        with TemporaryDirectory() as directory:
            jobs = PairJobs(Path(directory) / "jobs", key=lambda _: key(1))
            started, allowed, finished = Event(), Event(), Event()

            def launch():
                started.set()
                try:
                    if allowed.wait(timeout=5):
                        jobs.worker()
                finally:
                    finished.set()

            result = jobs.enqueue_background("offer", {"peer": "b", "source": "192.0.2.1",
                                             "target": "192.0.2.2", "port": "28222"}, launch=launch)
            try:
                self.assertTrue(result["queued"])
                self.assertRegex(result["job"], r"^[0-9a-f]{32}$")
                self.assertTrue(started.wait(timeout=3))
                self.assertEqual(jobs.status(), {"phase": "pending", "job": result["job"]})
                with self.assertRaises(ValueError):
                    jobs.enqueue_background("offer", {"peer": "b", "source": "192.0.2.1",
                                            "target": "192.0.2.2", "port": "28222"}, launch=launch)
            finally:
                allowed.set()
                self.assertTrue(finished.wait(timeout=5))
            self.assertEqual(jobs.status()["kind"], "offer")
            self.assertEqual(jobs.status()["job"], result["job"])

    def test_honor_offer_host_pin_and_expiry(self):
        offer = invitation(key(2), "192.0.2.1", "192.0.2.2", 28222, clock=lambda: 100)
        self.assertEqual(parse_invitation(wire(offer), fingerprint(key(2)), clock=lambda: 100), offer)
        with self.assertRaises(ValueError):
            parse_invitation(wire(offer), fingerprint(key(3)), clock=lambda: 100)
        with self.assertRaises(ValueError):
            parse_invitation(wire(offer), fingerprint(key(2)), clock=lambda: 3700)
        reply = response(offer, key(3), 42)
        self.assertEqual(parse_response(wire(reply), fingerprint(key(3)), offer, clock=lambda: 100), reply)
        other = {**offer, "to": "192.0.2.3"}
        with self.assertRaises(ValueError):
            parse_response(wire(reply), fingerprint(key(3)), other, clock=lambda: 100)
        with self.assertRaises(ValueError):
            parse_response(wire({**reply, "private_key": "anything"}), fingerprint(key(3)), offer, clock=lambda: 100)

    def test_standard_port_invitation_preserves_existing_wire_format(self):
        offer = invitation(key(2), "192.0.2.1", "192.0.2.2", 22, clock=lambda: 100)
        self.assertEqual(offer["kind"], "portal-ssh-tun-offer/1")
        self.assertEqual(parse_invitation(wire(offer), fingerprint(key(2)), clock=lambda: 100)["port"], 22)
        for blocked in (21, 443, 844):
            with self.assertRaises(ValueError):
                invitation(key(2), "192.0.2.1", "192.0.2.2", blocked, clock=lambda: 100)

    def test_share_is_explicit_and_restricted_to_standard_port(self):
        for port in (22, 28222):
            offer = invitation(key(1), "192.0.2.1", "192.0.2.2", port)
            fields = {"ticket": wire(offer), "pin": fingerprint(key(1)), "listen": "", "forward": "no"}
            self.assertEqual(validated("accept", fields), fields)
            selected = {**fields, "shared_ssh": "yes"}
            if port == 22:
                self.assertEqual(validated("accept", selected), selected)
            else:
                with self.assertRaises(ValueError):
                    validated("accept", selected)
        for value in ("../../anything", "a" * 33, "A" * 32):
            with self.assertRaises(ValueError):
                validated("withdraw", {"entry": value})

    def test_async_exchange_does_not_repeat_accept_or_connect(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            local = Mock()
            local.receive.return_value = key(9), 41
            local.connect.return_value = {"id": "b", "interface": "tun40", "policy": True}
            a = PairJobs(root / "a", local=local, key=lambda _: key(2))
            b = PairJobs(root / "b", local=local)
            launch = Mock()
            proposal = {"peer": "b", "source": "192.0.2.1", "target": "192.0.2.2", "port": "28222"}
            start = a.enqueue("offer", proposal, launch=launch)
            self.assertEqual(a.status(), {"phase": "pending", "job": start["job"]})
            a.worker()
            offer = a.status()
            duplicate = a.enqueue("offer", proposal, launch=launch)
            self.assertNotEqual(start["job"], duplicate["job"])
            a.worker()
            self.assertEqual(a.status()["ticket"], offer["ticket"])
            fields = {"ticket": offer["ticket"], "pin": offer["pin"], "listen": "", "forward": "no"}
            for _ in range(2):
                b.enqueue("accept", fields, launch=launch)
                b.worker()
            local.receive.assert_called_once()
            reply = b.status()
            fields = {"peer": "b", "ticket": reply["ticket"], "pin": reply["pin"], "scope": "wg0"}
            connected = a.enqueue("connect", fields, launch=launch)
            a.worker()
            self.assertEqual(a.status(), {"phase": "ready", "kind": "connected", "id": "b", "interface": "tun40",
                                         "policy": True, "job": connected["job"]})
            with self.assertRaises(ValueError):
                a.perform("connect", fields)
            local.connect.assert_called_once()
            self.assertEqual(set(json.loads(offer["ticket"])), {"kind", "network", "created", "port", "from", "to", "id", "key"})

    def test_exit_firewall_has_exact_private_boundary(self):
        rules = firewall(40, "10.249.1.1", "10.249.1.2", uplink="eth0").decode()
        self.assertIn('iifname "tun40" ip saddr 10.249.1.1 oifname "eth0" counter accept', rules)
        self.assertIn('oifname "tun40" counter drop', rules)
        self.assertIn('nat oifname "eth0" ip saddr 10.249.1.1 counter masquerade', rules)
        self.assertIn('192.168.0.0/16', rules)
        with self.assertRaises(ValueError):
            firewall(40, "10.249.1.1", "10.249.1.2", uplink='eth0" drop')

    def test_wizard_only_after_reauthentication(self):
        password = "pair-fixture-password"
        cfg = {"session_key": "fixture", "allowed_hosts": ["localhost:8443"], "password_hash": hash_admin_password(password)}
        backend, rpc = Mock(), Mock()
        backend.relay_pair_status.return_value = {}
        ident = "a" * 32
        backend.relay_pair_start.return_value = {"queued": True, "job": ident}
        app = create_app(cfg, client=backend, core_update_client=rpc)
        client = app.test_client()
        origin = "https://localhost:8443"
        route = "/network/relay/pair"
        self.assertEqual(client.get(route, base_url=origin).status_code, 303)
        with client.session_transaction(base_url=origin) as session:
            session.update(admin=True, csrf="fixture")
        choose = client.get(route, base_url=origin)
        self.assertIn("Мастер SSH TUN".encode(), choose.data)
        self.assertNotIn(b'name="admin_password"', choose.data)
        for step in ("offer", "accept", "connect", "withdraw"):
            screen = client.get(route + "?step=" + step, base_url=origin)
            self.assertEqual(screen.data.count(b'name="admin_password"'), 1)
            self.assertIn(('action="' + route + "/" + step + '"').encode(), screen.data)
            self.assertIn(b"relay-wizard.js", screen.data)
            self.assertNotIn("'unsafe-inline'", screen.headers["Content-Security-Policy"])
        form = {"peer": "b", "source": "192.0.2.1", "target": "192.0.2.2", "port": "28222", "csrf": "fixture",
                "confirm": "yes", "admin_password": password}
        self.assertEqual(client.post(route + "/offer", base_url=origin, data=form).status_code, 403)
        backend.relay_pair_start.assert_not_called()
        bad_token = client.post(route + "/offer", base_url=origin, headers={"Origin": origin},
                                data={**form, "csrf": "wrong"})
        self.assertEqual(bad_token.status_code, 403)
        backend.relay_pair_start.assert_not_called()
        submitted = client.post(route + "/offer", base_url=origin, headers={"Origin": origin}, data=form)
        self.assertEqual(submitted.status_code, 303)
        self.assertIn("step=offer&job=" + ident, submitted.location)
        backend.relay_pair_start.assert_called_once_with("offer", {x: form[x] for x in ("peer", "source", "target", "port")})
        backend.relay_pair_status.return_value = {"phase": "pending", "job": ident}
        self.assertIn(b"data-refresh=", client.get(submitted.location, base_url=origin).data)
        self.assertNotIn(b"data-refresh=", client.get(submitted.location + "&poll=40", base_url=origin).data)
        backend.relay_pair_status.return_value = {"phase": "ready", "job": ident, "kind": "offer",
                                                  "ticket": "sample-ticket", "pin": "sample-pin", "peer": "b"}
        self.assertIn(b"sample-ticket", client.get(submitted.location, base_url=origin).data)
        self.assertNotIn(b"sample-ticket", client.get(route + "?step=accept&job=" + ident, base_url=origin).data)
        self.assertNotIn(b"sample-ticket", client.get(route + "?step=offer&job=" + "b" * 32, base_url=origin).data)
        backend.relay_pair_start.assert_called_once()
        backend.relay_pair_start.side_effect = AgentRejected("relay_pair_fingerprint")
        form["ticket"], form["pin"] = "sample-ticket", "wrong-pin"
        rejected = client.post(route + "/accept", base_url=origin, headers={"Origin": origin}, data=form,
                               follow_redirects=True)
        self.assertIn("Отпечаток не совпал".encode(), rejected.data)
        self.assertNotIn(b"sample-ticket", rejected.data)
