"""Границы управления туннелями через портал и сохранение без потери ревизии."""

from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from unittest import TestCase
from unittest.mock import Mock, patch

from v5.core.contracts import CORE_API_VERSION
from v5.core.agent import AgentApplication
from v5.core.credentials import hash_admin_password
from v5.core.maintenance import portal_rpc
from v5.core.maintenance.portal_store import UpdateStoreError
from v5.core.network.relay_boot import check as boot_guard
from v5.core.network.relay_control import DEFAULT_RULES, RelayStore, enrollment, parse_rules
from v5.core.network.relay_nft import ClientNftables, ClientScope, tables
from v5.core.network.relay_runtime import Runtime
from v5.core.private_files import write_private
from v5.portal.app import create_app

ORIGIN = "https://localhost:8443"


class RelayControlTests(TestCase):
    def test_snapshot_uses_running_agent_and_enforces_read_only_schema(self):
        agent = AgentApplication(1007)
        agent.relay_reader = self.store
        call = {"version": CORE_API_VERSION, "method": "relay.snapshot", "params": {}}
        self.assertEqual(agent.dispatch(1007, call)["result"], self.store.status())
        self.assertEqual(agent.dispatch(1006, call)["error"], "forbidden")
        self.assertEqual(agent.dispatch(1007, call, body=b"x")["error"], "invalid_request")
        self.assertEqual(agent.dispatch(1007, {**call, "params": {"enabled": True}})["error"], "invalid_request")
        backend = Mock()
        backend.relay_snapshot.side_effect = self.store.status
        app = create_app({"session_key": "test", "allowed_hosts": ["localhost:8443"]}, client=backend)
        browser = app.test_client()
        with browser.session_transaction(base_url=ORIGIN) as values:
            values.update(admin=True, csrf="fixture")
        self.assertIn(b"data-rule-editor", browser.get("/network/relay?tab=rules", base_url=ORIGIN).data)
        backend.relay_snapshot.assert_called_once_with()

    def test_list_upload_through_existing_gateway(self):
        rpc, password = Mock(), "panel-test-password"
        app = create_app({"session_key": "relay-test", "allowed_hosts": ["localhost:8443"],
                          "password_hash": hash_admin_password(password)}, client=Mock(), core_update_client=rpc)
        browser = app.test_client()
        with browser.session_transaction(base_url=ORIGIN) as values:
            values.update(admin=True, csrf="fixture")
        def upload(length):
            body = b"example.org\n#" + b"x" * (length - 13)
            form = {"csrf": "fixture", "admin_password": password, "confirm": "yes", "name": "work",
                    "list_file": (BytesIO(body), "work.txt")}
            return browser.post("/network/relay/data/geo?action=list", data=form,
                                base_url=ORIGIN, headers={"Origin": ORIGIN})
        self.assertEqual(upload(131072).status_code, 303)
        self.assertEqual(rpc.relay_list.call_args.kwargs["size"], 131072)
        self.assertEqual(upload(131073).status_code, 413)
        rpc.relay_list.assert_called_once()
        rpc.relay_geo.assert_not_called()

    def test_explicit_default_and_counter_aggregation(self):
        state = self.store.status()
        args = dict(revision=state["revision"], priority=state["settings"]["priority"],
                    address="192.0.2.3", name="", rules="a: ip:192.0.2.3\nblock: ip:192.0.2.0/24\ndefault: block")
        self.assertEqual(self.store.preview(**args)["match"], 1)
        args["address"] = "203.0.113.42"
        self.assertEqual(self.store.preview(**args)["target"], "block")
        with self.assertRaises(ValueError):
            parse_rules("default: a\ndefault: tunnel")
        row = {"rule": {"comment": "portal-hit:2", "expr": [{"counter": {"packets": 3, "bytes": 200}}]}}
        with patch.object(ClientNftables, "_document", return_value=[row, row, {"rule": {}}]):
            self.assertEqual(ClientNftables().counters(), {"2": {"packets": 6, "bytes": 400}})

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.enrollment = self.root / "enrollment.json"
        self.store = RelayStore(self.root, self.enrollment)
        write_private(self.enrollment, json.dumps({"scope": {"interfaces": ["wg0"], "uids": []}, "dns": None, "geo": {},
            "peers": [{"id": name, "device": f"tun{40 + index}", "probe": f"192.0.2.{index + 2}", "port": 443}
                      for index, name in enumerate(("b", "g", "d"))]}).encode())

    def test_revision_and_priority(self):
        before = self.store.status()
        self.assertFalse(before["settings"]["enabled"])
        self.assertIn("domain:рф", before["settings"]["rules"])
        self.assertTrue(self.store.save(rules=DEFAULT_RULES, priority="g,d", enabled=True, revision=before["revision"]))
        after = self.store.status()
        self.assertEqual(after["settings"]["priority"], "g, d")
        with self.assertRaisesRegex(ValueError, "изменились"):
            self.store.save(rules="", priority="b", enabled=True, revision=before["revision"])
        with self.assertRaisesRegex(ValueError, "зарегистрированные"):
            self.store.save(rules="", priority="unknown", enabled=True, revision=after["revision"])
        write_private(self.root / "relay-observed.json", json.dumps({"checked": int(time.time()), "active": "d",
            "ready": {"g": False, "d": True}, "revision": after["revision"], "armed": True, "secret": "hidden"}).encode())
        result = self.store.status()
        self.assertEqual(result["observed"]["active"], "d")
        self.assertNotIn("secret", result["observed"])
        self.assertNotIn("probe", result["peers"][0])

    def test_local_policy_without_tun_and_explicit_transition(self):
        peer_document = self.enrollment.read_bytes()
        self.enrollment.unlink()
        before = self.store.status()
        self.assertFalse(before["enrolled"])
        self.assertEqual(before["settings"]["rules"], "")
        self.assertFalse(self.enrollment.exists())
        self.assertFalse((self.root / "relay-settings.json").exists())
        source = {"interfaces": ["wg0"], "xray": False, "ssh": []}
        rules = "a: ip:192.0.2.2\nblock: ip:192.0.2.0/24 ip:2001:db8::/32"
        self.store.save(rules=rules, priority="", enabled=True, revision=before["revision"], source_edit=source)
        local = self.store.status()
        self.assertTrue(local["settings"]["local"])
        for address, action in (("192.0.2.2", "direct"), ("192.0.2.3", "block"),
                                ("2001:db8::1", "block"), ("198.51.100.1", "direct")):
            with self.subTest(address=address):
                decision = self.store.preview(address=address, name="", revision=local["revision"])
                self.assertEqual(decision["target"], action)
                self.assertFalse(decision["ipv6_blocked"])
        with self.assertRaisesRegex(ValueError, "подключённый выход"):
            self.store.save(rules="tunnel: ip:192.0.2.0/24", priority="", enabled=True,
                            revision=local["revision"])
        self.assertEqual(self.store.status()["revision"], local["revision"])

        # Подключение B само по себе не переключает сохранённую политику.
        write_private(self.enrollment, peer_document)
        self.assertTrue(self.store.status()["enrolled"])
        self.assertEqual(self.store.status()["revision"], local["revision"])
        self.assertEqual(self.store.preview(address="198.51.100.1", name="",
                                           revision=local["revision"])["target"], "direct")
        self.store.save(rules=rules, priority="b", enabled=True, revision=local["revision"])
        state, policy = self.store.desired(enrollment(self.enrollment))
        self.assertNotIn("local", state)
        decision = policy.decide("198.51.100.1", client=True, ready={}, has_ip=None, has_domain=None)
        self.assertEqual(decision.action, "block")

    def test_local_runtime_no_probes_no_ip_rules_and_boot_guard(self):
        self.enrollment.unlink()
        state = self.store.status()
        self.store.save(rules="block: ip:192.0.2.0/24", priority="", enabled=True, revision=state["revision"],
                        source_edit={"interfaces": ["wg0"], "xray": False, "ssh": []})
        with self.assertRaises(ValueError):
            boot_guard("wireguard", store=self.store, current_boot=lambda: "test")
        sources = Mock()
        sources.evaluate.return_value = (ClientScope(interfaces=("wg0",)), ())
        run, nft, probe = Mock(), Mock(), Mock()
        from v5.core.network.relay_control import local_enrollment
        runtime = Runtime(self.store, local_enrollment(), run=run, nft=nft, probe=probe, sources=sources)
        self.assertTrue(runtime.tick())
        run.assert_not_called()
        probe.assert_not_called()
        compiled = nft.apply_compiled.call_args.args[0]
        self.assertIn("iifname", " ".join(compiled.commands))
        self.assertIn("daddr @ip_0_4 counter drop", " ".join(compiled.commands))
        self.assertNotIn("0x51000000", " ".join(compiled.commands))
        boot_guard("wireguard", store=self.store, current_boot=lambda: runtime.boot)

    def test_portal_shows_rules_sources_and_geodata_before_pairing(self):
        self.enrollment.unlink()
        rpc, backend = Mock(), Mock()
        rpc.relay_status.side_effect = self.store.status
        rpc.relay_choices.return_value = {"eligible": ["carl"], "modules": ["wireguard"]}
        app = create_app({"session_key": "test", "allowed_hosts": ["localhost:8443"]},
                         client=backend, core_update_client=rpc)
        browser = app.test_client()
        with browser.session_transaction(base_url=ORIGIN) as values:
            values.update(admin=True, csrf="fixture")
        base = "/network/relay"
        page = browser.get(base, base_url=ORIGIN)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"data-rule-editor", page.data)
        self.assertIn(b'<option value="block">', page.data)
        self.assertNotIn(b'<option value="tunnel">', page.data)
        self.assertNotIn(b'name="priority"', page.data)
        self.assertIn(b'name="ssh" value="carl"', browser.get(base + "/sources", base_url=ORIGIN).data)
        self.assertIn(b'name="base"', browser.get(base + "/data", base_url=ORIGIN).data)
        self.assertFalse(self.enrollment.exists())

    def test_boot_guard_refuses_selected_interface_until_current_policy(self):
        revision = self.store.status()["revision"]
        self.store.save(rules="", priority="b", enabled=True, revision=revision)
        revision = self.store.status()["revision"]
        status = {"checked": int(time.time()), "revision": revision, "armed": True, "boot": "old"}
        file = self.root / "relay-observed.json"
        write_private(file, json.dumps(status).encode())
        with self.assertRaises(ValueError):
            boot_guard("wireguard", store=self.store, current_boot=lambda: "current")
        for module in ("amneziawg", "xray"):
            boot_guard(module, store=self.store, current_boot=lambda: "current")
        status["boot"] = "current"
        write_private(file, json.dumps(status).encode())
        boot_guard("wireguard", store=self.store, current_boot=lambda: "current")
        status["error"] = "apply_failed"
        write_private(file, json.dumps(status).encode())
        with self.assertRaises(ValueError):
            boot_guard("wireguard", store=self.store, current_boot=lambda: "current")

    def test_rule_editor_rejects_arbitrary_specs(self):
        self.assertEqual(len(parse_rules("block: ip:2001:db8::/32\n" + DEFAULT_RULES)), 2)
        self.assertFalse(parse_rules("!tunnel: domain:example")[0].enabled)
        for raw in ("a: unknown:russia", "exec: ip:192.0.2.0/24", "tunnel: domain:example;drop",
                    "block: ip:192.0.2.5/24", "a:"):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "Строка 1"):
                parse_rules(raw)

    def test_scopes_are_saved_with_revision_and_only_public_names_are_exposed(self):
        state = self.store.status()
        identities = ({"login": "carl", "uid": 1001, "mark": "kvn-ssh-" + "0" * 32},)
        requested = {"interfaces": ["awg0"], "xray": True, "ssh": ["carl"]}
        select = Mock(return_value=identities)
        fail = Mock(side_effect=ValueError("cgroup недоступен"))
        with self.assertRaisesRegex(ValueError, "cgroup"):
            self.store.save(rules="", priority="b", enabled=True, revision=state["revision"],
                            source_edit=requested, select_ssh=select, prepare=fail)
        self.assertEqual(self.store.status()["revision"], state["revision"])
        self.store.save(rules="", priority="b", enabled=True, revision=state["revision"],
                        source_edit=requested, select_ssh=select)
        new = self.store.status()
        self.assertEqual(new["settings"]["clients"], requested)
        self.assertNotIn("kvn-ssh", json.dumps(new))
        settings, _ = self.store.desired(enrollment(self.enrollment))
        self.assertEqual(tuple(settings["clients"]["ssh"]), identities)

    def test_preview_keeps_first_match_and_never_resolves_dns(self):
        state = self.store.status()
        self.store.save(rules="!block: domain:рф\na: domain:рф\nblock: ip:192.0.2.0/24",
                        priority="b", enabled=False, revision=state["revision"])
        revision = self.store.status()["revision"]
        self.assertEqual(self.store.preview(address="192.0.2.42", name="пример.рф", revision=revision),
                         {"match": 2, "target": "direct", "peer": None, "ipv6_blocked": False})
        self.assertEqual(self.store.preview(address="192.0.2.42", name="", revision=revision)["target"], "block")
        draft = self.store.preview(address="192.0.2.42", name="", revision=revision, priority="b",
                                   rules="a: ip:192.0.2.0/24")
        self.assertEqual(draft["target"], "direct")
        self.assertEqual(self.store.status()["revision"], revision)
        self.assertEqual(self.store.preview(address="2001:db8::1", name="", revision=revision),
                         {"match": None, "target": "tunnel", "peer": None, "ipv6_blocked": True})
        with self.assertRaisesRegex(ValueError, "изменились"):
            self.store.preview(address="", name="example.org", revision=state["revision"])

    def test_removing_last_explicit_source_keeps_rules_but_disables_policy(self):
        state = self.store.status()
        rules = "a: ip:192.0.2.0/24"
        self.store.save(rules=rules, priority="b", enabled=True, revision=state["revision"],
                        source_edit={"interfaces": [], "xray": False, "ssh": ["carl"]},
                        select_ssh=lambda names: ({"login": "carl", "uid": 1001, "mark": "kvn-ssh-" + "0" * 32},))
        after = self.store.status()
        self.store.save(rules=rules, priority="b", enabled=True, revision=after["revision"],
                        source_edit={"interfaces": [], "xray": False, "ssh": []}, select_ssh=lambda names: ())
        after = self.store.status()
        self.assertFalse(after["settings"]["enabled"])
        self.assertFalse(after["scoped"])
        self.assertEqual(after["settings"]["rules"], rules)

    def test_rpc_exact_schema(self):
        def dispatch(method, params):
            app = portal_rpc.PortalUpdateApplication(500, Mock())
            with patch.object(portal_rpc, "RelayStore", return_value=self.store):
                return app.dispatch({"version": CORE_API_VERSION, "method": method, "params": params}, BytesIO())

        state = dispatch("core.relay_status", {})
        with self.assertRaisesRegex(UpdateStoreError, "invalid_request"):
            dispatch("core.relay_save", {"unit": "ssh.service"})
        self.assertEqual(dispatch("core.relay_save", {"rules": "", "priority": "b", "enabled": True,
                                                    "revision": state["revision"]}), {"saved": True})

    def test_rejected_rule_change_does_not_stop_previous_failover(self):
        enrolled = enrollment(self.enrollment)
        before = self.store.status()
        self.store.save(rules="", priority="b,g,d", enabled=True, revision=before["revision"])
        old, policy = self.store.desired(enrolled)
        previous = self.store.revision(old)
        runtime = Runtime(self.store, enrolled, nft=Mock(), probe=lambda p: p.id == "g")
        runtime.applied, runtime.revision = policy, previous
        runtime.switcher = Mock()
        runtime.switcher.switch.side_effect = lambda ready: tables(policy, runtime.devices, ready)
        self.store.save(rules=DEFAULT_RULES, priority="d", enabled=True, revision=previous)
        with self.assertLogs("v5.core.network.relay_runtime", level="WARNING"):
            self.assertFalse(runtime.tick())
        status = self.store.status()["observed"]
        self.assertTrue(status["error"])
        self.assertEqual((status["revision"], status["active"]), (previous, "g"))

    def test_portal_requires_session_origin_csrf_confirmation_and_password(self):
        result = self.store.status()
        backend, rpc = Mock(), Mock()
        rpc.relay_status.side_effect = self.store.status
        rpc.relay_save.side_effect = self.store.save
        password = "panel-test-password"
        app = create_app({"session_key": "relay-test", "allowed_hosts": ["localhost:8443"],
                          "password_hash": hash_admin_password(password)},
                         client=backend, core_update_client=rpc)
        browser = app.test_client()
        route = "/network/relay"
        self.assertEqual(browser.get(route, base_url=ORIGIN).status_code, 303)
        with browser.session_transaction(base_url=ORIGIN) as values:
            values.update(admin=True, csrf="fixture")
        self.assertIn("Туннели и правила".encode(), browser.get(route, base_url=ORIGIN).data)
        form = {"csrf": "fixture", "admin_password": password, "confirm": "yes", "rules": DEFAULT_RULES,
                "priority": "d,g", "enabled": "yes", "revision": result["revision"]}
        headers = {"Origin": ORIGIN}
        self.assertEqual(browser.post(route, base_url=ORIGIN, data=form).status_code, 403)
        self.assertEqual(browser.post(route, base_url=ORIGIN, headers=headers, data={**form, "csrf": "wrong"}).status_code, 403)
        self.assertEqual(browser.post(route, base_url=ORIGIN, headers=headers, data={**form, "confirm": "no"}).status_code, 400)
        browser.post(route, base_url=ORIGIN, headers=headers, data={**form, "admin_password": "wrong"})
        rpc.relay_save.assert_not_called()
        self.assertEqual(browser.post(route, base_url=ORIGIN, headers=headers, data=form).status_code, 303)
        self.assertEqual(self.store.status()["settings"]["priority"], "d, g")

    def test_portal_source_selection_is_separate_and_reauthenticated(self):
        state = self.store.status()
        backend, rpc = Mock(), Mock()
        rpc.relay_status.return_value = state
        rpc.relay_choices.return_value = {"eligible": ["carl", "user"]}
        password = "panel-sources-test"
        app = create_app({"session_key": "test-sources", "allowed_hosts": ["localhost:8443"],
                          "password_hash": hash_admin_password(password)}, client=backend, core_update_client=rpc)
        browser = app.test_client()
        route = "/network/relay/sources"
        self.assertEqual(browser.get(route, base_url=ORIGIN).status_code, 303)
        with browser.session_transaction(base_url=ORIGIN) as values:
            values.update(admin=True, csrf="fixture")
        rendered = browser.get(route, base_url=ORIGIN)
        self.assertIn(b'name="ssh" value="carl"', rendered.data)
        self.assertIn(b'name="ssh" value="user"', rendered.data)
        self.assertNotIn(b'name="ssh" value="root"', rendered.data)
        form = {"csrf": "fixture", "admin_password": password, "confirm": "yes", "interfaces": ["awg0"],
                "ssh": ["carl", "user"], "xray": "yes", "revision": state["revision"]}
        self.assertEqual(browser.post(route, base_url=ORIGIN, data=form).status_code, 403)
        rpc.relay_sources.assert_not_called()
        self.assertEqual(browser.post(route, base_url=ORIGIN, headers={"Origin": ORIGIN}, data=form).status_code, 303)
        rpc.relay_sources.assert_called_once_with(interfaces=["awg0"], ssh=["carl", "user"], xray=True,
                                                 revision=state["revision"])
