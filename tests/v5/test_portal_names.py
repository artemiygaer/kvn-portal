"""Перенос имени: изоляция от TLS, запрет потери входа и возврат при ошибке."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch, Mock

from v5.core.maintenance import names
from v5.core.tls.identity import TLSIdentity
from v5.core.tls.gateway import admin_hosts
from v5.core.tls.transaction import GatewayApplyError
from v5.portal.app import create_app
from v5.portal.name_routes import MESSAGES


class PortalNamesTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for folder in ("web", "gateway", "install"):
            (self.root / folder).mkdir(mode=0o700)
        self.web = self.root / "web/config.json"
        self.ids = self.root / "gateway/identities.json"
        self.nginx = self.root / "gateway/nginx.conf"
        self.identity = self.root / "install/identity.json"
        self.hosts = admin_hosts([TLSIdentity("192.0.2.1", True), TLSIdentity("example.com", False)])
        identity = {"ip": "192.0.2.1", "names": ["example.com"]}
        for path, data in ((self.web, {"allowed_hosts": self.hosts, "session_key": "test"}),
                           (self.identity, identity), (self.ids, {**identity, "ipv6": False})):
            path.write_text(json.dumps(data))
            path.chmod(0o640 if path == self.web else 0o600)
        self.nginx.write_bytes(b"# bootstrap")
        self.nginx.chmod(0o600)
        for fn in ("check_nginx", "reload_nginx", "verify_gateway_revision"):
            ctx = patch.object(names, fn)
            setattr(self, fn, ctx.start())
            self.addCleanup(ctx.stop)

    def call(self, action, value, origin="example.com:8443"):
        doc = json.loads(self.web.read_bytes())
        return names.apply({"action": action, "value": value, "origin": origin,
                            "revision": names.revision(doc["allowed_hosts"], doc.get("portal_title", ""))},
                           self.root / "install", self.root, os.getegid())

    def test_move_retains_old_access_and_does_not_change_ip(self):
        self.assertEqual(self.call("add", "NEW-name.com."), "saved")
        self.assertEqual(json.loads(self.web.read_bytes())["allowed_hosts"], self.hosts + ["new-name.com:8443"])
        self.assertEqual(json.loads(self.identity.read_bytes())["names"], ["example.com", "new-name.com"])
        self.assertEqual(self.call("primary", "new-name.com"), "no_certificate")
        self.assertEqual(self.call("add", "NEW-NAME.COM."), "duplicate")
        self.assertEqual(self.call("remove", "missing.example.com"), "missing")
        self.assertEqual(self.call("remove", "example.com"), "current")
        self.assertEqual(self.call("remove", "new-name.com"), "saved")
        self.assertEqual(json.loads(self.web.read_bytes())["allowed_hosts"], self.hosts)
        for raw in ("192.0.2.4", "https://invalid.com", "*.com", "foo.local/root", "bad.example;"):
            with self.assertRaises(ValueError):
                self.call("add", raw)

    def test_invalid_reload_keeps_all_four_files(self):
        paths = (self.web, self.ids, self.nginx, self.identity)
        before = [p.read_bytes() for p in paths]
        self.verify_gateway_revision.side_effect = [OSError(), None]
        with self.assertRaises(GatewayApplyError):
            self.call("add", "new-name.com")
        self.assertEqual(before, [p.read_bytes() for p in paths])

    def test_title_does_not_reload_gateway(self):
        self.assertEqual(self.call("title", "Узел 1"), "saved")
        self.assertEqual(json.loads(self.web.read_bytes())["portal_title"], "Узел 1")
        self.reload_nginx.assert_not_called()

    def test_native_test_only_gets_runtime_and_bind_for_domain_changes(self):
        for action, docker in (("add", False), ("primary", False), ("remove", True), ("title", False)):
            with self.subTest(action=action, docker=docker), \
                    patch("v5.core.maintenance.portal_apply.install_location", return_value=self.root), \
                    patch.object(Path, "is_file", return_value=docker), \
                    patch.object(names.subprocess, "run", return_value=Mock(stdout=b"config_invalid\n")) as run:
                params = {"action": action, "value": "new.example.com"}
                self.assertEqual(names.run_job(params), {"code": "config_invalid"})
                args = run.call_args.args[0]
                writable = next(x for x in args if x.startswith("ReadWritePaths=")).split()
                caps = next(x for x in args if x.startswith("CapabilityBoundingSet=")).split()
                native = not docker and action != "title"
                self.assertEqual("/run/kvn-v5-gateway" in writable, native)
                self.assertEqual("CAP_NET_BIND_SERVICE" in caps, native)
                self.assertIn("ProtectSystem=strict", args)
                self.assertNotIn("/run", writable)
                self.assertNotIn(params["value"], args)

    def test_failure_messages_are_distinct_and_no_files_change_on_nginx_error(self):
        self.assertEqual(set(MESSAGES), names.RESULTS)
        paths = (self.web, self.ids, self.nginx, self.identity)
        before = [p.read_bytes() for p in paths]
        self.check_nginx.side_effect = PermissionError("test")
        with self.assertRaises(GatewayApplyError) as error:
            self.call("add", "new.example.com")
        self.assertEqual(error.exception.code, "config_invalid")
        self.reload_nginx.assert_not_called()
        self.assertEqual(before, [p.read_bytes() for p in paths])
        self.assertNotEqual(MESSAGES["apply_rolled_back"], MESSAGES["rollback_unconfirmed"])

    def test_portal_form_does_not_trust_guest_or_wrong_password(self):
        rpc = Mock()
        origin = "https://example.com:8443"
        app = create_app({"session_key": "test", "allowed_hosts": self.hosts, "password_hash": "invalid"},
                         client=Mock(), core_update_client=rpc)
        client = app.test_client()
        self.assertEqual(client.get("/settings/names", base_url=origin).status_code, 303)
        with client.session_transaction(base_url=origin) as session:
            session.update(admin=True, csrf="token")
        self.assertIn(b"example.com", client.get("/settings/names", base_url=origin).data)
        data = {"action": "add", "value": "new-name.com", "revision": names.revision(self.hosts, "")}
        for csrf, status in (("", 403), ("token", 303)):
            result = client.post("/settings/names", base_url=origin, headers={"Origin": origin},
                                 data={**data, "csrf": csrf})
            self.assertEqual(result.status_code, status)
        rpc.names.assert_not_called()
