"""Регрессии защиты входа и сводки. Реальные службы из тестов не вызываются."""

from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from v5.core.maintenance import auth_log, guard
from v5.portal.app import create_app
from v5.portal.units import byte_size


class SecurityTests(TestCase):
    def test_dashboard_scales_to_larger_units(self):
        for value, expected in ((1461, "1,4 ГиБ"), (98191, "95,9 ГиБ"), (16804, "16,4 ГиБ"),
                                (1024, "1 ГиБ"), (1024**2, "1 ТиБ"), (0, "0 Б")):
            self.assertEqual(byte_size(value * 1024**2), expected)
        self.assertEqual(byte_size(1023), "1\u202f023 Б")
        self.assertEqual(byte_size(None), "—")

    def test_only_structured_events(self):
        journal = {"__REALTIME_TIMESTAMP": "1710000000000000", "_COMM": "sshd-session", "_UID": "0"}
        for action, outcome in (("Accepted publickey for", "ok"), ("Failed password for invalid user", "failed")):
            row = auth_log.event({**journal, "MESSAGE": action + " demo from 2001:db8::4 port 2000 ssh2: private"})
            self.assertEqual((row["ip"], row["user"], row["result"]), ("2001:db8::4", "demo", outcome))
            self.assertNotIn("private", str(row))
        self.assertIsNone(auth_log.event({**journal, "_UID": "1000",
                           "MESSAGE": "Failed password for test from 192.0.2.3 port 2345"}))
        output = StringIO()
        with redirect_stderr(output):
            auth_log.record("192.0.2.7", "name\nfake", "failed")
            auth_log.record("127.0.0.1\nfake", "admin", "ok")
        self.assertEqual(output.getvalue(), "portal-auth failed ip=192.0.2.7 user=-\n")
        web = {**journal, "_SYSTEMD_UNIT": auth_log.WEB, "MESSAGE": output.getvalue().strip()}
        self.assertEqual(auth_log.event(web)["result"], "failed")
        with patch.object(auth_log.subprocess, "check_output", return_value=json.dumps(web).encode()):
            self.assertEqual(auth_log.recent("web", "ok")["rows"], [])
            self.assertEqual(len(auth_log.recent("web", "failed")["rows"]), 1)

    def test_closed_parameters_and_port(self):
        config = guard.render(dict(guard.DEFAULTS, web=True, trusted="192.0.2.1, ::1"), 9443, False)
        self.assertIn(b"port = 9443", config)
        self.assertNotIn(b"[sshd]", config)
        self.assertIn(b"[sshd]", guard.render(guard.DEFAULTS, 8443, True))
        for bad in ({"ssh_port": 0}, {"web": 1}, {"attempts": True}, {"window": -1},
                    {"trusted": "0.0.0.0/0"}, {"trusted": "127.0.0.1\nbanaction=foo"}, {"action": "foo"}):
            with self.assertRaises(ValueError):
                guard.validate({**guard.DEFAULTS, **bad})
        for jail, ip in (("sshd", "192.0.2.1"), ("portal-web", "all")):
            with self.assertRaises(ValueError):
                guard.unban(jail, ip)

    def test_reports_only_managed_jails(self):
        with patch.object(guard.Path, "is_file", return_value=True), patch.object(
                guard, "settings", return_value=(guard.DEFAULTS, False)), patch.object(
                guard, "load_access", return_value=Mock(port=9443)), patch.object(
                guard, "run", return_value="[{'portal-web':['192.0.2.1']},{'other':['192.0.2.2']}]"):
            state = guard.status()
        self.assertEqual(state["rules"], {"portal-web": {"count": 1, "ips": ["192.0.2.1"]}})
        self.assertTrue(state["other"])
        self.assertNotIn("192.0.2.2", str(state))

    def test_config_rollback_and_unmanaged_files(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.enterContext(patch.multiple(guard, ROOT=root, FILE=root/"jail", FILTER=root/"filter"))
            data = guard.render(guard.DEFAULTS, 8443, False)
            guard.FILE.write_bytes(data)
            self.enterContext(patch.object(guard, "load_access", return_value=Mock(port=8443)))
            self.enterContext(patch.object(guard, "_replace", side_effect=lambda p, raw, gid:p.write_bytes(raw)))
            self.enterContext(patch.object(guard.Path, "is_file", return_value=True))
            self.enterContext(patch.object(guard, "run", side_effect=["active", subprocess.CalledProcessError(1, "test")]))
            self.assertEqual(guard.configure(dict(guard.DEFAULTS, web=True)), "reverted")
            self.assertEqual(guard.FILE.read_bytes(), data)
            self.assertFalse(guard.FILTER.exists())
            guard.FILE.write_text("# Настройка администратора")
            with self.assertRaises(ValueError):
                guard.configure(guard.DEFAULTS)

    def test_routes_require_session_csrf_and_admin_password(self):
        server = Mock()
        server.guard_status.return_value = {"installed": False}
        server.auth_log.return_value = {"partial": False, "rows": []}
        origin = "https://localhost:8443"
        app = create_app({"session_key": "test", "allowed_hosts": ["localhost:8443"], "password_hash": "invalid"},
                         client=Mock(), core_update_client=server)
        client = app.test_client()
        for path in ("/access/entries", "/access/guard"):
            self.assertEqual(client.get(path, base_url=origin).status_code, 303)
        server.guard_status.assert_not_called()
        server.auth_log.assert_not_called()
        with client.session_transaction(base_url=origin) as session:
            session.update(admin=True, csrf="token")
        for path in ("/access/entries", "/access/guard"):
            self.assertEqual(client.get(path, base_url=origin).status_code, 200)
        for token, status in (("", 403), ("token", 303)):
            self.assertEqual(client.post("/access/guard", base_url=origin, headers={"Origin": origin},
                                         data={"action":"install", "csrf":token}).status_code, status)
        server.guard_action.assert_not_called()
