"""Регрессии переключения изолированного web и защиты штатного nginx."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from v5.core.maintenance import containers, gateway_guard as guard
from v5.core.tls import probe
from v5.portal.app import create_app


class GuardTests(TestCase):
    def test_observer_matches_inodes_not_process_names(self):
        sample = ('LISTEN 0 511 [::]:80 [::]:* users:(("nginx",pid=12,fd=8),("nginx",pid=11,fd=8)) ino:111 sk:a\n'
                  'LISTEN 0 511 0.0.0.0:80 *:* users:(("nginx",pid=11,fd=9)) ino:112 sk:b\n'
                  'LISTEN 0 511 *:443 *:* users:(("nginx",pid=99,fd=8)) ino:113 sk:c\n')
        with patch("v5.core.observability.ssh._socket_query", return_value=sample):
            owners = guard._observed_sockets()
        self.assertEqual(owners["11"], {"111", "112"})
        self.assertEqual(owners["12"], {"111"})
        rows = guard._port_report({80: {"111", "112"}, 443: {"113"}, 8443: set(),
                                   9443: {"114"}, 9555: {"113", "112"}}, owners["11"], owners["99"])
        self.assertEqual([x["owner"] for x in rows], ["portal-gateway", "nginx.service", "Нет слушателя",
                                                   "Слушает, владелец не подтверждён", "Несколько владельцев"])
        with patch("v5.core.observability.ssh._socket_query", side_effect=OSError):
            self.assertEqual(guard._observed_sockets(), {})

    def test_docker_matches_only_labelled_gateway_pid(self):
        state = {guard.GATEWAY: {"MainPID": "42"}}
        with patch.object(containers, "run", side_effect=[Mock(stdout=b"gateway:88\n"), Mock(stdout=b"other:88\n")]):
            self.assertEqual(guard._gateway_pid(state, False), "42")
            self.assertEqual(guard._gateway_pid(state, True), "88")
            self.assertEqual(guard._gateway_pid(state, True), "0")

    def test_failed_migration_rolls_back_before_returning(self):
        events = []
        with patch.object(containers, "MODE") as mode, patch.object(containers, "prepare"), \
                patch.object(containers, "_validate"), patch.object(containers, "initialize"), \
                patch.object(containers, "_stop", side_effect=lambda state: events.append(("stop", state))), \
                patch.object(containers, "_config", side_effect=lambda state: events.append(("mode", state))), \
                patch.object(containers, "run"), patch.object(containers.subprocess, "run", return_value=Mock(returncode=1)), \
                patch.object(guard, "check", side_effect=(RuntimeError("HTTPS"), None)) as check:
            mode.exists.side_effect = [False, True]
            with self.assertRaisesRegex(RuntimeError, "HTTPS"):
                containers.switch(True)
        self.assertEqual(events, [("stop", False), ("stop", True), ("mode", False)])
        self.assertEqual(check.call_count, 2)

    def test_external_or_active_nginx_is_never_stopped_by_migration(self):
        default = {"FragmentPath": "/lib/systemd/system/nginx.service", "UnitFileState": "disabled",
                   "ActiveState": "inactive"}
        for change in ({"ActiveState": "active"}, {"UnitFileState": "enabled"}, {"DropInPaths": "custom"},
                       {"FragmentPath": "/etc/systemd/system/nginx.service"}, {}):
            with patch.object(guard, "units", return_value={guard.VENDOR: {**default, **change}}), \
                    patch.object(guard, "pristine", return_value=False), patch.object(guard, "_call") as call:
                self.assertFalse(guard.protect())
                call.assert_not_called()
        with patch.object(guard, "units", side_effect=[{guard.VENDOR: default},
                                                       {guard.VENDOR: {"UnitFileState": "masked"}}]), \
                patch.object(guard, "pristine", return_value=True), patch.object(guard, "_call") as call:
            call.return_value.returncode = 0
            self.assertTrue(guard.protect())
            call.assert_called_once_with(guard.SYSTEMCTL, "mask", "nginx.service", timeout=35)

    def test_container_mounts_exclude_engine_and_secrets(self):
        with patch.object(containers.pwd, "getpwnam", return_value=Mock(pw_uid=900, pw_gid=901)), \
                patch.object(containers, "reference", return_value="verified"):
            web = containers.command("web")
            gateway = containers.command("gateway")
        self.assertIn("--network=none", web)
        self.assertIn("900:901", web)
        self.assertNotIn("/etc/kvn-v5/gateway", " ".join(web))
        self.assertNotIn("/etc/kvn-v5/web", " ".join(gateway))
        for cmd in (web, gateway):
            self.assertIn("--read-only", cmd)
            self.assertNotIn("docker.sock", " ".join(cmd[len(containers.DOCKER):]))
            self.assertNotIn("src=/run,", " ".join(cmd))
            self.assertNotIn("--privileged", cmd)

    def test_nginx_only_checks_own_staged_file(self):
        with patch.object(Path, "is_file", return_value=True), patch.object(probe.subprocess, "run") as call:
            with self.assertRaises(ValueError):
                probe.check_nginx(Path("/tmp/.nginx-abcdefgh"))
            call.assert_not_called()
            probe.check_nginx(Path("/etc/kvn-v5/gateway/.nginx-abcdefgh"))
            self.assertEqual(call.call_args.args[0][-1], "portal-nginx-test@abcdefgh.service")

    def test_guest_cannot_run_diagnostics(self):
        rpc = Mock()
        origin = "https://localhost:8443"
        app = create_app({"session_key": "test", "allowed_hosts": ["localhost:8443"]},
                         client=Mock(), core_update_client=rpc)
        self.assertEqual(app.test_client().get("/maintenance/diagnostics", base_url=origin).status_code, 303)
        rpc.diagnose.assert_not_called()

    def test_slow_diagnostics_poll_same_job_and_report_listener_state(self):
        rpc = Mock()
        rpc.diagnose.return_value = {"services": {}, "mask": "masked", "docker": False, "free": 1024,
                                     "ports": guard._port_report({80: {"123"}, 443: set()}, {"123"}, set())}
        origin = "https://localhost:8443"
        app = create_app({"session_key": "test", "allowed_hosts": ["localhost:8443"]},
                         client=Mock(), core_update_client=rpc)
        client = app.test_client()
        with client.session_transaction(base_url=origin) as session:
            session.update(admin=True, csrf="token")
        with patch("v5.portal.jobs.wait", return_value=Mock(done=set())):
            pending = client.get("/maintenance/diagnostics", base_url=origin)
        self.assertIn(b"data-job-poll", pending.data)
        page = client.get("/maintenance/diagnostics", base_url=origin).get_data(as_text=True)
        rpc.diagnose.assert_called_once_with()
        self.assertIn("portal-gateway", page)
        self.assertIn("Нет слушателя", page)
        self.assertNotIn("123</", page)
        self.assertIn("Блокировка nginx.service штатная", page)
