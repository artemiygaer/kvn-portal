"""Контракт ограниченной истории двух ролей и переходы по состоянию TUN."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from v5.core.agent import AgentApplication
from v5.core.contracts import CORE_API_VERSION
from v5.core.credentials import hash_admin_password
from v5.core.network.relay_history import MAX_RECORDS, PAGE_SIZE, RETENTION, Reading, Sessions
from v5.core.network.relay_monitor import RelayMonitor
from v5.core.private_files import write_private
from v5.portal.app import create_app


def target(ident="out:b", role="out", state="ready", *, rx=10, tx=20, inode="4", generation=0, reason=None):
    return {ident: ({"role": role, "device": "tun42", "active": True}, state, Reading(inode, generation, rx, tx), reason)}


class RelayHistoryTests(TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.now = 4_000_000
        self.file = self.root / "telemetry.json"
        self.book = Sessions(self.file, boot_id="initial", clock=lambda: self.now)

    def at(self, elapsed, values):
        self.now = 4_000_000 + elapsed
        self.book.sample(values)
        return self.book.view()

    def test_counters_probe_loss_and_reconnect(self):
        self.assertEqual(self.at(0, target())["rows"][0]["uptime"], 0)
        running = self.at(5, target(rx=610, tx=220))["rows"][0]
        self.assertEqual((running["rx"], running["tx"], running["rate_rx"], running["rate_tx"]), (600, 200, 120, 40))
        closed = self.at(8, target(state="probe", rx=640, tx=230, reason="probe"))["history"][0]
        self.assertEqual((closed["reason"], closed["rx"], closed["tx"], closed["duration"]), ("probe", 630, 210, 8))
        self.assertEqual(self.at(10, target(rx=660, tx=240))["rows"][0]["uptime"], 0)
        closed = self.at(15, target(state="transport", rx=670, tx=250, generation=1, reason="transport"))["history"][0]
        self.assertEqual((closed["reason"], closed["rx"], closed["tx"]), ("transport", 10, 10))
        self.at(16, target(rx=700, tx=300, generation=1))
        closed = self.at(23, target(state="disabled", rx=800, tx=400, generation=1, reason="disabled"))["history"][0]
        self.assertEqual((closed["reason"], closed["duration"]), ("disabled", 7))

    def test_restart_reboot_and_counter_reset(self):
        self.at(0, target())
        self.at(61, target(rx=190, tx=60))
        self.book = Sessions(self.file, boot_id="initial", clock=lambda: self.now)
        self.assertEqual(self.at(65, target(rx=195, tx=65))["rows"][0]["uptime"], 65)
        with patch("v5.core.network.relay_history.write_private", wraps=write_private) as persistence:
            self.at(69, target(rx=200, tx=80))
            self.at(75, target(rx=210, tx=90))
            persistence.assert_not_called()
        reset = self.at(80, target(rx=1, tx=2, inode="5"))
        self.assertEqual(reset["history"][0]["reason"], "unknown")
        self.assertEqual((reset["rows"][0]["rx"], reset["rows"][0]["tx"]), (0, 0))
        self.book = Sessions(self.file, boot_id="next", clock=lambda: self.now)
        reboot = self.at(90, target(rx=190, tx=60, inode="5"))
        self.assertEqual(reboot["rows"][0]["uptime"], 0)
        self.assertEqual([row["reason"] for row in reboot["history"]], ["unknown", "unknown"])
        self.assertEqual(reboot["history"][0]["ended"], 4_000_080)

    def test_bounds_and_filters(self):
        def ended(index, age=0):
            return {"id": "out:b" if index % 2 else "in:" + "a" * 32, "role": "out" if index % 2 else "in",
                    "started": self.now - age - 1, "ended": self.now - age, "duration": 1,
                    "rx": 0, "tx": 0, "reason": "unknown"}

        self.book.closed.extend(ended(index, index) for index in range(MAX_RECORDS + 2))
        self.book.closed.append(ended(1, RETENTION))
        self.book.sample({})
        self.assertEqual(len(json.loads(self.file.read_bytes())["closed"]), MAX_RECORDS)
        window = self.book.view(match="out:b", hours=1)
        self.assertTrue(window["truncated"])
        self.assertEqual(len(window["history"]), PAGE_SIZE)
        self.assertTrue(all(row["id"] == "out:b" for row in window["history"]))
        self.now += RETENTION
        self.book.sample({})
        self.assertEqual(self.book.view()["history"], [])
        self.assertIsNone(self.book.expiry_timeout())

    def test_idle_sampling_has_no_timer_and_no_disk_write(self):
        store = Mock(config=self.root / "relay" / "enrollment.json")
        store.status.return_value = {"enrolled": False}
        monitor = RelayMonitor(store=store, pair_root=self.root, boot_id="fixture")
        with patch("v5.core.network.relay_monitor.DirectoryEvents") as events:
            events.return_value.wait.side_effect = InterruptedError
            with self.assertRaises(InterruptedError):
                monitor.run()
            events.return_value.wait.assert_called_once_with(None)
        self.assertFalse(self.file.exists())
        self.assertEqual(monitor.view(match="", hours=24)["rows"], [])

    def test_monitored_payload_is_projected_and_stale(self):
        store = Mock()
        store.status.return_value = {
            "observed": {"ready": {"b": True}, "active": "b", "revision": "x", "error": False},
            "revision": "x", "settings": {"priority": "b"}, "peers": [{"id": "b", "interface": "tun40"}],
        }
        write_private(self.root / "pairs.json", json.dumps({
            "drafts": {"b": {"connected": True, "offer": {"to": "192.0.2.3", "port": 22, "key": "NOT FOR API"}}},
            "accepted": {},
        }).encode())
        monitor = RelayMonitor(store=store, pair_root=self.root, boot_id="fixture", clock=lambda: self.now,
                               read_link=lambda *_: (True, Reading("4", 0, 100, 100)))
        self.assertTrue(monitor.sample())
        app = AgentApplication(os.getuid(), relay=monitor)
        call = {"method": "relay.history", "version": CORE_API_VERSION, "params": {"peer": "out:b", "hours": 24}}
        self.assertFalse(app.dispatch(os.getuid() + 1, call)["ok"])
        self.assertFalse(app.dispatch(os.getuid(), {**call, "params": {"peer": "../../", "hours": 24}})["ok"])
        result = app.dispatch(os.getuid(), call)["result"]
        self.assertNotIn("NOT FOR API", json.dumps(result))
        self.assertEqual((result["rows"][0]["state"], result["rows"][0]["port"]), ("ready", 22))
        self.now += 21
        self.assertEqual(app.dispatch(os.getuid(), call)["result"]["rows"][0]["state"], "stale")

    def test_web_filter_has_stale_waiting_and_latest_rates(self):
        backend, controller = Mock(), Mock()
        controller.relay_status.return_value = {"enrolled": False}
        backend.relay_history.return_value = {"checked": self.now, "options": ["out:b", "in:" + "a" * 32],
            "rows": [{"id": "out:b", "role": "out", "device": "tun40", "state": "stale", "uptime": 300,
                      "rate_rx": None, "rate_tx": None, "rx": 300, "tx": 200},
                     {"id": "in:" + "a" * 32, "role": "in", "device": "tun41", "state": "unmeasured", "uptime": None,
                      "rate_rx": None, "rate_tx": None, "rx": None, "tx": None}],
            "history": [{"id": "out:b", "started": self.now - 200, "ended": self.now - 100, "duration": 100,
                         "reason": "probe", "rx": 300, "tx": 200}]}
        config = {"session_key": "test-history", "allowed_hosts": ["localhost:8443"],
                  "password_hash": hash_admin_password("test-history-password")}
        client = create_app(config, client=backend, core_update_client=controller).test_client()
        origin = "https://localhost:8443"
        with client.session_transaction(base_url=origin) as session:
            session.update(admin=True, csrf="test")
        result = client.get("/network/relay?peer=out:b&hours=2", base_url=origin)
        self.assertEqual(result.status_code, 200)
        self.assertIn("Замер устарел".encode(), result.data)
        self.assertIn("Нет замера".encode(), result.data)
        self.assertIn("Отказ проверки выхода".encode(), result.data)
        backend.relay_history.assert_called_once_with("out:b", 2)
