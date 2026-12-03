"""Контракт имён служб и одинаковые команды в панели и в документации."""

import hashlib
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from v5.core.maintenance.operator_setup import NAMES, POLICY, reconcile
from v5.core.maintenance.release_poll import schedule
from v5.core.release import UNIT_FILES

ROOT = Path(__file__).parents[2]


class OperatorSetupTests(TestCase):
    def test_exact_unit_contract_and_shared_help(self):
        source = ROOT / "v5/install/systemd"
        self.assertEqual(len(NAMES), 33)
        self.assertEqual(set(NAMES.values()), set(UNIT_FILES))
        self.assertEqual(set(UNIT_FILES), {path.name for path in source.iterdir()})
        self.assertTrue(all(alias.startswith("portal-") for alias in NAMES))
        for unit in UNIT_FILES:
            description, = re.findall(r"^Description=.*", (source / unit).read_text(), re.M)
            self.assertTrue(description.startswith("Description=Портал:"))
        html = (ROOT / "v5/portal/templates/_operator_commands.html").read_text()
        command = re.search(r"<pre><code>(.*?)</code></pre>", html, re.S)[1]
        self.assertIn(command, (ROOT / "v5/DEPLOY.md").read_text())

    def with_units(self, directory):
        root = Path(directory)
        for unit in UNIT_FILES:
            (root / unit).write_text("[Unit]\nDescription=Тест\n")
        # Производственный метод проверяет владельца 0. В обычном CI имитируем UID.
        original = Path.lstat

        def fake_lstat(path):
            fields = list(original(path))
            fields[4] = 0
            return os.stat_result(fields)

        self.enterContext(patch.object(Path, "lstat", fake_lstat))
        return root

    def test_aliases_are_relative_and_idempotent(self):
        with TemporaryDirectory() as directory:
            root, reload = self.with_units(directory), Mock()
            self.assertEqual(reconcile(root, reload=reload), (33, True))
            self.assertEqual(reconcile(root, reload=reload), (0, False))
            self.assertIn(b"ConditionPathExists=|/var/lib/kvn-v5/provision/relay-settings.json",
                          (root / POLICY).read_bytes())
            reload.assert_called_once()
            self.assertEqual({name: os.readlink(root / name) for name in NAMES}, NAMES)

    def test_foreign_name_never_overwritten_and_preflight_atomic(self):
        with TemporaryDirectory() as directory:
            root, reload = self.with_units(directory), Mock()
            (root / "portal-web.service").write_text("Другая служба")
            with self.assertRaisesRegex(ValueError, "Имя службы уже занято"):
                reconcile(root, reload=reload)
            self.assertEqual(list(root.glob("portal-*")), [root / "portal-web.service"])
            reload.assert_not_called()

    def test_migrate_only_exact_policy_and_do_not_restart(self):
        with TemporaryDirectory() as directory:
            root, reload = self.with_units(directory), Mock()
            old = b"old known service"
            path = root / POLICY
            path.write_bytes(b"locally customized")
            with patch("v5.core.maintenance.operator_setup._V5010_POLICY", hashlib.sha256(old).hexdigest()):
                self.assertEqual(reconcile(root, reload=reload), (33, False))
                self.assertEqual(path.read_bytes(), b"locally customized")
                path.write_bytes(old)
                self.assertEqual(reconcile(root, reload=reload), (0, True))
                self.assertIn(b"RuntimeDirectory=portal-relay", path.read_bytes())
            self.assertEqual(reload.call_count, 2)

    def test_timer_probe_checks_both_generations(self):
        run = Mock()
        run.return_value.returncode = 0
        schedule(run=run)
        run.assert_called_once()
        args = run.call_args.args[0]
        self.assertEqual(args[-2:], ("portal-core-release-check.timer", "kvn-v5-core-release-check.timer"))
