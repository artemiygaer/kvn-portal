"""Выбор только живых управляемых идентичностей и границы PAM-вызова."""

import os
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from v5.core.network import relay_ssh_scope as scope


class ScopeTests(TestCase):
    def setUp(self):
        self.marker = "kvn-ssh-" + "0" * 32
        self.registry = Mock()
        self.registry.load.return_value = {
            name: {"uid": 1001, "gid": 1001, "mark": self.marker}
            for name in ("root", "admin", "panel-user", "portal-service", "user", "carl", "sudoer")
        }
        self.registry.status.return_value = "active"
        self.registry.account.return_value = SimpleNamespace(pw_uid=1001)
        self.policy = {"accounts": self.registry, "administrator": "panel-user", "direct_sudo": lambda n: n == "sudoer"}

    def test_select_unprivileged_portal_accounts(self):
        result = scope.selections(["user", "carl"], **self.policy)
        self.assertEqual([x["login"] for x in result], ["user", "carl"])
        self.assertEqual(scope.selections([], **self.policy), ())
        for invalid in ("root", "admin", "panel-user", "portal-service", "missing", "sudoer"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                scope.selections([invalid], **self.policy)
        with self.assertRaises(ValueError):
            scope.selections(["user", "user"], **self.policy)

    def test_reused_uid_does_not_inherit_choice(self):
        selected = scope.selections(["user"], **self.policy)
        self.assertEqual(tuple(scope.rechecked(selected, **self.policy)), selected)
        self.registry.load.return_value["user"]["mark"] = "kvn-ssh-" + "f" * 32
        self.assertEqual(tuple(scope.rechecked(selected, **self.policy)), ())
        self.registry.load.return_value["user"]["mark"] = self.marker
        self.registry.status.return_value = "disabled"
        self.assertEqual(tuple(scope.rechecked(selected, **self.policy)), ())

    def test_pam_only_checks_sessions_of_selected_names(self):
        fields = {"PAM_SERVICE": "sshd", "PAM_TYPE": "open_session", "PAM_USER": "carl"}
        with (patch.dict(os.environ, fields), patch.object(os, "geteuid", return_value=0),
              patch.object(scope, "saved_selections", side_effect=ValueError) as settings):
            self.assertEqual(scope.pam(("user",)), 0)
            settings.assert_not_called()
            self.assertEqual(scope.pam(("carl",)), 1)

    def test_pam_requires_applied_identity_and_moves_only_parent(self):
        fields = {"PAM_SERVICE": "sshd", "PAM_TYPE": "open_session", "PAM_USER": "carl"}
        identity = scope.selections(["carl"], **self.policy)
        with (patch.dict(os.environ, fields), patch.object(os, "geteuid", return_value=0),
              patch.object(scope, "saved_selections", side_effect=(identity, (), identity, identity)),
              patch.object(scope, "rechecked", return_value=identity), patch.object(scope, "attach") as attach):
            self.assertEqual(scope.pam(("carl",)), 1)
            attach.assert_not_called()
            self.assertEqual(scope.pam(("carl",)), 0)
            attach.assert_called_once_with(os.getppid())
