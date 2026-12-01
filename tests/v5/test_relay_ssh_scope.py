"""Выбор только живых управляемых идентичностей и границы PAM-вызова."""

import os
from hashlib import md5
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from v5.core.network import relay_ssh_scope as scope
from v5.core.network.relay_pam import transform
from v5.core.network.relay_nft import ClientScope, compile_policy, tables
from v5.core.network.relay_policy import ExitGroup, Policy
from v5.core.network.relay_sources import resolve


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

    def test_pam_change_only_own_block_and_before_user_environment(self):
        baseline = (b"# sshd stock\n@include common-session\n"
                    b"session required pam_env.so user_readenv=1\n")
        expected = md5(baseline, usedforsecurity=False).hexdigest()
        configured = transform(baseline, ("user", "carl"), expected)
        self.assertIn(b"user notin carl:user\n", configured)
        self.assertLess(configured.index(b"pam_exec.so"), configured.index(b"user_readenv"))
        self.assertEqual(transform(configured, ("user", "carl"), expected), configured)
        self.assertEqual(transform(configured, (), expected), baseline)
        for foreign in (configured.replace(b"quiet user notin", b"quiet user in"), baseline + b"# local"):
            with self.assertRaises(ValueError):
                transform(foreign, ("carl",), expected)

    def test_sudo_may_return_zero_for_a_definitive_denial(self):
        response = SimpleNamespace(returncode=0, stdout=b"User carl is not allowed to run sudo on test.\n", stderr=b"")
        with patch.object(scope.Path, "exists", return_value=True), patch.object(scope.subprocess, "run", return_value=response):
            self.assertFalse(scope._sudo_privilege("carl"))
            with self.assertRaises(scope.ScopeUnavailable):
                scope._sudo_privilege("user")
            response.stdout += b"Unexpected warning\n"
            with self.assertRaises(scope.ScopeUnavailable):
                scope._sudo_privilege("carl")
            response.stdout = b"User carl may run the following commands on test:\n    (ALL) ALL\n"
            self.assertTrue(scope._sudo_privilege("carl"))

    def test_compile_separates_ssh_and_xray_and_keeps_ipv6_closed(self):
        identities = scope.selections(["carl"], **self.policy)
        requested = {"interfaces": ["awg0"], "xray": True, "ssh": list(identities)}
        effective = resolve(ClientScope(("wg0",)), requested, identities)
        self.assertEqual(effective.interfaces, ("awg0",))
        policy = Policy((), (ExitGroup("exits", ("b",)),), "exits")
        routes = tables(policy, {"b": "tun40"}, {"b": True})
        plan = compile_policy(policy, effective, routes, {})
        self.assertIn('meta skuid { 1001 } socket cgroupv2 level 2 "portal.slice/portal-ssh.slice"', "\n".join(plan.commands))
        self.assertIn('socket cgroupv2 level 2 "portal.slice/portal-xray.slice"', "\n".join(plan.commands))
        self.assertIn("unreachable", routes[0].select(6))
        self.assertIn("tun40", routes[0].select(4))
        with self.assertRaises(ValueError):
            resolve(ClientScope(uids=(65532,)), requested, identities)
