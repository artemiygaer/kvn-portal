"""Политика выхода и границы SSH TUN без изменения сети хоста."""

import base64
from ipaddress import ip_network
from pathlib import Path
import subprocess
import unittest

from v5.core.network.relay_nft import ClientScope, compile_policy, select_egress, tables
from v5.core.network.relay_policy import A, BLOCK, ExitGroup, Policy, Rule, domain
from v5.core.network.ssh_tun import (TunnelClient, TunnelGrant, authorized_keys, client_unit, server_config,
                                     shared_listener_config)


def _key(seed=7):
    body = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([seed]) * 32
    return "ssh-ed25519 " + base64.b64encode(body).decode("ascii")


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy((Rule(BLOCK, ("203.0.113.7/32",)),
                              Rule(A, suffixes=("ru", "рф"), geoip=("ru",), geosite=("category-ru",))),
                             (ExitGroup("other", ("b", "g", "d")),), "other")
        self.devices = {"b": "tun40", "g": "tun41", "d": "tun42"}

    def decide(self, address, **args):
        return self.policy.decide(address, client=args.pop("client", True), ready=args.pop("ready", {}),
                                  has_ip=lambda tag, ip: tag == "ru" and ip in ip_network("192.0.2.0/24"),
                                  has_domain=lambda tag, name: tag == "category-ru" and name == "example.net",
                                  **args)

    def test_rule_order_and_scope(self):
        self.assertEqual(self.decide("203.0.113.7", name="test.ru").action, BLOCK)
        self.assertEqual(self.decide("203.0.113.7", client=False).action, "untouched")

    def test_ru_independent_geoip_geosite_and_suffix(self):
        self.assertEqual(domain("ПРИМЕР.РФ."), "xn--e1afmkfd.xn--p1ai")
        for address, name in (("192.0.2.5", None), ("2001:db8::5", "пример.рф"),
                              ("198.51.100.2", "host.ru"), ("198.51.100.2", "example.net")):
            with self.subTest(address=address, name=name):
                self.assertEqual(self.decide(address, name=name).action, A)
        self.assertEqual(self.decide("198.51.100.2", name="example.ru.invalid").action, BLOCK)

    def test_group_failover_and_block_only_tunnel(self):
        for ready, peer in (({"b": True, "g": True}, "b"), ({"g": True, "d": True}, "g"), ({"d": True}, "d")):
            decision = self.decide("198.51.100.2", ready=ready)
            self.assertEqual((decision.action, decision.peer), ("tunnel", peer))
        self.assertEqual(self.decide("198.51.100.2").group, "other")
        self.assertEqual(self.decide("198.51.100.2").action, BLOCK)
        self.assertEqual(self.decide("192.0.2.5").action, A)

    def test_policy_compiles_dns_sets_and_egress_guard(self):
        scope = ClientScope(("wg0", "awg0"), (1001,))
        make = lambda ready: compile_policy(self.policy, scope, tables(self.policy, self.devices, ready),
                                             {"ru": ("192.0.2.0/24", "2001:db8:1::/48")}).batch(None).decode("ascii")
        connected = make({"g": True})
        self.assertIn('iifname { "wg0", "awg0" } jump select', connected)
        self.assertIn('meta skuid { 1001 } jump select', connected)
        self.assertIn('ip6 daddr @dns_1_6 counter return comment "portal-hit:2"', connected)
        self.assertIn('oifname != @allowed_0 drop', connected)
        self.assertIn('oifname @allowed_0 ct mark set (ct mark & 0x00ffffff) | 0x51000000', connected)
        self.assertEqual(connected, make({}))
        active = tables(self.policy, self.devices, {"g": True})
        down = tables(self.policy, self.devices, {})
        self.assertIn(b'allowed_0 { "tun41" }', select_egress(self.policy, active))
        self.assertEqual(select_egress(self.policy, down), b'flush set inet portal_client_routes allowed_0\n')
        self.assertIn("unreachable", down[0].seed(4)[0])
        self.assertIn("unreachable", down[0].select(6))

    def test_reject_broad_or_unsafe_scope_and_unknown_geoip(self):
        for scope in (ClientScope, lambda: ClientScope(("lo",)), lambda: ClientScope(uids=(0,)),
                      lambda: ClientScope(('wg"\n',)), lambda: ClientScope(("tun41",))):
            with self.assertRaises(ValueError):
                scope()
        with self.assertRaisesRegex(ValueError, "GeoIP"):
            compile_policy(self.policy, ClientScope(("wg0",)), tables(self.policy, self.devices, {}), {})


class SSHTests(unittest.TestCase):
    def test_shared_listener_limits_the_exact_tunnel_account_and_port(self):
        config = shared_listener_config(addresses=("192.0.2.2",), user="portal-tunnel",
                                        keys_file="/var/lib/portal-relay/authorized_keys")
        self.assertEqual(config.splitlines()[0],
                         b"Match User portal-tunnel LocalAddress 192.0.2.2 LocalPort 22")
        self.assertEqual(config.splitlines()[-1], b"Match all")
        for rule in (b"MaxSessions 0", b"AuthorizedKeysCommand none", b"PermitTunnel point-to-point",
                     b"AllowTcpForwarding no", b"AllowAgentForwarding no", b"PasswordAuthentication no"):
            self.assertIn(b"    " + rule, config.splitlines())
        for text in (b"\nPort ", b"\nHostKey ", b"\nPermitRootLogin "):
            self.assertNotIn(text, config)
        with self.assertRaises(ValueError):
            shared_listener_config(addresses=("192.0.2.2,*",), user="portal-tunnel", keys_file="/tmp/keys")

    def test_standard_port_uses_openssh_known_hosts_syntax(self):
        for address in ("192.0.2.2", "2001:db8::2"):
            client = TunnelClient(address, 22, "portal-tunnel", 40, 41, _key())
            self.assertEqual(client.known_hosts(), f"{address} {_key()}\n".encode())
            command = client.command(identity="/run/portal-tun/id", known_hosts="/run/portal-tun/known_hosts")
            self.assertEqual(command[command.index("-p") + 1], "22")

    def test_client_uses_pinned_key_and_reconnect_signals(self):
        client = TunnelClient("2001:db8::2", 28222, "portal-tunnel", 40, 41, _key())
        self.assertEqual(client.known_hosts(), f"[2001:db8::2]:28222 {_key()}\n".encode())
        command = client.command(identity="/run/portal-tun/id", known_hosts="/run/portal-tun/known_hosts")
        for option in ("40:41", "ExitOnForwardFailure=yes", "StrictHostKeyChecking=yes", "ServerAliveCountMax=3"):
            self.assertIn(option, command)
        if Path(command[0]).is_file():
            config = subprocess.run((command[0], "-G", *command[1:]), check=True, capture_output=True, timeout=5).stdout
            self.assertIn(b"tunnel point-to-point\n", config)

    def test_client_unit_restarts_unprivileged(self):
        client = TunnelClient("192.0.2.2", 28222, "portal-tunnel", 40, 41, _key())
        unit = client_unit(client, identity="/var/lib/portal-tunnels/id", known_hosts="/etc/portal-tunnels/known_hosts",
                           local_user="portal-tunnel")
        for setting in ("User=portal-tunnel", "Restart=always", "CapabilityBoundingSet=", "DeviceAllow=/dev/net/tun rw"):
            self.assertIn(setting.encode() + b"\n", unit)

    def test_listener_no_shell_or_proxy(self):
        content = server_config(address="192.0.2.2", port=28222, user="portal-tunnel", host_key="/etc/portal-tun/host",
                                keys_file="/etc/portal-tun/keys", pid_file="/run/portal-tun/sshd.pid")
        for option in ("MaxSessions 0", "PasswordAuthentication no", "AllowTcpForwarding no", "PermitRootLogin no",
                       "PermitTunnel point-to-point"):
            self.assertIn(option.encode(), content)
        grants = (TunnelGrant("192.0.2.1", 41, _key()), TunnelGrant("198.51.100.1", 40, _key(9)))
        self.assertEqual(authorized_keys(grants).splitlines()[0],
                         f'from="198.51.100.1",restrict,tunnel="40" {_key(9)}'.encode())
        with self.assertRaises(ValueError):
            authorized_keys((grants[0], grants[0]))

    def test_no_arbitrary_flags_user_paths_or_key_comments(self):
        for fields in (("-oProxyCommand=x", 28222, "portal-tunnel", 40, 41, _key()),
                       ("192.0.2.2", 23, "portal-tunnel", 40, 41, _key()),
                       ("192.0.2.2", 28222, "root", 40, 41, _key()),
                       ("192.0.2.2", 28222, "portal-tunnel", 99, 41, _key()),
                       ("192.0.2.2", 28222, "portal-tunnel", 40, 41, _key() + "\nPermitRootLogin yes")):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                TunnelClient(*fields)
        client = TunnelClient("192.0.2.2", 28222, "portal-tunnel", 40, 41, _key())
        for path in ("/tmp/%h", "/tmp/../root/id", "./key"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                client.command(identity=path, known_hosts="/tmp/k")
