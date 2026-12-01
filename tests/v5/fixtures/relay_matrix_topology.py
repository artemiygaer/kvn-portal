"""Выделенные интерфейсы и реальные клиенты для учебного маршрута A/B."""

import http.client
import json
import os
from pathlib import Path
import pwd
import re
import socket
import subprocess
from uuid import uuid4

from check_ssh_tun_vm import public, run, stop, wait_until
from v5.core.network.relay_nft import ClientNftables, TABLE, compile_policy, tables
from v5.core.network.relay_policy import A, BLOCK, ExitGroup, Policy, Rule
from v5.core.network.relay_switch import KernelSwitch
from v5.core.network.ssh_tun import SSHD, TunnelClient, TunnelGrant, authorized_keys, server_config
from v5.modules.amneziawg.profile import Profile
from v5.modules.host_tunnel.config import AWG, WG, Peer as TunnelPeer, Settings
from v5.modules.host_tunnel.firewall import TunnelFirewall
from v5.modules.host_tunnel.runtime import TunnelRuntime
from v5.modules.host_tunnel.state import State
from v5.modules.xray.runtime import CLIENT_SLICE, Runtime


PORT = 31309
DESTINATIONS = ("198.51.100.11", "198.51.100.12", "198.51.100.13")
V6 = ("2001:db8:31::11", "2001:db8:31::12")
DIRECT = "192.0.2.1"
TUNNEL = "10.250.73.1"
_FETCH = ("import sys,urllib.request; p=urllib.request.build_opener(urllib.request.ProxyHandler({})); "
          "sys.stdout.write(p.open(sys.argv[1],timeout=2).read().decode())")


def fetch(address):
    host = f"[{address}]" if ":" in address else address
    return "/usr/bin/python3", "-c", _FETCH, f"http://{host}:{PORT}/"


def guard():
    assert os.geteuid() == 0 and socket.gethostname() == "kvn-v5-isolated"
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "kvn-v5-isolated-001"


class Topology:
    def __init__(self, path, clean):
        guard()
        self.root, self.clean = path, clean
        self.modules = {}
        self.root.chmod(0o755)
        nonce = "pl" + uuid4().hex[:6]
        self.nonce, self.exit = nonce, nonce + "b"
        assert run("ip", "link", "show", "tun40", check=False).returncode
        assert run("nft", "list", "table", "inet", TABLE, check=False).returncode
        self.link(self.exit, self.nonce + "v", "192.0.2.1/30", "192.0.2.2/30")
        for address in DESTINATIONS:
            run("ip", "-n", self.exit, "addr", "add", address + "/32", "dev", "lo")
        run("ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.2", "dev", self.nonce + "v")
        self.clean.callback(run, "ip", "route", "del", "198.51.100.0/24", check=False)
        for namespace, address in ((None, "2001:db8:30::1/64"), (self.exit, "2001:db8:30::2/64")):
            prefix = ("ip", "-n", namespace) if namespace else ("ip",)
            device = self.nonce + "v" if namespace is None else "uplink"
            run(*prefix, "-6", "addr", "add", address, "dev", device, "nodad")
        for address in V6:
            run("ip", "-n", self.exit, "-6", "addr", "add", address + "/128", "dev", "lo", "nodad")
        run("ip", "-6", "route", "add", "2001:db8:31::/64", "via", "2001:db8:30::2", "dev", self.nonce + "v")
        self.clean.callback(run, "ip", "-6", "route", "del", "2001:db8:31::/64", check=False)
        echo = ("import socket\nfrom http.server import BaseHTTPRequestHandler,ThreadingHTTPServer\n"
                "class Echo(BaseHTTPRequestHandler):\n"
                " def do_GET(self):\n"
                "  body = self.client_address[0].removeprefix('::ffff:').encode()\n"
                "  self.send_response(200)\n"
                "  self.send_header('Content-Length', str(len(body)))\n"
                "  self.end_headers()\n"
                "  self.wfile.write(body)\n"
                "class Server(ThreadingHTTPServer):\n"
                " address_family = socket.AF_INET6\n"
                f"Server(('::',{PORT}), Echo).serve_forever()\n")
        server, log = self.launch("echo", self.exit, "/usr/bin/python3", "-c", echo)
        wait_until(lambda: f":{PORT}" in run("ip", "netns", "exec", self.exit, "ss", "-lnt").stdout, server, log)
        self.start_ssh_tun()

    def link(self, ns, host_device, left, right):
        run("ip", "netns", "add", ns)
        self.clean.callback(run, "ip", "netns", "delete", ns, check=False)
        run("ip", "link", "add", host_device, "type", "veth", "peer", "name", "uplink", "netns", ns)
        self.clean.callback(run, "ip", "link", "delete", host_device, check=False)
        run("ip", "addr", "add", left, "dev", host_device)
        run("ip", "link", "set", host_device, "up")
        run("ip", "-n", ns, "link", "set", "lo", "up")
        run("ip", "-n", ns, "addr", "add", right, "dev", "uplink")
        run("ip", "-n", ns, "link", "set", "uplink", "up")

    def launch(self, name, ns, *argv):
        path = self.root / (name + ".log")
        out = self.clean.enter_context(path.open("wb"))
        prefix = ("ip", "netns", "exec", ns) if ns else ()
        job = subprocess.Popen((*prefix, *argv), start_new_session=True, stdout=out, stderr=out, stdin=subprocess.DEVNULL)
        self.clean.callback(stop, job)
        return job, path

    def start_ssh_tun(self):
        account = pwd.getpwnam("kvnlab")
        host, identity = (self.root / name for name in ("b-host", "a-identity"))
        for key in (host, identity):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
        os.chown(identity, account.pw_uid, account.pw_gid)
        for ns, name, address in ((None, "tun40", TUNNEL), (self.exit, "tun49", "10.250.73.2")):
            ip = ("ip", "-n", ns) if ns else ("ip",)
            run(*ip, "tuntap", "add", "dev", name, "mode", "tun", "user", str(account.pw_uid))
            if not ns:
                self.clean.callback(run, "ip", "link", "del", name, check=False)
            run(*ip, "addr", "add", address + "/30", "dev", name)
            run(*ip, "link", "set", name, "up")
        auth, cfg, known = (self.root / name for name in ("b-auth", "b-config", "b-known"))
        auth.write_bytes(authorized_keys((TunnelGrant(DIRECT, 49, public(identity)),)))
        auth.chmod(0o644)
        cfg.write_bytes(server_config(address="192.0.2.2", port=28222, user="kvnlab", host_key=str(host),
                                      keys_file=str(auth), pid_file=str(self.root / "b.pid")))
        b, log = self.launch("b-sshd", self.exit, SSHD, "-D", "-e", "-f", str(cfg))
        wait_until(lambda: ":28222" in run("ip", "netns", "exec", self.exit, "ss", "-lnt").stdout, b, log)
        spec = TunnelClient("192.0.2.2", 28222, "kvnlab", 40, 49, public(host))
        known.write_bytes(spec.known_hosts())
        self.dial, log = self.launch("a-ssh", None, "runuser", "-u", "kvnlab", "--", *spec.command(
            identity=str(identity), known_hosts=str(known)))
        wait_until(lambda: run("ping", "-c1", "-W1", "10.250.73.2", check=False).returncode == 0, self.dial, log)

    def host_tunnel(self, name, kind, tool, index):
        client = self.nonce + str(index)
        self.link(client, self.nonce + "w" + str(index), f"192.0.2.{4 * index + 1}/30", f"192.0.2.{4 * index + 2}/30")
        assert run("ip", "link", "show", name, check=False).returncode, name
        run("ip", "link", "add", name, "type", kind)
        self.clean.callback(run, "ip", "link", "del", name, check=False)
        spec = WG if kind == "wireguard" else AWG
        run("ip", "link", "set", name, "alias", spec.alias)
        run("ip", "-n", client, "link", "add", "client0", "type", kind)
        factory = []
        server_key = None
        for suffix in ("a", "c"):
            secret = run(tool, "genkey").stdout
            if suffix == "a":
                server_key = secret.strip()
            private = self.root / f"{name}-{suffix}"
            private.write_text(secret)
            private.chmod(0o600)
            pub = subprocess.check_output((tool, "pubkey"), input=secret.encode()).decode().strip()
            factory.append((private, pub))
        a, c = factory
        addr = f"10.77.{index}.2"
        port = 51880 + index
        run(tool, "set", name, "listen-port", str(port), "private-key", str(a[0]), "peer", c[1], "allowed-ips", addr + "/32")
        run("ip", "netns", "exec", client, tool, "set", "client0", "private-key", str(c[0]), "peer", a[1],
            "allowed-ips", "198.51.100.0/24", "endpoint", f"192.0.2.{4 * index + 1}:{port}")
        run("ip", "addr", "add", f"10.77.{index}.1/24", "dev", name)
        run("ip", "link", "set", name, "up")
        run("ip", "-n", client, "addr", "add", addr + "/24", "dev", "client0")
        run("ip", "-n", client, "link", "set", "client0", "up")
        run("ip", "-n", client, "route", "add", "198.51.100.0/24", "dev", "client0")
        run("ip", "-n", self.exit, "route", "add", f"10.77.{index}.0/24", "via", DIRECT, "dev", "uplink")
        firewall = TunnelFirewall(spec)
        settings = Settings(f"10.77.{index}.1/24", server_key, (TunnelPeer(c[1], addr),), egress=self.nonce + "v")
        profile = Profile.modern(run(tool, "genpsk").stdout.strip()) if spec == AWG else None
        private_dir = self.root / (name + "-data")
        private_dir.mkdir(mode=0o700)
        saved = private_dir / "settings.json"
        State(spec, settings, profile).save(saved)
        self.modules[kind] = (spec, saved, port)
        firewall.apply_compiled(firewall.compile(settings))
        self.clean.callback(firewall.apply_compiled, firewall.compile(None))
        # Docker может ставить общий FORWARD policy drop. На стенде явно разрешаем
        # только тестовые интерфейсы; production-правила Docker не редактируются.
        if run("/usr/sbin/iptables", "-S", "DOCKER-USER", check=False).returncode == 0:
            for direction, linked in (("-i", name), ("-o", name)):
                args = ("DOCKER-USER", direction, linked, "-j", "ACCEPT")
                run("/usr/sbin/iptables", "-I", *args)
                self.clean.callback(run, "/usr/sbin/iptables", "-D", *args, check=False)
        return client, DIRECT

    def disable_host_modules(self):
        for kind, (spec, path, port) in self.modules.items():
            saved = path.read_bytes()
            client_ip, = State.load(spec, path).settings.peers
            udp = ("/usr/bin/ss", "-lnHu", f"sport = :{port}")
            assert run(*udp).stdout.strip(), kind
            runtime = TunnelRuntime(spec)
            runtime.stop()
            assert not run(*udp).stdout.strip() and runtime.link() is None, kind
            assert run("nft", "list", "table", "inet", runtime.firewall.table, check=False).returncode, kind
            assert path.read_bytes() == saved and State.load(spec, path).settings.peers == (client_ip,), kind

    def install(self, scope):
        rules = (Rule(A, (DESTINATIONS[0], V6[0])), Rule(BLOCK, (DESTINATIONS[2],)))
        policy = Policy(rules, (ExitGroup("exits", ("b",)),), "exits")
        devices = {"b": "tun40"}
        routes = tables(policy, devices, {})
        for family in (4, 6):
            for args in routes[0].seed(family):
                run(*args)
            self.clean.callback(run, "ip", f"-{family}", "route", "flush", "table", "18400", check=False)
            self.clean.callback(run, "ip", f"-{family}", "rule", "del", "priority", "18400", check=False)
        nft = ClientNftables()
        self.clean.callback(run, "nft", "delete", "table", "inet", TABLE, check=False)
        plan = compile_policy(policy, scope, routes, {})
        nft.apply_compiled(plan)
        self.switch = KernelSwitch(policy, devices, plan, nft=nft, ip=lambda args: run(*args))
        self.switch.switch({"b": True})

    def forwarding(self):
        key = "net.ipv4.ip_forward"
        before = run("sysctl", "-n", key).stdout.strip()
        run("sysctl", "-qw", key + "=1")
        self.clean.callback(run, "sysctl", "-qw", key + "=" + before)


class Xray:
    def __init__(self, topology, image):
        self.docker = "/usr/bin/docker"
        assert run(self.docker, "info", "--format", "{{.CgroupDriver}} {{.CgroupVersion}}", timeout=40).stdout.strip() == "systemd 2"
        run("systemctl", "start", CLIENT_SLICE)
        with socket.socket() as incoming, socket.socket() as local_proxy:
            for listener in (incoming, local_proxy):
                listener.bind(("127.0.0.1", 0))
            server_port, self.port = (listener.getsockname()[1] for listener in (incoming, local_proxy))
        account = str(uuid4())
        # Freedom блокирует документальные IP по умолчанию. Исключение действует
        # только для тестового HTTP-узла внутри изолированной VM.
        echo_only = {"action": "allow", "network": "tcp", "port": PORT, "ip": list(DESTINATIONS)}
        self.launch(topology, image, "kvn-v5-xray", server_port, CLIENT_SLICE,
                    "vless", {"decryption": "none", "clients": [{"id": account}]},
                    {"protocol": "freedom", "settings": {"finalRules": [echo_only, {"action": "block", "blockDelay": "1"}]}})
        self.launch(topology, image, "portal-fixture-xray-client", self.port, None, "http", {},
                    {"protocol": "vless", "settings": {"vnext": [{
                        "address": "127.0.0.1", "port": server_port, "users": [{"id": account, "encryption": "none"}]}]}})
        try:
            assert self.fetch(DESTINATIONS[0]) == DIRECT, "Не работает пара Xray-клиент/сервер до загрузки правил"
        except (OSError, AssertionError):
            for name in ("kvn-v5-xray", "portal-fixture-xray-client"):
                logs = topology.root / (name + ".log")
                lines = "\n".join(logs.read_text(errors="replace").splitlines()[-9:])
                lines = re.sub(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", "(учебный идентификатор)", lines)
                os.write(2, f"{name}: {lines}\n".encode())
            raise

    def launch(self, topology, image, name, port, cgroup, protocol, inbound, outbound):
        assert run(self.docker, "inspect", name, check=False).returncode
        conf = topology.root / name
        conf.mkdir(mode=0o750)
        os.chown(conf, 0, 65532)
        path = conf / "config.json"
        path.write_text(json.dumps({"log": {"loglevel": "debug"}, "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": protocol,
                                                   "settings": inbound}], "outbounds": [outbound]}))
        os.chown(path, 0, 65532)
        path.chmod(0o640)
        args = list(Runtime(image, conf, cgroup).arguments(test=False))
        args[args.index("--name") + 1] = name
        proc, log = topology.launch(name, None, self.docker, *args)
        topology.clean.callback(run, self.docker, "rm", "-f", name, check=False, timeout=30)
        wait_until(lambda: f":{port}" in run("ss", "-lnt").stdout, proc, log)

    def fetch(self, destination):
        proxy = http.client.HTTPConnection("127.0.0.1", self.port, timeout=6)
        try:
            proxy.request("GET", f"http://{destination}:{PORT}/", headers={"Connection": "close"})
            response = proxy.getresponse()
            return response.read(64).decode("ascii") if response.status == 200 else ""
        finally:
            proxy.close()
