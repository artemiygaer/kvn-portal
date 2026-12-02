"""Четыре сетевых пространства в учебной Debian: A, B, Г, Д."""

from contextlib import ExitStack
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from check_ssh_tun_vm import public, run, stop, wait_until
from v5.core.network.geodata import DomainSet
from v5.core.network.relay_dns import DNSBook
from v5.core.network.relay_nft import ClientNftables, ClientScope, compile_policy, tables
from v5.core.network.relay_policy import A, ExitGroup, Policy, Rule
from v5.core.network.relay_switch import KernelSwitch
from v5.core.network.ssh_tun import SSHD, TunnelClient, TunnelGrant, authorized_keys, server_config


def main():
    assert os.geteuid() == 0 and socket.gethostname() == "kvn-v5-isolated"
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "kvn-v5-isolated-001"
    nonce = "pf" + uuid4().hex[:7]
    ingress = nonce + "a"
    uid = pwd.getpwnam("kvnlab").pw_uid
    gid = pwd.getpwnam("kvnlab").pw_gid
    labels = ("b", "g", "d")
    target = "198.51.100.12"
    direct_target = "198.51.100.11"
    names = {"site.ru": "198.51.100.13", "пример.рф": "198.51.100.14", "category.example": "198.51.100.15"}
    with TemporaryDirectory(prefix="portal-failover-", dir="/run") as temp, ExitStack() as clean:
        root = Path(temp)
        root.chmod(0o755)

        def namespace(name):
            run("ip", "netns", "add", name)
            clean.callback(run, "ip", "netns", "delete", name)
            run("ip", "-n", name, "link", "set", "lo", "up")

        def launch(ns, log, *command):
            out = clean.enter_context(log.open("wb"))
            result = subprocess.Popen(("ip", "netns", "exec", ns, *command), stdin=subprocess.DEVNULL,
                                      stdout=out, stderr=out, start_new_session=True)
            clean.callback(stop, result)
            return result

        namespace(ingress)
        clients, client_commands, interfaces, checks, sources = {}, {}, {}, {}, {}
        for index, label in enumerate(labels):
            remote = nonce + label
            namespace(remote)
            left = nonce + str(index)
            x = index * 4 + 1
            underlay_a, underlay_b = f"192.0.2.{x}", f"192.0.2.{x+1}"
            tun_a, tun_b = f"tun{40+index}", "tun49"
            inner_a, inner_b = f"10.250.80.{x}", f"10.250.80.{x+1}"
            run("ip", "link", "add", left, "netns", ingress, "type", "veth", "peer", "name", remote, "netns", remote)
            for ns, netdev, ip_addr, tun, inner in ((ingress, left, underlay_a, tun_a, inner_a),
                                                  (remote, remote, underlay_b, tun_b, inner_b)):
                ip = ("ip", "-n", ns)
                run(*ip, "addr", "add", ip_addr + "/30", "dev", netdev)
                run(*ip, "link", "set", netdev, "up")
                run(*ip, "tuntap", "add", "dev", tun, "mode", "tun", "user", str(uid))
                run(*ip, "addr", "add", inner + "/30", "dev", tun)
                run(*ip, "link", "set", tun, "up")
            for ip_addr in (target, direct_target, *names.values()):
                run("ip", "-n", remote, "addr", "add", ip_addr + "/32", "dev", "lo")
            if index == 0:
                run("ip", "-n", ingress, "route", "add", "198.51.100.0/24", "via", underlay_b)
            peer = root / label
            peer.mkdir(mode=0o755)
            identity, host = peer / "client", peer / "host"
            for key in (identity, host):
                run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
            keys = peer / "authorized_keys"
            keys.write_bytes(authorized_keys((TunnelGrant(underlay_a, 49, public(identity)),)))
            keys.chmod(0o644)
            spec = TunnelClient(underlay_b, 28222, "kvnlab", 40 + index, 49, public(host))
            known = peer / "known_hosts"
            known.write_bytes(spec.known_hosts())
            os.chown(identity, uid, gid)
            conf = peer / "sshd_config"
            conf.write_bytes(server_config(address=underlay_b, port=28222, user="kvnlab", host_key=str(host),
                                           keys_file=str(keys), pid_file=str(peer / "sshd.pid")))
            sshd_log = peer / "sshd.log"
            sshd = launch(remote, sshd_log, SSHD, "-D", "-e", "-f", str(conf))
            wait_until(lambda: ":28222" in run("ip", "netns", "exec", remote, "ss", "-lnt").stdout, sshd, sshd_log)
            client_log = peer / "ssh.log"
            client_commands[label] = ("runuser", "-u", "kvnlab", "--",
                                      *spec.command(identity=str(identity), known_hosts=str(known)))
            clients[label] = launch(ingress, client_log, *client_commands[label])
            checks[label], interfaces[label], sources[label] = inner_b, tun_a, inner_a
            wait_until(lambda: _ping(ingress, inner_b), clients[label], client_log)
            http_code = ("from http.server import BaseHTTPRequestHandler,HTTPServer\n"
                         "class Echo(BaseHTTPRequestHandler):\n"
                         " def do_GET(self):\n"
                         "  self.send_response(200); self.end_headers(); self.wfile.write("
                         f"('{label} '+self.client_address[0]).encode())\n"
                         "HTTPServer(('0.0.0.0',31309),Echo).serve_forever()")
            http_log = peer / "http.log"
            http = launch(remote, http_log, "/usr/bin/python3", "-c", http_code)
            wait_until(lambda: ":31309" in run("ip", "netns", "exec", remote, "ss", "-lnt").stdout, http, http_log)

        class NamespaceNft(ClientNftables):
            def _call(self, *args, data=None):
                return subprocess.run(("ip", "netns", "exec", ingress, "/usr/sbin/nft", *args),
                                      input=data, capture_output=True, check=True, timeout=18).stdout

        def ns_ip(argv):
            run("ip", "netns", "exec", ingress, *argv)

        policy = Policy((Rule(A, (direct_target + "/32",), suffixes=("ru", "рф"), geosite=("category-ru",)),),
                        (ExitGroup("out", labels),), "out")
        initial = tables(policy, interfaces, {})
        for family in (4, 6):
            for command in initial[0].seed(family):
                ns_ip(command)
        nft = NamespaceNft()
        plan = compile_policy(policy, ClientScope(uids=(pwd.getpwnam("nobody").pw_uid,)), initial, {})
        nft.apply_compiled(plan)
        switch = KernelSwitch(policy, interfaces, plan, nft=nft, ip=ns_ip)
        geo = {"category-ru": DomainSet(frozenset(), frozenset({"category.example"}), (), ())}
        book = DNSBook(policy, geo, nft.update_egress)

        def sample():
            return {label: clients[label].poll() is None and _ping(ingress, ip_addr) for label, ip_addr in checks.items()}

        for label in labels:
            assert switch.switch(sample())[0].device == interfaces[label]
            assert _fetch(ingress, target).stdout.strip() == f"{label} {sources[label]}"
            if label == "b":
                for domain, ip_addr in names.items():
                    assert _fetch(ingress, ip_addr).stdout.strip() == f"b {sources[label]}"
                    book.observe(domain, (ip_addr,), 120)
                    assert _fetch(ingress, ip_addr).stdout.strip() == "b 192.0.2.1"
                print("DNS-наборы .ru, .рф и GeoSite изменили путь фактических пакетов.", flush=True)
            else:
                assert _fetch(ingress, names["пример.рф"]).stdout.strip() == "b 192.0.2.1"
            print(f"Подтверждён фактический выход {label.upper()}: {sources[label]}", flush=True)
            stop(clients[label])
        assert switch.switch(sample())[0].device is None
        assert _fetch(ingress, target, check=False).returncode != 0
        assert _fetch(ingress, direct_target).stdout.strip() == "b 192.0.2.1"
        assert _fetch(ingress, target, client=False).stdout.strip() == "b 192.0.2.1"
        print("Без живых туннелей: клиентский default закрыт; A и служебный трафик работают.", flush=True)
        recovered = root / "b-restored.log"
        clients["b"] = launch(ingress, recovered, *client_commands["b"])
        wait_until(lambda: _ping(ingress, checks["b"]), clients["b"], recovered)
        assert switch.switch(sample())[0].device == interfaces["b"]
        assert _fetch(ingress, target).stdout.strip() == f"b {sources['b']}"
        sys.stdout.write("При восстановлении приоритетный B вернулся в работу.\n")
        sys.stdout.flush()


def _ping(ns, address):
    return run("ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "1", address, check=False).returncode == 0


def _fetch(ns, address, *, client=True, check=True):
    user = ("runuser", "-u", "nobody", "--") if client else ()
    code = "import urllib.request,sys; print(urllib.request.urlopen(sys.argv[1],timeout=4).read().decode())"
    return run("ip", "netns", "exec", ns, *user, "/usr/bin/python3", "-c", code,
               f"http://{address}:31309", check=check)


if __name__ == "__main__":
    main()
