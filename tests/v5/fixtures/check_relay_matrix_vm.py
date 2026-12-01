"""Проверка системного выхода настоящих источников на изолированном Debian."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shlex
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_ssh_tun_vm import public, run, stop, wait_until
from relay_matrix_topology import DESTINATIONS, DIRECT, PORT, TUNNEL, V6, Topology, Xray, fetch, guard
from v5.core.maintenance.ssh_accounts import Accounts
from v5.core.network import relay_ssh_scope as scope
from v5.core.network.relay_nft import ClientScope
from v5.core.network.relay_pam import install
from v5.core.private_files import read_private, write_private


def results(name, operation, direct=DIRECT):
    observed = tuple(operation(address) for address in DESTINATIONS)
    assert observed == (direct, TUNNEL, ""), f"{name}: ожидались A/B/блок, получено {observed!r}"


def restricted(operation, direct=DIRECT):
    assert operation(DESTINATIONS[0]) == direct
    assert not operation(DESTINATIONS[1])
    assert not operation(DESTINATIONS[2])


def report(message):
    sys.stdout.write(message + "\n")
    sys.stdout.flush()


class Sessions:
    def __init__(self, topology):
        root, clean = topology.root, topology.clean
        account = Accounts()
        state = account.load()
        registry = account.root / "accounts.json"
        previous = read_private(registry, 16384) if registry.exists() else None
        names = ("admin", "user", "carl", "matrixplain")
        for name in names:
            assert name not in state and run("getent", "passwd", name, check=False).returncode, name
        assert not scope.PLAN.exists() and not scope.ARMED.exists()
        identity, host = (root / name for name in ("sessions-client", "sessions-host"))
        for key in (identity, host):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))

        def cleanup_accounts():
            for name in names:
                run("userdel", "-r", "--", name, check=False, timeout=30)
            if previous is None:
                registry.unlink(missing_ok=True)
            else:
                write_private(registry, previous)

        clean.callback(cleanup_accounts)
        for name in names:
            account.create(state, name, "", public(identity))
        for name in (*names, "root"):
            (root / f"{name}.keys").write_text(public(identity) + "\n")
        chosen = scope.selections(("user", "carl"))
        for name in ("root", "admin", "portal-relay"):
            try:
                scope.selections((name,))
            except ValueError:
                pass
            else:
                raise AssertionError("Учётка не должна попадать в правила")
        self.identities = chosen
        self.uids = tuple(item["uid"] for item in chosen)
        self.names = ("root", "admin", "user", "carl", "matrixplain")
        scope.ARMED.parent.mkdir(mode=0o700, exist_ok=True)
        clean.callback(scope.ARMED.unlink, missing_ok=True)
        clean.callback(scope.PLAN.unlink, missing_ok=True)
        write_private(scope.PLAN, json.dumps({"enabled": True, "clients": {"ssh": chosen}}).encode())
        run("systemctl", "start", scope.SLICE)
        helper = str(Path(scope.__file__).resolve())

        def undo():
            with install((), helper=helper):
                pass

        with install(("user", "carl"), helper=helper):
            pass
        clean.callback(undo)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        conf, known = root / "session-config", root / "session-known"
        conf.write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {host}\n"
                        f"AuthorizedKeysFile {root}/%u.keys\nPidFile {root}/sessions.pid\n"
                        "PermitRootLogin prohibit-password\nUsePAM yes\nPasswordAuthentication no\n"
                        "AllowTcpForwarding yes\n")
        known.write_text(f"[127.0.0.1]:{port} {public(host)}\n")
        daemon, log = topology.launch("sessions-sshd", None, "/usr/sbin/sshd", "-D", "-e", "-f", str(conf))
        wait_until(lambda: f":{port}" in run("ss", "-lnt").stdout, daemon, log)
        self.ssh = ("ssh", "-T", "-i", str(identity), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-p", str(port))
        assert run(*self.ssh, "user@127.0.0.1", "true", check=False).returncode
        for name in ("root", "admin", "matrixplain"):
            run(*self.ssh, name + "@127.0.0.1", "true")
        write_private(scope.ARMED, json.dumps(chosen).encode())

    def fetch(self, name, address):
        result = run(*self.ssh, name + "@127.0.0.1", shlex.join(fetch(address)), check=False)
        return result.stdout.strip() if not result.returncode else ""

    def forwarding(self, name, address):
        argv = (*self.ssh, "-W", f"{address}:{PORT}", name + "@127.0.0.1")
        result = subprocess.run(argv, input=b"GET / HTTP/1.0\r\nHost: matrix.invalid\r\n\r\n",
                                capture_output=True, timeout=12, check=True).stdout
        return result.split(b"\r\n\r\n", 1)[1].decode()

    def omit(self):
        write_private(scope.PLAN, json.dumps({"enabled": True, "clients": {"ssh": []}}).encode())
        for name in ("user", "carl"):
            assert self.fetch(name, DESTINATIONS[1]) == DIRECT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", required=True, choices=("wireguard", "amneziawg", "ssh", "xray"))
    parser.add_argument("--image")
    args = parser.parse_args()
    guard()
    with TemporaryDirectory(prefix="portal-relay-matrix-", dir="/run") as tmp, ExitStack() as clean:
        topology = Topology(Path(tmp), clean)
        topology.forwarding()
        clients = {}
        wg = {"wireguard": ("wg0", "/usr/bin/wg", 1), "amneziawg": ("awg0", "/usr/local/bin/awg", 2)}
        for kind in (item for item in args.source if item in wg):
            device, tool, index = wg[kind]
            if kind == "amneziawg":
                assert run("modinfo", "-F", "version", "amneziawg").stdout.startswith("3.1")
                tool = next(str(path) for path in (Path(tool), Path("/usr/bin/awg")) if path.is_file())
            ns, direct = topology.host_tunnel(device, kind, tool, index)
            def execute(address, namespace=ns):
                item = run("ip", "netns", "exec", namespace, *fetch(address), check=False)
                return item.stdout.strip() if not item.returncode else ""
            clients[kind] = (execute, direct)
        ssh = Sessions(topology) if "ssh" in args.source else None
        xray = Xray(topology, args.image) if "xray" in args.source else None
        if ssh:
            for name in ("user", "carl"):
                clients[name] = (lambda address, account=name: ssh.fetch(account, address), DIRECT)
        if xray is not None:
            def proxy(address):
                try:
                    return xray.fetch(address)
                except OSError:
                    return ""
            clients["xray"] = (proxy, DIRECT)
        topology.install(ClientScope(tuple(wg[name][0] for name in clients if name in wg),
                                     ssh_uids=ssh.uids if ssh else (), xray=xray is not None))
        host = lambda address: run(*fetch(address)).stdout.strip()
        for name, (operation, direct) in clients.items():
            results(name, operation, direct)
            report(f"{name}: прямой выход A, SSH TUN через B, блок — подтверждены")
        assert host(DESTINATIONS[1]) == DIRECT
        if ssh:
            assert ssh.forwarding("user", DESTINATIONS[1]) == TUNNEL
            for name in ("root", "admin", "matrixplain"):
                assert ssh.fetch(name, DESTINATIONS[1]) == DIRECT
            assert run("runuser", "-u", "user", "--", *fetch(DESTINATIONS[1])).stdout.strip() == DIRECT
            assert ssh.fetch("user", V6[0]) == "2001:db8:30::1"
            assert not ssh.fetch("user", V6[1])
            assert host(V6[1]) == "2001:db8:30::1"
            report("SSH: root/admin/невыбранный пользователь и фоновый UID без изменений; TCP forwarding и IPv6 проверены")
        stop(topology.dial)
        topology.switch.switch({})
        for operation, direct in clients.values():
            restricted(operation, direct)
        assert host(DESTINATIONS[1]) == DIRECT
        if ssh:
            ssh.omit()
        report("При отказе B блокируются только назначения выбранных клиентов; A и серверный трафик работают")
        if topology.modules:
            topology.disable_host_modules()
            report("Отключение WG/AWG: порты и правила модуля убраны; настройки и адрес клиента сохранены")


if __name__ == "__main__":
    main()
