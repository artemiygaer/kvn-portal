"""Настоящие службы мастера и SSH TUN только в изолированной VM Debian."""

from contextlib import ExitStack, contextmanager
import ctypes
from hashlib import sha256
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from v5.core.network.relay_pair_jobs import PairJobs
from v5.core.network.relay_pair_setup import SYSTEMCTL, LocalSetup, run


@contextmanager
def enter(ns):
    libc = ctypes.CDLL(None, use_errno=True)
    with open("/proc/self/ns/net", "rb") as saved, open("/run/netns/" + ns, "rb") as target:
        if libc.setns(target.fileno(), 0) != 0:
            raise OSError(ctypes.get_errno(), "setns")
        try:
            yield
        finally:
            if libc.setns(saved.fileno(), 0) != 0:
                raise OSError(ctypes.get_errno(), "setns")


def main(port=28222, *, observe_update=False, web=False, telemetry=False):
    assert os.geteuid() == 0 and socket.gethostname() == "kvn-v5-isolated"
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "kvn-v5-isolated-001"
    name = "pm" + uuid4().hex[:6]
    a, b, ext = name + "a", name + "b", name + "x"
    with TemporaryDirectory(prefix="relay-pair-lab-", dir="/run") as work, ExitStack() as cleanup:
        assert run("getent", "passwd", "portal-relay", check=False).returncode != 0, "Тест требует чистую VM"
        cleanup.callback(run, "/usr/sbin/userdel", "portal-relay", check=False)
        root = Path(work)
        root.chmod(0o755)
        for ns in (a, b, ext):
            run("ip", "netns", "add", ns)
            cleanup.callback(run, "ip", "netns", "delete", ns, check=False)
            run("ip", "-n", ns, "link", "set", "lo", "up")

        def link(left, right, x, y, host, remote):
            run("ip", "link", "add", x, "netns", left, "type", "veth", "peer", "name", y, "netns", right)
            for space, dev, addr in ((left, x, host), (right, y, remote)):
                run("ip", "-n", space, "addr", "add", addr + "/30", "dev", dev)
                run("ip", "-n", space, "link", "set", dev, "up")

        link(a, b, "pa", "pb", "192.0.2.1", "192.0.2.2")
        link(b, ext, "wan", "outside", "203.0.113.1", "203.0.113.2")
        run("ip", "-n", b, "route", "add", "default", "via", "203.0.113.2")
        run("ip", "netns", "exec", b, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        run("ip", "-n", ext, "addr", "add", "198.51.100.7/32", "dev", "lo")
        copied = set()

        def remove_units():
            if copied:
                run(SYSTEMCTL, "stop", *(path.name for path in copied), check=False, timeout=55)
            for path in copied:
                path.unlink(missing_ok=True)
            run(SYSTEMCTL, "daemon-reload", check=False, timeout=45)

        cleanup.callback(remove_units)

        def role(ns):
            files = root / (ns + "-units")
            files.mkdir()

            def command(*argv, **kwargs):
                if argv[0] in ("/usr/sbin/ip", "/usr/sbin/nft", "/usr/sbin/sshd"):
                    return run("ip", "netns", "exec", ns, *argv, **kwargs)
                if argv[:2] == (SYSTEMCTL, "daemon-reload"):
                    for source in files.glob("*.service"):
                        if source.name == "portal-relay-policy.service":
                            continue
                        target = Path("/run/systemd/system") / source.name
                        content = source.read_bytes().replace(b"[Service]\n", f"[Service]\nNetworkNamespacePath=/run/netns/{ns}\n".encode(), 1)
                        if target not in copied:
                            with target.open("xb") as stream:
                                stream.write(content)
                            copied.add(target)
                    return run(*argv, timeout=45)
                if argv[:3] == (SYSTEMCTL, "enable", "--now"):
                    return run(SYSTEMCTL, "start", argv[3], **kwargs)
                if argv[-1] == "portal-relay-policy.service":
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                return run(*argv, **kwargs)

            ops = LocalSetup(command=command, base=root / "keys", unit_dir=files, config=root / (ns + "-config") / "enrollment.json")
            return PairJobs(root / (ns + "-jobs"), local=ops)

        def exchange(worker, action, params):
            worker.enqueue(action, params, launch=lambda: None)
            worker.worker()
            result = worker.status()
            assert result.get("phase") == "ready", (action, result)
            return result

        ingress, exit = role(a), role(b)
        proposal = {"peer": name, "source": "192.0.2.1", "target": "192.0.2.2", "port": str(port)}
        if web:
            from relay_wizard_web import exchange_https
            offer, accepted = exchange_https(root, a, b, ingress, exit, enter, proposal)
            saved = json.loads((root / (a + "-config") / "enrollment.json").read_text())
            assert saved["scope"] == {"interfaces": [], "uids": []}
        else:
            offer = exchange(ingress, "offer", proposal)
            with enter(b):
                answer = exchange(exit, "accept", {"ticket": offer["ticket"], "pin": offer["pin"], "listen": "", "forward": "no"})
            accepted = exchange(ingress, "connect", {"peer": name, "ticket": answer["ticket"], "pin": answer["pin"], "scope": "wg0"})
        _, target = map(str, IPv4Network(json.loads(offer["ticket"])["network"]).hosts())
        ping = ("ip", "netns", "exec", a, "ping", "-c", "1", "-W", "1", target)
        for _ in range(15):
            if run(*ping, check=False).returncode == 0:
                break
            time.sleep(0.75)
        else:
            report = run("journalctl", "-u", "portal-relay-" + name + ".service", "-n", "12", "--no-pager", check=False)
            raise RuntimeError(report.stdout.decode("utf-8", "replace"))
        run("ip", "-n", a, "route", "add", "198.51.100.7/32", "via", target, "dev", accepted["interface"])
        sent = run("ip", "netns", "exec", a, "ping", "-c", "3", "-W", "3", "198.51.100.7", check=False)
        if sent.returncode:
            for ns in (a, b, ext):
                for argv in (("ip", "route"), ("nft", "list", "ruleset"), ("sysctl", "net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter")):
                    result = run("ip", "netns", "exec", ns, *argv, check=False)
                    print(ns, result.stdout.decode("utf-8", "replace"), flush=True)
            raise RuntimeError(sent.stdout.decode("utf-8", "replace"))
        print(f"Приглашение → ответ → SSH TUN/{port}: пакеты дошли через NAT B до отдельной сети.", flush=True)
        private = "10.113.17.41"
        run("ip", "-n", ext, "addr", "add", private + "/32", "dev", "lo")
        probe = ("ping", "-c", "1", "-W", "2", private)
        assert run("ip", "netns", "exec", b, *probe, check=False).returncode == 0
        run("ip", "-n", a, "route", "add", private + "/32", "via", target, "dev", accepted["interface"])
        assert run("ip", "netns", "exec", a, *probe, check=False).returncode != 0
        sys.stdout.write("B видит приватный узел, пакеты из TUN к нему не проходят.\n")
        sys.stdout.flush()
        if telemetry:
            from relay_telemetry_vm import verify
            verify(root, a, b, ingress, exit, accepted, ping, sent_target="198.51.100.7")
        if observe_update:
            gate = Path("/run/portal-relay-upgrade-e2e")
            assert gate.is_dir() and gate.stat().st_uid == 0 and gate.stat().st_mode & 0o777 == 0o700

            def snapshot():
                files = [*sorted(copied), *(root / "keys").rglob("*")]
                return {str(path): sha256(path.read_bytes()).digest() for path in files if path.is_file()}

            def listener_pid():
                return run(SYSTEMCTL, "show", "-p", "MainPID", "--value", "portal-relay-" + name + ".service").stdout

            identity = snapshot(), listener_pid()
            assert int(identity[1]) > 0
            (gate / "ready").touch(exist_ok=False)
            deadline = time.monotonic() + 660
            while not (gate / "applied").exists():
                assert time.monotonic() < deadline, "Не подтверждено применение архивного обновления"
                sent = run("ip", "netns", "exec", a, "ping", "-c", "1", "-W", "3", "198.51.100.7", check=False)
                assert sent.returncode == 0, "Старый туннель прервался во время обновления ядра"
                time.sleep(2)
            assert identity == (snapshot(), listener_pid()), "Пакет заменил ключи, службы или процесс старого TUN"
            assert run(*ping, check=False).returncode == 0
            assert run("ip", "netns", "exec", a, "ping", "-c", "1", "-W", "3", "198.51.100.7",
                       check=False).returncode == 0
            sys.stdout.write("Активный старый TUN сохранил ключи, процесс, порт и сквозной трафик в ходе обновления.\n")


if __name__ == "__main__":
    opts = sys.argv[1:]
    if opts == ["--observe-update"]:
        main(observe_update=True)
    elif opts == ["--web"]:
        main(22, web=True)
    elif opts == ["--telemetry"]:
        main(22, telemetry=True)
    elif opts in ([], ["22"], ["28222"]):
        main(int(opts[0]) if opts else 28222)
    else:
        raise SystemExit("Доступны фиксированные тестовые порты 22 или 28222")
