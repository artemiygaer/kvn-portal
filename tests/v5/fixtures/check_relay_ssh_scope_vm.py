"""Подтвердить границу PAM и cgroup на настоящем OpenSSH в стенде Debian."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from v5.core.maintenance.ssh_accounts import Accounts
from v5.core.network import relay_ssh_scope as scope
from v5.core.network.relay_pam import install
from v5.core.private_files import read_private, write_private


def command(*args, expected=True, data=None, timeout=40):
    return subprocess.run(args, input=data, capture_output=True, timeout=timeout, check=expected,
                          env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C", "HOME": "/root"})


def main():
    assert os.geteuid() == 0 and socket.gethostname() == "kvn-v5-isolated"
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "kvn-v5-isolated-001"
    assert not scope.PLAN.exists() and not scope.ARMED.exists()
    accounts = Accounts()
    saved = accounts.load()
    registry = accounts.root / "accounts.json"
    original = read_private(registry, 16384) if registry.exists() else None
    names = ("tuntest-user", "tuntest-carl", "tuntest-local")
    assert all(name not in saved for name in names)
    with TemporaryDirectory(prefix="portal-pam-lab-", dir="/run") as temp, ExitStack() as cleanup:
        work = Path(temp)
        key = work / "identity"
        command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
        public = key.with_suffix(".pub").read_text(encoding="ascii").strip()
        known = work / "hosts"
        host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text(encoding="ascii").split()
        known.write_text("127.0.0.1 " + " ".join(host_key[:2]) + "\n", encoding="ascii")

        def restore_accounts():
            for name in names:
                command("/usr/sbin/userdel", "-r", "--", name, expected=False)
            if original is None:
                registry.unlink(missing_ok=True)
            else:
                write_private(registry, original)

        cleanup.callback(restore_accounts)
        for name in names:
            accounts.create(saved, name, "", public)
        chosen = scope.selections(names[:2])
        options = ("/usr/bin/ssh", "-T", "-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                   "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-o", "ConnectTimeout=6")

        def session(name, *args, extra=(), expected=True):
            return command(*options, *extra, name + "@127.0.0.1", *args, expected=expected)

        for name in names:
            initial = session(name, "/bin/cat /proc/self/cgroup").stdout.decode()
            assert scope.SLICE_PATH not in initial

        scope.ARMED.parent.mkdir(mode=0o700, exist_ok=True)
        cleanup.callback(scope.ARMED.unlink, missing_ok=True)
        cleanup.callback(scope.PLAN.unlink, missing_ok=True)
        write_private(scope.PLAN, json.dumps({"enabled": True, "clients": {"ssh": chosen}}).encode())
        command("/usr/bin/systemctl", "start", scope.SLICE)
        helper = str(Path(scope.__file__).resolve())
        with install(names[:2], helper=helper):
            try:
                assert session(names[0], "/bin/true", expected=False).returncode != 0
                assert session(names[2], "/bin/true").returncode == 0
                write_private(scope.ARMED, json.dumps(chosen).encode())
                for name in names[:2]:
                    result = session(name, "/bin/cat /proc/self/cgroup")
                    assert f"0::/{scope.SLICE_PATH}/portal-ssh-".encode() in result.stdout, result.returncode
                assert scope.SLICE_PATH.encode() not in session(names[2], "/bin/cat /proc/self/cgroup").stdout
                outside = command("/usr/sbin/runuser", "-u", names[0], "--", "/bin/cat", "/proc/self/cgroup")
                assert scope.SLICE_PATH.encode() not in outside.stdout
                sys.stdout.write("SSH: два выбранных сеанса изолированы; фоновый UID и невыбранный вход вне cgroup.\n")
                sys.stdout.flush()

                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(1)
                    listener.settimeout(20)
                    port = listener.getsockname()[1]
                    config = (f"add table inet portal_pam_test\n"
                              f"add chain inet portal_pam_test output {{ type route hook output priority mangle; }}\n"
                              f"add rule inet portal_pam_test output ct direction original tcp dport {port} "
                              f'socket cgroupv2 level 2 "{scope.SLICE_PATH}" counter\n')
                    command("/usr/sbin/nft", "-f", "-", data=config.encode())
                    cleanup.callback(command, "/usr/sbin/nft", "delete", "table", "inet", "portal_pam_test")

                    def send():
                        with listener.accept()[0] as connection:
                            connection.sendall(b"portal-pam-lab\n")

                    Thread(target=send, daemon=True).start()
                    assert session(names[0], extra=("-W", f"127.0.0.1:{port}")).stdout == b"portal-pam-lab\n"
                    rows = json.loads(command("/usr/sbin/nft", "-j", "list", "chain", "inet", "portal_pam_test", "output").stdout)
                    counters = [item["counter"]["packets"] for entry in rows["nftables"]
                                for item in entry.get("rule", {}).get("expr", []) if "counter" in item]
                    assert counters and counters[0] > 0, counters
                    sys.stdout.write("TCP-перенаправление изолировано тем же cgroup; nft подтвердил пакеты.\n")
                    sys.stdout.flush()
            finally:
                with install((), helper=helper):
                    pass
        assert scope.SLICE_PATH.encode() not in session(names[0], "/bin/cat /proc/self/cgroup").stdout


if __name__ == "__main__":
    main()
