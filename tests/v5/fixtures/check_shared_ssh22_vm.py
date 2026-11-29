"""Общий SSH/22: реальный TUN и обычный вход на одно и то же IPv4 в тестовой VM."""

from contextlib import ExitStack
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from v5.core.network.relay_pair_setup import LocalSetup, SYSTEMCTL, make_key, run
from v5.core.network.relay_pairing import invitation
from v5.core.network.relay_shared_listener import DROP_IN, ListenerError
from v5.core.network.ssh_tun import SSHD, TunnelClient


def admin_options(address):
    return run(SSHD, "-T", "-C", f"user=kvnlab,host=test.invalid,addr=192.0.2.1,laddr={address},lport=22").stdout


def quiet(*args):
    return run(*args, check=False)


def main():
    assert os.geteuid() == 0 and socket.gethostname() == "kvn-v5-isolated"
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "kvn-v5-isolated-001"
    drop_in = Path("/etc/ssh/sshd_config.d") / DROP_IN
    assert not drop_in.exists(), "Нужна чистая конфигурация учебной VM"
    assert quiet("getent", "passwd", "portal-relay").returncode, "Нужна чистая учебная учётка"
    source = "192.0.2.1"
    token = uuid4().hex[:8]
    ns, uplink, inside = "rla" + token, "rlh" + token, "rln" + token
    with TemporaryDirectory(prefix="portal-shared-test-", dir="/run") as work, ExitStack() as cleanup:
        uplinks = {route["dev"] for route in json.loads(run("/usr/sbin/ip", "-j", "-4", "route", "show", "default").stdout)}
        if not uplinks:
            interfaces = json.loads(run("/usr/sbin/ip", "-j", "-4", "address", "show").stdout)
            device, = (link["ifname"] for link in interfaces
                       if any(info["local"] == "10.0.2.15" for info in link["addr_info"]))
            route = ("default", "via", "10.0.2.2", "dev", device)
            run("ip", "-4", "route", "add", *route)
            cleanup.callback(quiet, "ip", "-4", "route", "del", *route)
            uplinks.add(device)
        device, = uplinks
        ifaces = json.loads(run("/usr/sbin/ip", "-j", "-4", "address", "show", "dev", device).stdout)
        address, = (info["local"] for row in ifaces for info in row["addr_info"] if info["scope"] == "global")
        original = admin_options(address)
        root = Path(work)
        root.chmod(0o755)
        base = root / "keys"
        normal = LocalSetup(base=base)
        cleanup.callback(quiet, "/usr/sbin/userdel", "portal-relay")
        run("ip", "netns", "add", ns)
        cleanup.callback(quiet, "ip", "netns", "delete", ns)
        run("ip", "link", "add", uplink, "type", "veth", "peer", "name", inside, "netns", ns)
        cleanup.callback(quiet, "ip", "link", "delete", uplink)
        run("ip", "addr", "add", "192.0.2.2/30", "dev", uplink)
        run("ip", "link", "set", uplink, "up")
        run("ip", "-n", ns, "addr", "add", source + "/30", "dev", inside)
        run("ip", "-n", ns, "link", "set", "lo", "up")
        run("ip", "-n", ns, "link", "set", inside, "up")
        run("ip", "-n", ns, "route", "add", address + "/32", "via", "192.0.2.2")
        run("ip", "-n", ns, "addr", "add", "192.0.2.17/32", "dev", inside)
        run("ip", "route", "add", "192.0.2.17/32", "via", source, "dev", uplink)
        client_key, wrong_key = root / "client", root / "wrong"
        offer = invitation(make_key(client_key), source, address, 22)
        make_key(wrong_key)
        ident = offer["id"]

        try:
            normal.receive(offer, listen="", forward=False)
        except ListenerError as exc:
            assert exc.code == "port_busy", exc
        else:
            raise AssertionError("Совместное использование произошло без подтверждения")
        assert not base.exists() and not drop_in.exists() and original == admin_options(address)

        fake_reloads = []

        def fail_reload(*argv, **kwargs):
            if argv == (SYSTEMCTL, "reload", "ssh.service"):
                fake_reloads.append(argv)
                if len(fake_reloads) == 1:
                    raise subprocess.CalledProcessError(1, argv)
            return run(*argv, **kwargs)

        faulty = LocalSetup(base=base, command=fail_reload)
        try:
            faulty.receive(offer, listen="", forward=False, shared_ssh=True)
        except ListenerError as exc:
            assert exc.code == "shared_reload", exc
        else:
            raise AssertionError("Отказ reload не был обнаружен")
        assert len(fake_reloads) == 2 and not drop_in.exists() and original == admin_options(address)
        assert not (base / ("in-" + ident[:12] + ".authorized_keys")).exists()
        # Сервис и авторизованный ключ должны отсутствовать после отказа.
        net_unit = f"portal-relay-net-in-{ident[:12]}.service"
        assert not (Path("/etc/systemd/system") / net_unit).exists()
        sys.stdout.write("Конфликт без явного выбора отклонён; ошибка reload откатилась с сохранением обычного входа.\n")

        public, remote_tun = normal.receive(offer, listen="", forward=False, shared_ssh=True)
        def cleanup_shared():
            try:
                normal.withdraw_shared(ident)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                sys.stderr.write(f"Не подтверждена очистка учебного drop-in: {type(exc).__name__}\n")

        cleanup.callback(cleanup_shared)
        assert original == admin_options(address)
        assert run(SYSTEMCTL, "is-enabled", net_unit).stdout.strip() == b"enabled"
        net = IPv4Network(offer["network"])
        local, remote = map(str, net.hosts())
        local_tun = 41
        run("ip", "netns", "exec", ns, "ip", "tuntap", "add", "dev", "tun41", "mode", "tun")
        run("ip", "-n", ns, "addr", "add", local + "/30", "dev", "tun41")
        run("ip", "-n", ns, "link", "set", "tun41", "up")
        cli = TunnelClient(address, 22, "portal-relay", local_tun, remote_tun, public)
        hosts = root / "known_hosts"
        hosts.write_bytes(cli.known_hosts())
        ssh_prefix = ("ip", "netns", "exec", ns)
        command = cli.command(identity=str(client_key), known_hosts=str(hosts))
        with subprocess.Popen((*ssh_prefix, *command), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE) as session:
            try:
                for _ in range(15):
                    if quiet(*ssh_prefix, "ping", "-c", "1", "-W", "1", remote).returncode == 0:
                        break
                    if session.poll() is not None:
                        raise AssertionError(session.stderr.read().decode("utf-8", "replace"))
                    time.sleep(0.5)
                else:
                    raise AssertionError("Пакеты не проходят по TUN/22")
                sys.stdout.write("Тестовые пакеты прошли реальный point-to-point SSH TUN на TCP/22.\n")
                sys.stdout.flush()
                if len(sys.argv) > 1 and sys.argv[1] == "--external-admin":
                    for _ in range(90):
                        if (root / "admin-ok").is_file():
                            break
                        time.sleep(1)
                    else:
                        raise AssertionError("Не получено подтверждение нового административного входа")
            finally:
                if session.poll() is None:
                    session.send_signal(signal.SIGTERM)
        ssh = ("/usr/bin/ssh", "-F", "/dev/null", "-v", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={hosts}", "-o", "ConnectTimeout=12")
        dest = f"portal-relay@{address}"
        settings = ("-i", str(client_key), dest)
        for label, arguments, text, authorized in (
            ("shell", settings, (b"shell request failed", b"open failed"), True),
            ("команда", (*settings, "true"), (b"exec request failed", b"open failed"), True),
            ("SFTP", ("-s", *settings, "sftp"), (b"subsystem request failed", b"open failed"), True),
            ("обычный forwarding", ("-W", "127.0.0.1:22", *settings), (b"administratively prohibited",), True),
            ("пароль", ("-o", "PreferredAuthentications=password", dest), (b"continue: publickey",), False),
            ("чужой ключ", ("-i", str(wrong_key), dest, "true"), (b"Permission denied",), False),
            ("чужой адрес", ("-b", "192.0.2.17", *settings, "true"), (b"Permission denied",), False),
        ):
            result = run(*ssh_prefix, *ssh, *arguments, timeout=35, check=False)
            assert (result.returncode and any(item in result.stderr for item in text)
                    and (b"Authenticated to" in result.stderr) == authorized), (
                label, result.returncode, result.stderr[-320:])
            sys.stdout.write(f"Защита: {label}, отказ {result.returncode}.\n")
        assert normal.withdraw_shared(ident)
        assert not drop_in.exists() and not (Path("/etc/systemd/system") / net_unit).exists()
        assert original == admin_options(address)
        denied = run(*ssh_prefix, *ssh, *settings, "true", timeout=35, check=False)
        assert denied.returncode and b"Permission denied" in denied.stderr
        assert not normal.withdraw_shared(ident)
        sys.stdout.write("Общий вход удалён; административная конфигурация совпадает с исходной.\n")


if __name__ == "__main__":
    main()
