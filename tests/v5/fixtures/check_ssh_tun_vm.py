"""Проверить настоящий SSH TUN только в закрытых сетях учебной Debian VM."""

import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from v5.core.network.relay_nft import ClientScope, compile_policy, select_egress, tables
from v5.core.network.relay_policy import A, ExitGroup, Policy, Rule
from v5.core.network.ssh_tun import SSH, SSHD, TunnelClient, TunnelGrant, authorized_keys, client_unit, server_config


def run(*args, check=True, timeout=12):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout)


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=4)


def wait_until(ok, process, log):
    for _ in range(20):
        if ok():
            return
        if process is not None and process.poll() is not None:
            break
        time.sleep(0.5)
    raise RuntimeError(log.read_text(errors="replace")[-2500:])


def public(key):
    return " ".join(key.with_suffix(".pub").read_text().split()[:2])


def check_routing(a, b, log, children):
    """Проверить выбор пути фактическим сетевым запросом из клиентского UID."""
    # Два тестовых назначения живут на B. Без марки к ним ведёт обычный veth.
    for address in ("198.51.100.11", "198.51.100.12"):
        run("ip", "-n", b, "addr", "add", address + "/32", "dev", "lo")
    run("ip", "-n", a, "route", "add", "198.51.100.0/24", "via", "192.0.2.2")
    bind = ("from http.server import BaseHTTPRequestHandler,HTTPServer\n"
            "class Echo(BaseHTTPRequestHandler):\n"
            " def do_GET(self):\n"
            "  self.send_response(200); self.end_headers(); self.wfile.write(self.client_address[0].encode())\n"
            "HTTPServer(('0.0.0.0',31309),Echo).serve_forever()")
    with log.open("wb") as out:
        server = subprocess.Popen(("ip", "netns", "exec", b, "/usr/bin/python3", "-c", bind),
                                   stdout=out, stderr=out, start_new_session=True)
        children.append(server)
        wait_until(lambda: ":31309" in run("ip", "netns", "exec", b, "ss", "-lnt").stdout, server, log)
    scope = ClientScope(uids=(pwd.getpwnam("nobody").pw_uid,))
    policy = Policy((Rule(A, geoip=("ru",), suffixes=("ru", "рф"), geosite=("category-ru",)),),
                    (ExitGroup("peers", ("b",)),), "peers")
    active = tables(policy, {"b": "tun40"}, {"b": True})
    off = tables(policy, {"b": "tun40"}, {})

    def nft(data):
        subprocess.run(("ip", "netns", "exec", a, "/usr/sbin/nft", "-f", "-"),
                       input=data, timeout=12, check=True)

    def fetch(address, *, client=True, check=True):
        user = ("runuser", "-u", "nobody", "--") if client else ()
        code = ("import urllib.request,sys; print(urllib.request.urlopen(sys.argv[1], timeout=3).read().decode())")
        return run("ip", "netns", "exec", a, *user, "/usr/bin/python3", "-c", code,
                   f"http://{address}:31309", check=check)

    for command in active[0].seed(4) + (active[0].select(4),):
        run("ip", "netns", "exec", a, *command)
    plan = compile_policy(policy, scope, active, {"ru": ("198.51.100.11/32",)})
    nft(plan.batch(None))
    nft(select_egress(policy, active))
    assert fetch("198.51.100.11").stdout.strip() == "192.0.2.1"
    assert fetch("198.51.100.12").stdout.strip() == "10.250.50.1"
    # Дополнительный барьер должен закрыть даже пока ещё живой маршрут через TUN.
    nft(select_egress(policy, off))
    assert fetch("198.51.100.12", check=False).returncode != 0
    run("ip", "netns", "exec", a, *off[0].select(4))
    assert fetch("198.51.100.11").stdout.strip() == "192.0.2.1"
    assert fetch("198.51.100.12", client=False).stdout.strip() == "192.0.2.1"
    print("Debian: GeoIP идёт через A; прочее через TUN. При потере выхода режется только клиентский трафик для него.")


def check_restart(a, spec, identity, known, log):
    """Проверить перезапуск с теми же ограничениями, что у штатной службы."""
    unit = f"portal-ssh-tun-lab-{a}.service"
    path = Path("/run/systemd/system") / unit
    text = client_unit(spec, identity=str(identity), known_hosts=str(known), local_user="kvnlab")
    snippet = f"[Service]\nNetworkNamespacePath=/run/netns/{a}\n".encode("ascii")
    with path.open("xb") as file:
        file.write(text.replace(b"[Service]\n", snippet, 1))
    try:
        run("systemctl", "daemon-reload", timeout=45)
        run("systemctl", "start", unit, timeout=45)

        def ping():
            return run("ip", "netns", "exec", a, "ping", "-c", "1", "-W", "1", "10.250.50.2",
                       check=False).returncode == 0

        def pid():
            return int(run("systemctl", "show", "--property=MainPID", "--value", unit).stdout)

        wait_until(ping, None, log)
        first = pid()
        assert first > 0
        run("systemctl", "kill", "--kill-who=main", "--signal=KILL", unit)
        wait_until(lambda: pid() not in (0, first) and ping(), None, log)
        print("Debian: systemd автоматически поднял SSH TUN после остановки процесса.")
    except Exception:
        print(run("journalctl", "--unit", unit, "-n", "12", "--no-pager", check=False).stdout)
        raise
    finally:
        run("systemctl", "stop", unit, check=False, timeout=45)
        path.unlink()
        run("systemctl", "daemon-reload", timeout=45)


def main():
    assert os.geteuid() == 0 and socket.gethostname() == "kvn-v5-isolated"
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "kvn-v5-isolated-001"
    assert Path("/usr/bin/ping").is_file()
    prefix = "pt" + uuid4().hex[:7]
    a, b = prefix + "a", prefix + "b"
    uid, gid = (getattr(pwd.getpwnam("kvnlab"), key) for key in ("pw_uid", "pw_gid"))
    with TemporaryDirectory(prefix="portal-ssh-tun-", dir="/run") as work:
        root = Path(work)
        root.chmod(0o755)  # Публичные ключи читает только проверяемый локальный sshd.
        private = root / "client"
        private.mkdir(mode=0o700)
        identity, host = private / "id", root / "host"
        for key in (identity, host):
            run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
        keys = root / "authorized_keys"
        keys.write_bytes(authorized_keys((TunnelGrant("192.0.2.1", 41, public(identity)),)))
        keys.chmod(0o644)
        spec = TunnelClient("192.0.2.2", 28222, "kvnlab", 40, 41, public(host))
        known = private / "known_hosts"
        known.write_bytes(spec.known_hosts())
        for path in (private, identity, known):
            os.chown(path, uid, gid)
        config = root / "sshd_config"
        config.write_bytes(server_config(address="192.0.2.2", port=28222, user="kvnlab", host_key=str(host),
                                         keys_file=str(keys), pid_file=str(root / "sshd.pid")))
        children, namespaces = [], []
        with (root / "server.log").open("wb") as slog, (root / "client.log").open("wb") as clog:
            try:
                for ns in (a, b):
                    run("ip", "netns", "add", ns)
                    namespaces.append(ns)
                run("ip", "link", "add", a, "netns", a, "type", "veth", "peer", "name", b, "netns", b)
                for ns, address, tunnel, tun_address in ((a, "192.0.2.1", "tun40", "10.250.50.1"),
                                                          (b, "192.0.2.2", "tun41", "10.250.50.2")):
                    ip = ("ip", "-n", ns)
                    run(*ip, "link", "set", "lo", "up")
                    run(*ip, "addr", "add", address + "/30", "dev", ns)
                    run(*ip, "link", "set", ns, "up")
                    run(*ip, "tuntap", "add", "dev", tunnel, "mode", "tun", "user", str(uid))
                    run(*ip, "addr", "add", tun_address + "/30", "dev", tunnel)
                    run(*ip, "link", "set", tunnel, "up")
                run(SSHD, "-t", "-f", str(config))
                daemon = subprocess.Popen(("ip", "netns", "exec", b, SSHD, "-D", "-e", "-f", str(config)),
                                          stdin=subprocess.DEVNULL, stdout=slog, stderr=slog, start_new_session=True)
                children.append(daemon)
                wait_until(lambda: ":28222" in run("ip", "netns", "exec", b, "ss", "-lnt").stdout,
                           daemon, root / "server.log")
                base = ("ip", "netns", "exec", a, "runuser", "-u", "kvnlab", "--")
                command = spec.command(identity=str(identity), known_hosts=str(known))
                client = subprocess.Popen((*base, *command), stdin=subprocess.DEVNULL, stdout=clog,
                                          stderr=clog, start_new_session=True)
                children.append(client)
                wait_until(lambda: run("ip", "netns", "exec", a, "ping", "-c", "1", "-W", "1", "10.250.50.2",
                                       check=False).returncode == 0, client, root / "client.log")
                # Тот же ключ и проверка хоста, но попытка запросить обычный сеанс вместо TUN.
                # У удалённой стороны остаётся запрет MaxSessions 0; клиентский запрос TUN здесь выключен.
                tunnel_opt = command.index("Tunnel=point-to-point")
                shell = command[:tunnel_opt - 1] + command[tunnel_opt + 1:]
                tun_flag = shell.index("-w")
                shell = shell[:tun_flag] + shell[tun_flag + 2:]
                shell = tuple(arg for arg in shell if arg != "-N")
                result = run(*base, SSH, *shell[1:], "/bin/true", check=False)
                assert result.returncode != 0 and "open failed" in result.stderr, result.stderr
                print("Debian: SSH TUN передаёт IP-пакеты, тот же ключ не открывает Shell.", flush=True)
                check_routing(a, b, root / "http.log", children)
                stop(client)
                check_restart(a, spec, identity, known, root / "client.log")
            except Exception:
                for path in (root / "server.log", root / "client.log"):
                    print(path.read_text(errors="replace")[-2000:])
                raise
            finally:
                for child in reversed(children):
                    stop(child)
                for ns in reversed(namespaces):
                    run("ip", "netns", "delete", ns)


if __name__ == "__main__":
    main()
