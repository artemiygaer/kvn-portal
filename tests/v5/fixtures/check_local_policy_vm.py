"""Локальная политика через HTTPS и настоящий OpenSSH, только в учебной VM."""

import http.client
import json
from pathlib import Path
import re
import shlex
import ssl
import sys
import time
from contextlib import ExitStack, closing
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

from check_debian_core import signed_fixture_session
from check_ssh_tun_vm import public, run
from relay_matrix_topology import DESTINATIONS, V6, Topology, fetch, guard
from v5.core.credentials import hash_admin_password
from v5.core.maintenance.ssh_accounts import Accounts
from v5.core.network.relay_control import ENROLLMENT, RelayStore
from v5.core.network.relay_pam import install


ORIGIN = "https://127.0.0.1:8443"
USER = "localroute"
PASSWORD = "local-policy-fixture-only"
RULES = "a: ip:198.51.100.11\nblock: ip:198.51.100.11 ip:198.51.100.13 ip:2001:db8:31::12"


class SingleHost(Topology):
    def start_ssh_tun(self):
        # Один узел выхода, остальное — только тестовая сеть назначения.
        return None


def reset_fixture(store):
    observed = store.status()
    state = observed["settings"]
    assert state["local"] and state["rules"] == RULES
    assert state["clients"] == {"interfaces": [], "xray": False, "ssh": [USER]}
    accounts = Accounts()
    rows = accounts.load()
    assert set(rows) == {USER}
    if run("getent", "passwd", USER, check=False).returncode == 0:
        # Тайм-аут клиента мог оставить на VM его собственный дочерний SSH.
        identity = accounts.account(USER, rows[USER])
        run("loginctl", "terminate-user", USER, check=False, timeout=30)
        run("pkill", "-TERM", "-u", str(identity.pw_uid), check=False)
        for _ in range(10):
            if not run("pgrep", "-u", str(identity.pw_uid), check=False).stdout.strip():
                break
            time.sleep(1)
        run("userdel", "-r", "--", USER, timeout=35)
    store.save(rules=RULES, priority="", enabled=False, revision=observed["revision"])
    for _ in range(25):
        if run("systemctl", "is-active", "--quiet", "portal-relay-policy.service", check=False).returncode:
            break
        time.sleep(2)
    else:
        raise RuntimeError("Учебная политика не смогла завершиться")
    assert run("nft", "list", "table", "inet", "portal_client_routes", check=False).returncode
    with install(()):
        pass
    accounts.save({})
    (store.root / "relay-settings.json").unlink()


def main():
    guard()
    assert Path("/usr/local/lib/kvn-v5/core-version").read_text().strip() == "5.1.1"
    assert not ENROLLMENT.exists()
    store = RelayStore()
    if sys.argv[1:] == ["--retry"]:
        reset_fixture(store)
    assert not (store.root / "relay-settings.json").exists()
    assert run("systemctl", "is-active", "--quiet", "portal-relay-policy.service", check=False).returncode
    with TemporaryDirectory(prefix="portal-local-test-", dir="/run") as tmp, ExitStack() as clean:
        root = Path(tmp)
        topology = SingleHost(root, clean)
        cert = "/etc/kvn-v5/gateway/bootstrap.crt"
        context = ssl.create_default_context(cafile=cert)
        # Меняется только тестовый пароль в отдельном одноразовом образе.
        config = Path("/etc/kvn-v5/web/config.json")
        previous = config.read_bytes()
        doc = json.loads(previous)
        doc["password_hash"] = hash_admin_password(PASSWORD)
        config.write_text(json.dumps(doc))
        clean.callback(config.write_bytes, previous)
        run("systemctl", "restart", "portal-web.service")
        cookie = signed_fixture_session()

        def call(method, path, values=None):
            headers = {"Cookie": cookie, "Connection": "close"}
            if values is not None:
                headers.update({"Origin": ORIGIN, "Content-Type": "application/x-www-form-urlencoded"})
            with closing(http.client.HTTPSConnection("127.0.0.1", 8443, timeout=100, context=context)) as client:
                client.request(method, path, urlencode(values) if values is not None else None, headers)
                response = client.getresponse()
                return response.status, response.read().decode()

        def submit(path, **values):
            status, html = call("GET", path)
            assert status == 200
            fields = {"csrf": re.search(r'name="csrf" value="([^"]+)"', html)[1],
                      "revision": store.status()["revision"], "admin_password": PASSWORD, "confirm": "yes"}
            assert call("POST", path, {**fields, **values})[0] == 303

        endpoint = "/network/relay"
        status, page = call("GET", endpoint)
        assert status == 200 and 'data-rule-editor' in page and 'value="tunnel"' not in page
        assert call("GET", endpoint + "/data")[0] == 200
        assert not ENROLLMENT.exists()
        accounts = Accounts()
        assert USER not in accounts.load() and run("getent", "passwd", USER, check=False).returncode
        identity = root / "auth"
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(identity))
        accounts.create(accounts.load(), USER, "", public(identity))
        known = root / "known"
        known.write_text("127.0.0.1 " + Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text())
        clean.callback(run, "userdel", "-r", "--", USER, check=False, timeout=30)
        ssh = ("ssh", "-nT", "-i", str(identity), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", USER + "@127.0.0.1")

        def request(address, *, selected=True, blocked=False):
            args = fetch(address)
            argv = (*ssh, shlex.join(args)) if selected else args
            answer = run(*argv, check=False, timeout=40)
            if blocked:
                # Отказ ssh/PAM или общий тайм-аут обвязки не считаются drop.
                assert answer.returncode and "timed out" in answer.stderr, (address, answer.returncode)
            return answer.stdout.strip() if answer.returncode == 0 else ""

        # До применения выбранный адрес доступен выбранному и служебному процессу.
        assert request(DESTINATIONS[2]) and request(DESTINATIONS[2], selected=False)
        submit(endpoint + "/sources", ssh=USER)
        assert store.status()["settings"]["clients"]["ssh"] == [USER]
        assert run("systemctl", "is-active", "--quiet", "portal-relay-policy.service", check=False).returncode
        submit(endpoint, enabled="yes", rules=RULES)
        for _ in range(35):
            observation = store.status()
            current = observation["observed"]
            if current.get("armed") and current.get("revision") == observation["revision"]:
                break
            time.sleep(2)
        else:
            raise RuntimeError("Локальная служба не подтвердила применение")

        assert observation["settings"]["local"] and not observation["enrolled"]
        assert request(DESTINATIONS[0]) and request(DESTINATIONS[1]) and not request(DESTINATIONS[2], blocked=True)
        assert request(V6[0]) and not request(V6[1], blocked=True)
        assert request(DESTINATIONS[2], selected=False) and request(V6[1], selected=False)
        same_uid = run("runuser", "-u", USER, "--", *fetch(DESTINATIONS[2]), check=False)
        assert same_uid.returncode == 0 and same_uid.stdout.strip()
        assert run("systemctl", "is-enabled", "--quiet", "portal-relay-policy.service").returncode == 0
        assert not ENROLLMENT.exists() and not run("ip", "-o", "link", "show", "type", "tun").stdout.strip()
        assert "18400:" not in run("ip", "rule", "show").stdout
        print("Портал: локальная политика активирована без TUN. SSH: первый allow, default direct, блок IPv4/IPv6; root и фоновый UID без изменений.")
        assert "Локальные правила применены" in call("GET", endpoint)[1]

        submit(endpoint, rules=RULES)
        for _ in range(15):
            if not store.status()["observed"].get("armed") and request(DESTINATIONS[2]):
                break
            time.sleep(2)
        else:
            raise RuntimeError("Локальная политика не отключилась")
        assert store.status()["settings"]["rules"] == RULES
        print("После выключения пакет снова проходит, правила сохранены.")


if __name__ == "__main__":
    main()
