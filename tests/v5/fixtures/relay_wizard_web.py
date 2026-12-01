"""HTTPS/формы мастера с реальным воркером и сетями временной Debian VM."""

from contextlib import ExitStack
from http.client import HTTPSConnection
import json
import re
import secrets
import ssl
import subprocess
from threading import Thread
import time
from urllib.parse import urlencode

from werkzeug.serving import WSGIRequestHandler, make_server

from v5.core.credentials import hash_admin_password
from v5.core.network.relay_pairing import PairInputError
from v5.portal.app import create_app
from v5.portal.rpc import AgentRejected


_ROUTE = "/network/relay/pair"
_ADMIN = "administrator"
_CSRF = re.compile(rb'name="csrf" value="([A-Za-z0-9_-]+)"')


class Quiet(WSGIRequestHandler):
    def log(self, _kind, _message, *_args):
        pass


class Roles:
    def __init__(self, jobs, ns, enter):
        self.jobs, self.ns, self.enter = jobs, ns, enter

    def relay_pair_status(self):
        return self.jobs.status()

    def relay_pair_start(self, action, fields):
        def run():
            with self.enter(self.ns):
                self.jobs.worker()

        try:
            return self.jobs.enqueue_background(action, fields, launch=run)
        except PairInputError as exc:
            raise AgentRejected("relay_pair_" + exc.code) from None
        except (ValueError, OSError):
            raise AgentRejected("relay_pair_rejected") from None


class Web:
    def __init__(self, port, trust):
        self.host = f"127.0.0.1:{port}"
        self.connection = HTTPSConnection("127.0.0.1", port, context=trust, timeout=10)
        self.cookie = ""

    def request(self, method, path, form=None):
        fields = {"Cookie": self.cookie, "Origin": "https://" + self.host}
        if form is not None:
            fields["Content-Type"] = "application/x-www-form-urlencoded"
        start = time.monotonic()
        self.connection.request(method, path, urlencode(form) if form is not None else None, fields)
        response = self.connection.getresponse()
        body = response.read()
        elapsed = time.monotonic() - start
        self.cookie = response.getheader("Set-Cookie", self.cookie).split(";", 1)[0]
        return response.status, response.getheader("Location"), body, elapsed

    def login(self, password):
        status, _, body, _ = self.request("GET", "/login")
        assert status == 200
        status, _, _, _ = self.request("POST", "/login", {"csrf": _CSRF.search(body)[1].decode("ascii"),
                                                        "login": _ADMIN, "password": password})
        assert status == 303

    def submit(self, step, password, form, *, csrf=None):
        status, _, body, _ = self.request("GET", _ROUTE + "?step=" + step)
        assert status == 200
        return self.request("POST", _ROUTE + "/" + step,
                            {**form, "csrf": csrf if csrf is not None else _CSRF.search(body)[1].decode("ascii"),
                             "confirm": "yes", "admin_password": password})


def exchange_https(root, a, b, ingress, exit, enter, proposal):
    key, chain = root / "lab-key.pem", root / "lab-cert.pem"
    subprocess.run(("/usr/bin/openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", "/CN=relay-lab",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1", "-out", str(chain), "-keyout", str(key)),
                   check=True, capture_output=True)
    trust = ssl.create_default_context(cafile=str(chain))
    password = secrets.token_urlsafe(20)
    password_hash = hash_admin_password(password)

    with ExitStack() as stack:
        def web(role, jobs, port):
            config = {"allowed_hosts": [f"127.0.0.1:{port}"], "session_key": secrets.token_hex(32),
                      "login": _ADMIN, "password_hash": password_hash}
            app = create_app(config, client=Roles(jobs, role, enter))
            server = make_server("127.0.0.1", port, app, threaded=True, request_handler=Quiet,
                                 ssl_context=(str(chain), str(key)))
            stack.callback(server.server_close)
            Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            client = Web(port, trust)
            stack.callback(client.connection.close)
            return client

        def complete(client, worker, step, form):
            status, location, _, elapsed = client.submit(step, password, form)
            assert status == 303 and elapsed < 5 and "&job=" in location, (step, status, elapsed)
            deadline = time.monotonic() + 75
            while time.monotonic() < deadline:
                status, _, body, _ = client.request("GET", location)
                assert status == 200, (step, status)
                current = worker.status()
                if current.get("phase") != "pending":
                    assert current.get("phase") == "ready", (step, current.get("error"))
                    # GET может закончиться непосредственно перед записью результата.
                    status, _, body, _ = client.request("GET", location)
                    assert status == 200 and b'data-refresh=' not in body
                    assert (current.get("ticket", "").encode()[:14] in body) or b'data-copy' in body
                    print(f"HTTPS, шаг {step}: HTTP 303 за {elapsed:.3f} с; результат привязан к запросу.", flush=True)
                    return current
                time.sleep(.25)
            raise AssertionError(f"Не подтверждена задача {step}")

        A, B = web(a, ingress, 19443), web(b, exit, 19444)
        assert A.request("POST", _ROUTE + "/offer", {})[0] == 303 and not ingress.status()
        for client in (A, B):
            client.login(password)
        assert A.submit("offer", password, proposal, csrf="wrong")[0] == 403 and not ingress.status()
        offer = complete(A, ingress, "offer", proposal)
        assert complete(A, ingress, "offer", proposal)["ticket"] == offer["ticket"]
        invitation = {"ticket": offer["ticket"], "pin": offer["pin"]}
        for payload, expected in (
            ({**invitation, "pin": "fake"}, "Отпечаток не совпал"),
            ({**invitation, "ticket": json.dumps({**json.loads(offer["ticket"]), "created": 0})}, "Час действия"),
        ):
            status, location, _, _ = B.submit("accept", password, payload)
            assert status == 303 and "job=" not in location and not exit.status()
            assert expected.encode() in B.request("GET", location)[2]
        assert not exit.root.exists() and not (root / (b + "-config")).exists()
        answer = complete(B, exit, "accept", invitation)
        assert complete(B, exit, "accept", invitation)["ticket"] == answer["ticket"]
        accepted = complete(A, ingress, "connect", {"peer": proposal["peer"], "ticket": answer["ticket"],
                                                    "pin": answer["pin"], "scope": "wg0"})
        print("HTTPS: повтор совпадает, ошибки отпечатка/просрочки и CSRF не изменили конфигурацию.", flush=True)
        return offer, accepted
