"""Проверка редактора на nginx с доверенным учебным CA в изолированной Debian."""

import argparse
from hashlib import sha256
from http.client import HTTPResponse
import os
from pathlib import Path
import re
import socket
import ssl
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from uuid import uuid4

from check_debian_core import signed_fixture_session
from check_tls_gateway import make_ca, make_pair
from v5.core.site.document import DEFAULT_SITE
from v5.core.tls.acme import ACME_ROOT
from v5.core.tls.controller import GatewayController
from v5.core.tls.probe import check_nginx, reload_nginx, verify_bootstrap, verify_pair
from v5.core.tls.queue import GATEWAY_ROOT, registry
from v5.core.tls.transaction import CertificateStore

BASE = Path("/var/tmp/portal-site-v510-lab")
CA = BASE / "test-ca.pem"
CHALLENGE = f"site-editor-fixture-{BASE.name}"
SITE = "/settings/site"
TITLE = "Учебный узел — проверка HTTPS"
MESSAGE = "Первая строка\nВторая строка <script>не исполняется</script>"
HTML = b"<main><h1>Test page from HTML upload</h1></main>"


def report(message):
    sys.stdout.write(message + "\n")
    sys.stdout.flush()


class Fixture:
    def __init__(self):
        assert os.geteuid() == 0 and socket.gethostname() == "kvn-v5-isolated"
        assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "kvn-v5-isolated-001"
        self.identities, self.ipv6 = registry()
        names = tuple(item.name for item in self.identities)
        assert names == ("192.0.2.8", "portal.example", "www.portal.example"), names
        self.port = 8443
        self.name = names[1]
        self.origin = f"https://{self.name}:{self.port}"
        self.cookie = ""

    def prepare(self):
        assert BASE.is_dir() and not CA.exists()
        with TemporaryDirectory(prefix="site-fixture-ca-", dir=BASE) as root:
            ca, secret = make_ca(Path(root))
            gateway = GatewayController(GATEWAY_ROOT / "nginx.conf", CertificateStore(GATEWAY_ROOT / "certs", ca_file=ca),
                                        self.identities, ipv6=self.ipv6)
            for n, name in enumerate(self.identities, start=1):
                gateway.activate(name, *make_pair(ca, secret, name, n, days=7), check=check_nginx, reload=reload_nginx,
                                 verify_live=lambda pair: verify_pair(pair, ca_file=ca),
                                 verify_restored=lambda: verify_bootstrap(GATEWAY_ROOT / "bootstrap.crt"))
            CA.write_bytes(ca.read_bytes())
        webroot = ACME_ROOT / "webroot" / ".well-known" / "acme-challenge"
        webroot.mkdir(parents=True, exist_ok=True)
        token = webroot / CHALLENGE
        token.write_text(CHALLENGE, encoding="ascii")
        token.chmod(0o644)
        report("Для IP и двух DNS-имён активированы лабораторные доверенные сертификаты; внешнего ACME не было.")

    def http(self, name, port, path="/", *, method="GET", body=b"", content_type="application/x-www-form-urlencoded",
             origin=None, auth=False):
        with socket.create_connection(("127.0.0.2", port), timeout=28) as raw:
            connection = ssl.create_default_context(cafile=str(CA)).wrap_socket(raw, server_hostname=name) if port != 80 else raw
            with connection:
                host = f"{name}:{port}" if port == self.port else name
                fields = [f"{method} {path} HTTP/1.1", "Host: " + host, "Connection: close",
                          f"Content-Length: {len(body)}", "Content-Type: " + content_type]
                if auth and self.cookie:
                    fields.append("Cookie: " + self.cookie)
                if origin:
                    fields.append("Origin: " + origin)
                connection.sendall(("\r\n".join(fields) + "\r\n\r\n").encode() + body)
                with HTTPResponse(connection, method=method) as response:
                    response.begin()
                    fresh = response.getheader("Set-Cookie")
                    if auth and fresh:
                        self.cookie = fresh.split(";", 1)[0]
                    return response.status, response.headers, response.read(180000)

    def form(self):
        code, _, data = self.http(self.name, self.port, SITE, auth=True)
        assert code == 200, code
        return data.decode()

    def revision(self):
        return re.search(r'name="revision" value="([a-f0-9]{64})"', self.form())[1]

    def csrf(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.form())[1]

    def post(self, action, values, *, html=None, origin=True, auth=True):
        kind = "application/x-www-form-urlencoded"
        if html is None:
            body = urlencode(values).encode()
        else:
            boundary = uuid4().hex.encode()
            body = (b"--" + boundary + b'\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n' +
                    values["csrf"].encode() + b"\r\n--" + boundary +
                    b'\r\nContent-Disposition: form-data; name="html"; filename="sample.html"\r\n'
                    b"Content-Type: text/html\r\n\r\n" + html + b"\r\n--" + boundary + b"--\r\n")
            kind = "multipart/form-data; boundary=" + boundary.decode()
        return self.http(self.name, self.port, SITE + "/" + action, auth=auth, method="POST", body=body,
                         content_type=kind, origin=self.origin if origin else None)

    def verify_public(self, mode):
        assert self.http(self.name, self.port, "/login")[0] == 200
        contents = []
        for item in self.identities:
            for port in (80, 443):
                status, headers, body = self.http(item.name, port)
                assert status == 200 and not headers.get("Location"), (item.name, port, status)
                assert "sandbox" in headers["Content-Security-Policy"] and not headers.get("Set-Cookie")
                contents.append(body)
            status, _, value = self.http(item.name, 80, "/.well-known/acme-challenge/" + CHALLENGE)
            assert status == 200 and value == CHALLENGE.encode(), (item.name, status)
        assert len(set(contents)) == 1
        page = contents[0]
        if mode == "default":
            assert page == DEFAULT_SITE
        elif mode == "html":
            assert HTML in page
        else:
            assert TITLE.encode() in page and "Первая строка\nВторая строка &lt;script&gt;".encode() in page
            assert b"<script>" not in page
        report(f"Публичный режим {mode}: одинаковые ответы TCP/80 и доверенного HTTPS/443 для 3 имён; вход и HTTP-01 работают.")
        return sha256(page).hexdigest()

    def edit(self, mode):
        self.cookie = signed_fixture_session()
        csrf = self.csrf()
        if mode == "html":
            assert self.post("publish", {"csrf": csrf}, html=HTML)[0] == 303
            return self.verify_public("html")
        if mode == "default":
            assert self.post("reset", {"csrf": csrf})[0] == 303
            self.verify_public("text")
            assert self.post("reset", {"csrf": csrf, "confirm": "yes"})[0] == 303
            return self.verify_public("default")
        values = {"csrf": csrf, "mode": "text", "title": TITLE, "text": MESSAGE, "revision": self.revision()}
        assert "Заменить опубликованный HTML этим текстом" in self.form()
        assert self.post("publish", values, auth=False)[0] in (303, 403)
        assert self.post("publish", values, origin=False)[0] == 403
        code, headers, preview = self.post("preview", values)
        assert code == 200 and "sandbox" in headers["Content-Security-Policy"] and b"&lt;script&gt;" in preview
        self.verify_public("html")
        assert self.post("publish", values)[0] == 303
        self.verify_public("html")
        assert self.post("publish", {**values, "replace_html": "yes"})[0] == 303
        assert "Опубликован приветственный текст" in self.form()
        return self.verify_public("text")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "edit", "check"))
    parser.add_argument("mode", choices=("default", "html", "text"), nargs="?", default="default")
    args = parser.parse_args()
    fixture = Fixture()
    if args.action == "prepare":
        fixture.prepare()
        return
    expected = fixture.edit(args.mode) if args.action == "edit" else fixture.verify_public(args.mode)
    report(f"SHA-256 публичной страницы: {expected}")


if __name__ == "__main__":
    main()
