"""Проверки безопасного предпросмотра и замены статического приветствия."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from v5.core.agent import AgentApplication
from v5.core.contracts import CORE_API_VERSION
from v5.core.site import plain
from v5.core.site.document import (
    DEFAULT_SITE, MAX_HTML_BYTES, SITE_CSP, SiteConflict, SiteStore, UnsafeDocument, validate_html,
)


class SiteDocumentTests(unittest.TestCase):
    def test_plain_page_preserves_text_styles_and_safe_links(self):
        source = ("<!DOCTYPE html><html lang='ru'><head><meta charset='UTF-8'>"
                  "<meta name='viewport' content='width=device-width'><style>main > p {color: teal}</style>"
                  "</head><body><main><p>Текст &amp; знак</p><a href='https://example.net/'>Ссылка</a>"
                  "</main></body></html>").encode()
        document = validate_html(source).decode()
        self.assertIn("main > p {color: teal}", document)
        self.assertIn("Текст &amp; знак", document)
        self.assertIn('href="https://example.net/" rel="noopener noreferrer"', document)
        self.assertIn("default-src 'none'", SITE_CSP)
        self.assertIn("sandbox", SITE_CSP)

    def test_rejects_execution_network_and_malformed_html(self):
        bad = (b"<script>alert(1)</script>", b"<a href='java&#x73;cript:alert(1)'>x</a>",
               b"<img src='https://example.net/private'>", b"<img src='data:image/svg+xml;base64,AAA'>",
               b"<div onclick='x()'>x</div>", b"<meta http-equiv='refresh' content='0; URL=//evil'>",
               b"<iframe srcdoc='x'></iframe>", b"<base href='https://example.net/'>", b"<form></form>",
               b"<a href='https://example.net' href='https://other.net'>x</a>",
               b"<style></style><script>x()</script>", b"<p>bad", b"<svg></svg>",
               b"<p>\x00</p>", b"<p>\xff</p>", b"x" * (MAX_HTML_BYTES + 1))
        for payload in bad:
            with self.subTest(payload=payload[:64]), self.assertRaises(UnsafeDocument):
                validate_html(payload)

    def test_rejected_publication_does_not_change_old_file_and_reset_is_atomic(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = SiteStore(root)
            current = root / "index.html"
            store.publish(b"<h1>Public</h1>")
            previous = current.read_bytes()
            self.assertEqual(previous, validate_html(b"<h1>Public</h1>"))
            with self.assertRaises(UnsafeDocument):
                store.publish(b"<script>bad()</script>")
            with patch("v5.core.site.document.os.replace", side_effect=OSError("fixture")), self.assertRaises(OSError):
                store.publish(b"<h1>Another page</h1>")
            self.assertEqual(current.read_bytes(), previous)
            self.assertEqual(list(root.iterdir()), [current])
            store.reset()
            self.assertEqual(current.read_bytes(), DEFAULT_SITE)

    def test_text_render_round_trips_newlines_without_active_html(self):
        body = "Первая строка\r\n<script>alert(1)</script> & привет"
        document = plain.render("Узел </title>", body)
        self.assertIn("Первая строка\n&lt;script&gt;".encode(), document)
        self.assertIn(b"&lt;/title&gt;", document)
        self.assertNotIn(b"<script>", document)
        self.assertEqual(plain.fields(document), ("Узел </title>", body.replace("\r\n", "\n")))
        self.assertIsNone(plain.fields(document + b"\n"))
        for title, text in (("x" * 121, body), ("a\nb", body), ("", body), ("Узел", ""), ("Узел", "x" * 1001),
                            ("Узел", "x\x00y"), ("Узел", "\ud800")):
            with self.subTest(title=repr(title), body=repr(text)[:20]), self.assertRaises(ValueError):
                plain.render(title, text)

    def test_publish_text_uses_revision_and_does_not_replace_html_implicitly(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = SiteStore(root)
            store.reset()
            old = store.status()["revision"]
            store.publish(b"<h1>My own page</h1>")
            uploaded = store.status()
            self.assertEqual(uploaded["mode"], "html")
            for rev, confirm in ((old, True), (uploaded["revision"], False)):
                with self.assertRaises(SiteConflict):
                    store.publish_text("Тест", "Первый текст", revision=rev, replace_html=confirm)
            self.assertEqual(sha256((root / "index.html").read_bytes()).hexdigest(), uploaded["revision"])
            store.publish_text("Тест", "Первый\nВторой", revision=uploaded["revision"], replace_html=True)
            reopened = SiteStore(root).status()
            self.assertEqual((reopened["mode"], reopened["title"], reopened["text"]), ("text", "Тест", "Первый\nВторой"))
            store.reset()
            self.assertEqual(store.status()["mode"], "default")

    def test_agent_text_rpc_exact_schema_and_authority(self):
        with TemporaryDirectory() as directory:
            site = SiteStore(Path(directory))
            site.reset()
            agent = AgentApplication(1007, site=site)
            body = json.dumps({"title": "Узел", "text": "Первая\nВторая"}, ensure_ascii=False).encode()
            rpc = {"version": CORE_API_VERSION, "method": "site.text",
                   "params": {"size": len(body), "revision": site.status()["revision"], "replace_html": False}}
            self.assertEqual(agent.dispatch(2008, rpc, body=body)["error"], "forbidden")
            self.assertEqual(agent.dispatch(1007, rpc, body=body+b"x")["error"], "invalid_request")
            invalid = {**rpc, "params": {**rpc["params"], "replace_html": "yes"}}
            self.assertEqual(agent.dispatch(1007, invalid, body=body)["error"], "invalid_request")
            self.assertEqual(site.status()["mode"], "default")
            self.assertTrue(agent.dispatch(1007, rpc, body=body)["ok"])
            self.assertEqual(agent.dispatch(1007, rpc, body=body)["error"], "site_changed")

    def test_web_text_preview_and_publish_require_csrf(self):
        from unittest.mock import Mock
        from v5.portal.app import create_app

        with TemporaryDirectory() as directory:
            store = SiteStore(Path(directory))
            store.reset()
            backend = Mock()
            backend.site_status.side_effect = store.status
            backend.site_publish_text.side_effect = store.publish_text
            browser = create_app({"session_key": "test-key", "allowed_hosts": ["localhost:8443"]},
                                 client=backend).test_client()
            base, route = "https://localhost:8443", "/settings/site"
            headers = {"Origin": base}
            data = {"csrf": "test", "mode": "text", "title": "Узел", "text": "текст <script>1</script>",
                    "revision": store.status()["revision"]}
            self.assertEqual(browser.post(route + "/publish", base_url=base, data=data, headers=headers).status_code, 303)
            with browser.session_transaction(base_url=base) as session:
                session.update(admin=True, csrf="test")
            page = browser.get(route, base_url=base)
            self.assertIn(b'rel="noopener"', page.data)
            self.assertNotIn(b'noreferrer', page.data)
            self.assertEqual(page.headers["Referrer-Policy"], "same-origin")
            self.assertEqual(browser.post(route + "/publish", base_url=base, data=data).status_code, 403)
            preview = browser.post(route + "/preview", base_url=base, data=data, headers=headers)
            self.assertEqual(preview.status_code, 200)
            self.assertIn(b"&lt;script&gt;", preview.data)
            self.assertIn("sandbox", preview.headers["Content-Security-Policy"])
            self.assertEqual(preview.headers["Referrer-Policy"], "no-referrer")
            backend.site_publish_text.assert_not_called()
            self.assertEqual(store.status()["mode"], "default")
            self.assertEqual(browser.post(route + "/publish", base_url=base, data=data, headers=headers).status_code, 303)
            self.assertEqual(store.status()["mode"], "text")
