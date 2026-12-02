"""Доступ, CSRF и двухэтапное обновление ядра через панель."""

import io
from unittest import TestCase
from unittest.mock import Mock

from v5.portal.app import create_app
from v5.portal.rpc import AgentRejected, AgentUnavailable

ORIGIN = "https://localhost:8443"


class CoreUpdatePortalTests(TestCase):
    def setUp(self):
        self.client = Mock()
        self.client.status.return_value = {"current": "5.0.0", "records": []}
        self.app = create_app({"session_key": "fixture", "allowed_hosts": ["localhost:8443"]},
                              client=Mock(), core_update_client=self.client)
        self.web = self.app.test_client()

    def admin(self):
        with self.web.session_transaction(base_url=ORIGIN) as state:
            state.update(admin=True, csrf="fixture-csrf")

    def post(self, action, data):
        return self.web.post("/maintenance/update/" + action, data=data, base_url=ORIGIN,
                             headers={"Origin": ORIGIN})

    def test_login_status_unavailable_and_no_server_paths(self):
        self.assertEqual(self.web.get("/maintenance/update", base_url=ORIGIN).status_code, 303)
        self.client.status.assert_not_called()
        self.admin()
        page = self.web.get("/maintenance/update", base_url=ORIGIN)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Загрузить и проверить".encode(), page.data)
        self.assertIn(b"core-update.js", page.data)
        self.assertIn("script-src 'self'", page.headers["Content-Security-Policy"])
        self.client.status.side_effect = AgentUnavailable()
        self.assertIn("Служба обновления недоступна".encode(),
                      self.web.get("/maintenance/update", base_url=ORIGIN).data)

    def test_upload_and_github_prepare_do_not_start_update(self):
        self.admin()
        response = self.post("upload", {"csrf": "fixture-csrf", "bundle": (io.BytesIO(b"fixture"), "update.tar")})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.client.upload.call_args.args[1], 7)
        self.assertEqual(self.post("github", {"csrf": "fixture-csrf", "tag": "v5.0.1"}).status_code, 303)
        self.client.github.assert_called_once_with("v5.0.1")
        self.client.start.assert_not_called()

    def test_start_needs_csrf_and_confirmation(self):
        self.admin()
        ticket = "a" * 64
        self.assertEqual(self.post("start", {"csrf": "wrong", "confirm": "yes", "ticket": ticket}).status_code, 403)
        self.assertEqual(self.post("start", {"csrf": "fixture-csrf", "ticket": ticket}).status_code, 400)
        self.client.start.assert_not_called()
        self.assertEqual(self.post("start", {"csrf": "fixture-csrf", "confirm": "yes", "ticket": ticket}).status_code, 303)
        self.client.start.assert_called_once_with(ticket)

    def test_untrusted_update_gets_safe_message(self):
        self.admin()
        self.client.github.side_effect = AgentRejected("invalid_package_signature")
        self.assertEqual(self.post("github", {"csrf": "fixture-csrf", "tag": "v5.0.1"}).status_code, 303)
        page = self.web.get("/maintenance/update", base_url=ORIGIN)
        self.assertIn("Подпись обновления не совпадает".encode(), page.data)
        self.client.start.assert_not_called()

    def test_release_check_and_search_do_not_download_or_apply(self):
        self.admin()
        self.client.status.return_value["release_catalog"] = {
            "status": "ok", "checked": 2000, "as_of": 2000,
            "items": [{"tag": "v5.1.10", "title": "Сеть <script>", "size": 20},
                      {"tag": "v5.1.9", "title": "Панель", "size": 18}],
        }
        route = "/maintenance/update"
        page = self.web.get(route, base_url=ORIGIN)
        self.assertIn("Проверить обновления".encode(), page.data)
        self.assertIn(b'<select name="tag" required>', page.data)
        self.assertLess(page.data.index(b"v5.1.10"), page.data.index(b"v5.1.9"))
        self.assertIn(b"&lt;script&gt;", page.data)
        self.assertNotIn(b"<script>", page.data)
        self.client.check_releases.assert_not_called()
        found = self.web.get(route, query_string={"q": "сЕТЬ"}, base_url=ORIGIN)
        self.assertIn(b'<option value="v5.1.10">', found.data)
        self.assertNotIn(b'<option value="v5.1.9">', found.data)
        empty = self.web.get(route, query_string={"q": "не совпадает"}, base_url=ORIGIN)
        self.assertIn("По этому запросу ничего не найдено".encode(), empty.data)
        self.assertEqual(self.post("github", {"csrf": "wrong", "intent": "check"}).status_code, 403)
        self.client.check_releases.return_value = {"checked": True}
        self.assertEqual(self.post("github", {"csrf": "fixture-csrf", "intent": "check"}).status_code, 303)
        self.client.check_releases.assert_called_once_with()
        self.assertEqual(self.post("github", {"csrf": "fixture-csrf"}).status_code, 400)
        self.client.github.assert_not_called()
        self.client.start.assert_not_called()

    def test_release_catalog_distinguishes_empty_list_network_and_rate_limit(self):
        self.admin()
        for state, notice in (("ok", "Более новых совместимых"),
                              ("unavailable", "GitHub не ответил"),
                              ("limited", "GitHub ограничил число запросов")):
            self.client.status.return_value["release_catalog"] = {
                "status": state, "checked": 1000, "as_of": 1000, "items": [],
            }
            page = self.web.get("/maintenance/update", base_url=ORIGIN)
            self.assertIn(notice.encode(), page.data)
            self.assertIn("Последняя проверка".encode(), page.data)
            self.assertIn("Ручная загрузка".encode(), page.data)
