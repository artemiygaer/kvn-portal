"""Выбор только стабильных обновлений и чтение общего кэша GitHub."""

from contextlib import contextmanager
from email.message import Message
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock
from urllib.error import HTTPError

from v5.core.maintenance import release_poll
from v5.core.maintenance.core_bundle import NAME, PUBLIC_NAME
from v5.core.maintenance.core_github import GitHubCore, MAX_PAGES, PAGE_SIZE
from v5.core.maintenance.portal_store import UpdateStoreError
from v5.core.packages.github import GitHubPackages
from v5.core.packages.manifest import PackageError
from v5.core.private_files import write_private


def release(tag, name=None, *, asset=PUBLIC_NAME, draft=False, prerelease=False, digest=None):
    return {"tag_name": tag, "name": name, "draft": draft, "prerelease": prerelease,
            "assets": [{"name": asset, "id": 1234, "size": 32768, "state": "uploaded",
                        "digest": "sha256:" + ("a" * 64 if digest is None else digest)}]}


class API:
    def __init__(self, *values):
        self.values, self.calls = list(values), []

    @contextmanager
    def _open(self, url, *, binary=False):
        self.calls.append((url, binary))
        value = self.values.pop(0)
        with BytesIO(value if isinstance(value, bytes) else json.dumps(value).encode()) as response:
            yield response


class CoreReleaseCatalogTests(TestCase):
    def test_listing_ignores_non_release_and_unverified_asset_metadata(self):
        bad = [release("v5.1.1", draft=True), release("v5.1.2", prerelease=True),
               release("v5.1.3-rc.1"), release("v4.900.0"), release("v5.1.5", asset="another.tar"),
               release("v5.1.6", digest="b"*63), release("v5.1.7", asset=None)]
        api = API([release("v5.1.9", "Девять"), *bad,
                   release("v5.1.10", "Десять\r\n  \u202e<скрипт>", asset=NAME),
                   release("v5.1.10", "Дубликат")])
        rows = GitHubCore(api).releases()
        self.assertEqual([row["tag"] for row in rows], ["v5.1.10", "v5.1.9"])
        self.assertEqual(rows[0]["title"], "Десять <скрипт>")
        self.assertEqual(api.calls, [("https://api.github.com/repos/artemiygaer/kvn-portal/releases?per_page=20&page=1", False)])

    def test_listing_stops_after_bounded_pages_and_rejects_bad_json(self):
        padded = [release("v4.2.0")] * PAGE_SIZE
        api = API(*([padded] * MAX_PAGES), [release("v5.9.9")])
        self.assertEqual(GitHubCore(api).releases(), [])
        self.assertEqual(len(api.calls), MAX_PAGES)
        self.assertTrue(api.calls[-1][0].endswith(f"page={MAX_PAGES}"))
        with self.assertRaises(PackageError):
            GitHubCore(API(b'[{"tag_name":"v5.1.9","tag_name":"v5.1.10"}]')).releases()
        with self.assertRaises(UpdateStoreError):
            GitHubCore(API(padded + padded)).releases()

    def test_rate_limit_is_distinct_from_network_or_access_error(self):
        headers = Message()
        headers["X-RateLimit-Remaining"] = "0"
        request = "https://api.github.com/repos/artemiygaer/kvn-portal/releases"
        for code, values, expected in ((429, Message(), "github_rate_limited"),
                                       (403, headers, "github_rate_limited"), (403, Message(), "github_unavailable")):
            with self.subTest(code=code, headers=values):
                opener = Mock()
                opener.open.side_effect = HTTPError(request, code, "test", values, None)
                with self.assertRaisesRegex(PackageError, expected):
                    GitHubCore(GitHubPackages(opener=opener)).releases()

    def test_new_and_legacy_background_cache_and_error_fallback(self):
        source = Mock()
        source.releases.return_value = [{"tag": "v5.1.9", "title": "Девять", "size": 1},
                                        {"tag": "v5.1.10", "title": "Десять", "size": 2}]
        with TemporaryDirectory() as temp:
            path = Path(temp) / "state.json"
            write_private(path, b'{"tag":"v5.1.9","checked":95}')
            self.assertEqual(release_poll.snapshot("5.1.0", path, clock=lambda: 99)["tag"], "v5.1.9")
            self.assertEqual(release_poll.catalog("5.1.0", path, clock=lambda: 99)["status"], "unknown")
            self.assertTrue(release_poll.refresh(path, source=source, clock=lambda: 100))
            self.assertFalse(release_poll.refresh(path, source=source, clock=lambda: 102))
            source.releases.assert_called_once_with()
            status = release_poll.catalog("5.1.9", path, clock=lambda: 102)
            self.assertEqual((status["checked"], status["as_of"], [row["tag"] for row in status["items"]]),
                             (100, 100, ["v5.1.10"]))
            self.assertEqual(release_poll.catalog("5.1.10", path, clock=lambda: 102)["items"], [])
            source.releases.side_effect = PackageError("github_rate_limited")
            release_poll.refresh(path, source=source, clock=lambda: 200)
            stale = release_poll.catalog("5.1.0", path, clock=lambda: 205)
            self.assertEqual((stale["checked"], stale["as_of"], stale["status"]), (200, 100, "limited"))
            self.assertEqual([row["tag"] for row in stale["items"]], ["v5.1.10", "v5.1.9"])
            source.releases.side_effect = OSError("no DNS")
            release_poll.refresh(path, source=source, clock=lambda: 300)
            self.assertEqual(release_poll.catalog("5.1.0", path, clock=lambda: 305)["status"], "unavailable")
            self.assertEqual(release_poll.catalog("5.1.0", path, clock=lambda: 100000)["items"], [])
            source.prepare.assert_not_called()

    def test_tag_selection_never_accepts_url_or_redirected_release_metadata(self):
        store = Mock()
        api = API(release("v5.1.10"))
        github = GitHubCore(api)
        with self.assertRaisesRegex(UpdateStoreError, "core_github_tag"):
            github.prepare(store, "https://example.net/")
        self.assertEqual(api.calls, [])
        with self.assertRaisesRegex(UpdateStoreError, "core_github_metadata"):
            github.prepare(store, "v5.1.9")
        store.prepare.assert_not_called()
