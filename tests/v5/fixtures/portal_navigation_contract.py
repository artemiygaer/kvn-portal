"""На страницах без дополнительного JS разрешена только навигация по её хешу."""

from base64 import b64encode
from hashlib import sha256
from pathlib import Path
import re


def assert_only_navigation(test, response):
    path = Path(__file__).resolve().parents[3] / "v5/portal/static/navigation.js"
    digest = "sha256-" + b64encode(sha256(path.read_bytes()).digest()).decode("ascii")
    expected = f'<script defer src="/static/navigation.js" integrity="{digest}"></script>'.encode()
    scripts = re.findall(rb"<script\b[^>]*>.*?</script\s*>", response.data, flags=re.IGNORECASE | re.DOTALL)
    test.assertEqual(scripts, [expected])
    test.assertEqual(len(re.findall(rb"<script\b", response.data, flags=re.IGNORECASE)), 1)
    policy = response.headers["Content-Security-Policy"]
    directives = [entry.strip() for entry in policy.split(";")]
    test.assertIn("default-src 'none'", directives)
    test.assertEqual([entry for entry in directives if entry.startswith("script-src")], [f"script-src '{digest}'"])
    test.assertNotIn("'unsafe-inline'", policy)
    test.assertNotIn("'unsafe-eval'", policy)
