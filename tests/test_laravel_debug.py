import json
import unittest
from unittest import mock
from urllib.parse import urlparse

from modules.base import ScanTarget
from modules.laravel_debug import LaravelDebugModule

SECRET_VALUES = ["base64:c3ludGhldGljLWxhYi1rZXk=", "lab-only-password"]
DEBUG_PAGE = f"""<!doctype html>
<html><head><title>Example Shop</title></head><body>
<h1>Whoops! There was an error.</h1>
<p>Illuminate\\Database\\QueryException in vendor/laravel/framework/src/Illuminate/Database/Connection.php</p>
<pre>Stack trace:
#0 /var/www/app/Http/Kernel.php(42)</pre>
<table>
<tr><td>APP_ENV=production</td></tr>
<tr><td>APP_KEY={SECRET_VALUES[0]}</td></tr>
<tr><td>DB_PASSWORD={SECRET_VALUES[1]}</td></tr>
</table>
</body></html>"""
SITE = "https://shop.example.com"


class FakeResponse:
    def __init__(self, url, status_code, text):
        self.url = url
        self.status_code = status_code
        self.headers = {"Content-Type": "text/html; charset=utf-8"}
        self.text = text
        self.content = text.encode("utf-8")


class LaravelDebugModuleTests(unittest.TestCase):
    def setUp(self):
        self.paths = []
        other_requests = mock.patch("requests.Session.request")
        self.other_requests = other_requests.start()
        self.addCleanup(other_requests.stop)

    def scan(self, routes):
        def fake_get(url, **kwargs):
            path = urlparse(url).path
            self.paths.append(path)
            status, text = routes.get(path, (404, "Not Found"))
            return FakeResponse(url, status, text)

        target = ScanTarget(raw=SITE, host="shop.example.com", scheme="https", url=SITE)
        with mock.patch("requests.get", side_effect=fake_get):
            return list(LaravelDebugModule().scan(target, timeout=1, sample_size=10))

    def test_debug_page_is_reported_with_secret_names_only(self):
        results = self.scan({
            "/": (500, DEBUG_PAGE),
            "/.well-known/security.txt": (200, "Contact: mailto:security@example.com\n"),
        })

        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.detected_rules, ["laravel_debug", "server_error_debug", "stack_trace", "env_secrets"])
        self.assertEqual(result.sample_data["env_secrets"]["matched"], ["app_key", "db_password"])
        self.assertEqual(result.environment, "production")
        self.assertEqual(result.details["owner"]["contacts"], ["security@example.com"])
        self.assertEqual(result.details["notification_priority"], "urgent")

        self.assertEqual(self.paths, ["/", "/_scanner_laravel_debug_probe_404", "/.well-known/security.txt", "/security.txt"])
        self.other_requests.assert_not_called()

        stored = json.dumps(result.to_dict())
        for value in SECRET_VALUES:
            self.assertNotIn(value, stored)

    def test_page_needs_both_laravel_and_debug_signals(self):
        samples = {
            "generic error page": (500, "<h1>Internal Server Error</h1><p>Exception, stack trace hidden</p>"),
            "normal Laravel page": (200, '<meta name="csrf-token" content="x"><p>Built with Laravel</p>'),
        }

        for label, page in samples.items():
            with self.subTest(label):
                self.paths.clear()
                self.assertEqual(self.scan({"/": page}), [])
                self.assertEqual(self.paths, ["/", "/_scanner_laravel_debug_probe_404"])

    def test_placeholder_values_are_not_counted_as_leaked_secrets(self):
        page = DEBUG_PAGE.replace(SECRET_VALUES[0], "null").replace(SECRET_VALUES[1], "redacted")

        results = self.scan({"/": (500, page)})

        self.assertEqual(len(results), 1)
        self.assertNotIn("env_secrets", results[0].detected_rules)


if __name__ == "__main__":
    unittest.main()
