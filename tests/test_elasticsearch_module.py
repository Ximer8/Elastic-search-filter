import json
import unittest
from unittest import mock
from urllib.parse import urlparse

import requests

from modules.base import ScanTarget
from modules.elasticsearch import ElasticsearchModule

DOCUMENT_VALUES = ["alice@example.com", "Hunter2-lab"]
ROUTES = {
    "/": {
        "name": "lab-node",
        "cluster_name": "lab-cluster",
        "version": {"number": "8.13.0"},
        "tagline": "You Know, for Search",
    },
    "/_cat/indices": [{"index": "customers"}],
    "/_search": {
        "hits": {
            "total": {"value": 1},
            "hits": [{"_index": "customers", "_source": {"email": DOCUMENT_VALUES[0], "password": DOCUMENT_VALUES[1]}}],
        }
    },
    "/_cluster/health": {"cluster_name": "lab-cluster", "status": "green"},
    "/_cluster/state": {"cluster_name": "lab-cluster"},
}


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload) if payload is not None else "Not Found"
        self.content = self.text.encode("utf-8")

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON body")
        return self._payload


class ElasticsearchModuleTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        other_requests = mock.patch("requests.Session.request")
        self.other_requests = other_requests.start()
        self.addCleanup(other_requests.stop)

    def scan(self, target, routes, sample_size=500):
        def fake_get(url, params=None, **kwargs):
            self.calls.append((url, params))
            payload = routes.get(urlparse(url).path)
            return FakeResponse(200, payload) if payload is not None else FakeResponse(404)

        with mock.patch("requests.get", side_effect=fake_get):
            return list(ElasticsearchModule().scan(target, timeout=1, sample_size=sample_size))

    def test_exposed_cluster_is_reported_without_document_values(self):
        results = self.scan(ScanTarget(raw="192.0.2.10:9200", host="192.0.2.10", port=9200), ROUTES)

        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.url, "http://192.0.2.10:9200")
        self.assertEqual(result.details, {"cluster_name": "lab-cluster", "version": "8.13.0", "indices_count": 1})
        self.assertEqual(result.detected_rules, ["passwords", "pii", "production"])
        self.assertEqual(result.sample_data["pii"]["matched"], ["email"])

        self.assertEqual([(urlparse(url).path, params) for url, params in self.calls], [
            ("/", None),
            ("/_cat/indices", {"format": "json"}),
            ("/_search", {"size": 100}),
            ("/_cluster/health", None),
            ("/_cluster/state", None),
        ])
        self.other_requests.assert_not_called()

        stored = json.dumps(result.to_dict())
        for value in DOCUMENT_VALUES:
            self.assertNotIn(value, stored)

    def test_service_without_elasticsearch_tagline_is_ignored(self):
        results = self.scan(ScanTarget(raw="192.0.2.10:8080", host="192.0.2.10", port=8080), {"/": {"status": "ok"}})

        self.assertEqual(results, [])
        self.assertEqual([url for url, _ in self.calls], ["http://192.0.2.10:8080/", "https://192.0.2.10:8080/"])

    def test_target_without_port_tries_common_ports_over_http_then_https(self):
        def refuse(url, **kwargs):
            self.calls.append(url)
            raise requests.exceptions.ConnectionError("connection refused")

        with mock.patch("requests.get", side_effect=refuse):
            results = list(ElasticsearchModule().scan(ScanTarget(raw="192.0.2.10", host="192.0.2.10"), timeout=1, sample_size=10))

        self.assertEqual(results, [])
        self.assertEqual(self.calls, [
            f"{scheme}://192.0.2.10:{port}/"
            for port in (9200, 9300, 9201, 9202, 5601, 8080, 443, 80)
            for scheme in ("http", "https")
        ])


if __name__ == "__main__":
    unittest.main()
