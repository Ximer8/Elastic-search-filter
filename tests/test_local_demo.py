import contextlib
import io
import json
import threading
import unittest

from demo.fake_es import create_server
from es_deep_inspector import ElasticsearchDeepInspector
from modules.base import ScanTarget
from modules.elasticsearch import ElasticsearchModule


class LocalDemoTests(unittest.TestCase):
    """Real HTTP requests against demo/fake_es.py on 127.0.0.1, as in the README demo."""

    @classmethod
    def setUpClass(cls):
        cls.server = create_server(port=0, quiet=True)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_server_listens_on_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_scanner_reports_the_demo_cluster_without_document_values(self):
        target = ScanTarget(raw=f"127.0.0.1:{self.port}", host="127.0.0.1", port=self.port)

        results = list(ElasticsearchModule().scan(target, timeout=5, sample_size=500))

        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.url, f"http://127.0.0.1:{self.port}")
        self.assertEqual(result.details, {"cluster_name": "lab-cluster", "version": "8.13.0", "indices_count": 2})
        self.assertEqual(result.detected_rules, ["passwords", "pii", "medical", "support_chats", "production"])
        self.assertEqual(result.sample_data["medical"]["matched"], ["health"])
        self.assertEqual(result.sample_data["support_chats"]["matched"], ["message"])
        self.assertNotIn("alice@example.com", json.dumps(result.to_dict()))

    def test_deep_inspector_flags_only_the_customer_index(self):
        with contextlib.redirect_stdout(io.StringIO()):
            analysis = ElasticsearchDeepInspector("http", "127.0.0.1", self.port).full_analysis()

        by_index = {index["index"]: index for index in analysis["analyzed_indices"]}
        self.assertEqual([index["index"] for index in analysis["critical_indices"]], ["customers"])
        self.assertEqual(by_index["customers"]["sample_emails"], ["a***@example.com", "b***@example.org"])
        self.assertEqual(by_index["app-logs"]["risk_score"], 0)


if __name__ == "__main__":
    unittest.main()
