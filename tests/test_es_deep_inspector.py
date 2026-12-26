import contextlib
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from es_deep_inspector import ElasticsearchDeepInspector, mask_email, mask_phone

SCRIPT = Path(__file__).resolve().parent.parent / "es_deep_inspector.py"

MAPPING = {
    "customers": {
        "mappings": {
            "properties": {
                "name": {"type": "text"},
                "email": {"type": "keyword"},
                "phone": {"type": "keyword"},
            }
        }
    }
}
DOCUMENTS = [
    {"name": "Alice Example", "email": "alice@example.com", "phone": "+1 555 010 1234"},
    {"name": "Bob Example", "email": "bob.smith@example.org", "phone": "+1 555 010 9876"},
    {"name": "Alice Example", "email": "alice@example.com"},
]
SEARCH = {"hits": {"total": {"value": 3}, "hits": [{"_source": doc} for doc in DOCUMENTS]}}
RAW_VALUES = ["alice@example.com", "bob.smith@example.org", "555 010 1234", "555 010 9876"]


def fake_response(payload):
    return mock.Mock(status_code=200, json=mock.Mock(return_value=payload))


def fake_get(url, **kwargs):
    if url.endswith("/_cat/indices?format=json"):
        return fake_response([{"index": "customers"}, {"index": ".kibana"}])
    if url.endswith("/customers/_mapping"):
        return fake_response(MAPPING)
    return mock.Mock(status_code=404)


def fake_post(url, **kwargs):
    if url.endswith("/customers/_search"):
        return fake_response(SEARCH)
    return mock.Mock(status_code=404)


class MaskingTests(unittest.TestCase):
    def test_mask_email_keeps_first_character_and_domain(self):
        self.assertEqual(mask_email("bob.smith@example.org"), "b***@example.org")

    def test_mask_phone_keeps_only_last_two_digits(self):
        self.assertEqual(mask_phone("+1 555 010 1234"), "+*********34")
        self.assertEqual(mask_phone("555-0101"), "*****01")


class DeepInspectorPiiTests(unittest.TestCase):
    def test_index_analysis_keeps_counts_and_masked_samples_only(self):
        inspector = ElasticsearchDeepInspector("http", "127.0.0.1", 9200)
        with mock.patch("requests.get", side_effect=fake_get), mock.patch("requests.post", side_effect=fake_post):
            result = inspector.analyze_index_for_sensitive_data("customers")

        self.assertTrue(result["has_email"])
        self.assertTrue(result["has_phone"])
        self.assertEqual(result["email_count"], 2)
        self.assertEqual(result["phone_count"], 2)
        self.assertEqual(result["sample_emails"], ["a***@example.com", "b***@example.org"])
        self.assertEqual(result["sample_phones"], ["+*********34", "+*********76"])
        self.assertEqual(result["risk_score"], 30)
        dumped = json.dumps(result, default=sorted)
        for value in RAW_VALUES:
            self.assertNotIn(value, dumped)

    def test_command_line_output_files_contain_no_raw_values(self):
        with contextlib.ExitStack() as stack:
            workdir = stack.enter_context(tempfile.TemporaryDirectory())
            stack.callback(os.chdir, os.getcwd())
            os.chdir(workdir)
            stack.enter_context(mock.patch("requests.get", side_effect=fake_get))
            stack.enter_context(mock.patch("requests.post", side_effect=fake_post))
            stack.enter_context(mock.patch.object(sys, "argv", [str(SCRIPT), "http", "127.0.0.1", "9200"]))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

            runpy.run_path(str(SCRIPT), run_name="__main__")

            text = Path(workdir, "deep_analysis_127.0.0.1_9200.txt").read_text(encoding="utf-8")
            raw_json = Path(workdir, "deep_analysis_127.0.0.1_9200.json").read_text(encoding="utf-8")

        self.assertIn("Emails (2 found)", text)
        self.assertIn("Phones (2 found)", text)
        index = json.loads(raw_json)["analyzed_indices"][0]
        self.assertEqual(index["email_count"], 2)
        self.assertEqual(index["sample_emails"], ["a***@example.com", "b***@example.org"])
        for value in RAW_VALUES:
            self.assertNotIn(value, text)
            self.assertNotIn(value, raw_json)


if __name__ == "__main__":
    unittest.main()
