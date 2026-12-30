import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from wazuu.scanner import AuditCase, AuditError, load_cases, run_audit


class LoadCasesTests(unittest.TestCase):
    def test_loads_known_ids_and_token_variable_names(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cases.json"
            path.write_text(json.dumps([{"id": "item-1", "owner_token_env": "OWNER_TOKEN"}]))
            self.assertEqual(load_cases(path), [AuditCase("item-1", "OWNER_TOKEN")])

    def test_rejects_more_than_one_hundred_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cases.json"
            path.write_text(json.dumps([{"id": index, "owner_token_env": "OWNER"} for index in range(101)]))
            with self.assertRaisesRegex(AuditError, "Maximum 100"):
                load_cases(path)


class AuditTests(unittest.TestCase):
    @patch("wazuu.scanner._request_status", side_effect=[200, 200])
    def test_reports_possible_idor_without_recording_object_id(self, request):
        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": "owner"}):
            report = run_audit(
                "https://api.example.test/items/{id}",
                "https://api.example.test",
                [AuditCase("private-item-7", "OWNER_TOKEN")],
                "TEST_TOKEN",
                delay_seconds=0,
            )
        self.assertEqual(report["summary"]["possible_idor"], 1)
        self.assertEqual(report["results"][0]["outcome"], "possible_idor")
        self.assertNotIn("private-item-7", json.dumps(report))
        request.assert_called()

    def test_rejects_target_outside_exact_origin(self):
        with patch.dict(os.environ, {"TEST_TOKEN": "test"}):
            with self.assertRaisesRegex(AuditError, "ne correspond pas"):
                run_audit(
                    "https://other.example.test/items/{id}",
                    "https://api.example.test",
                    [AuditCase("known-id", "OWNER_TOKEN")],
                    "TEST_TOKEN",
                    delay_seconds=0,
                )

    def test_rejects_same_owner_and_test_token(self):
        with patch.dict(os.environ, {"TEST_TOKEN": "same", "OWNER_TOKEN": "same"}):
            with self.assertRaisesRegex(AuditError, "même jeton"):
                run_audit(
                    "https://api.example.test/items/{id}",
                    "https://api.example.test",
                    [AuditCase("known-id", "OWNER_TOKEN")],
                    "TEST_TOKEN",
                    delay_seconds=0,
                )

    @patch("wazuu.scanner._request_status", return_value=404)
    def test_does_not_probe_test_account_when_owner_cannot_access_object(self, request):
        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": "owner"}):
            report = run_audit(
                "https://api.example.test/items/{id}",
                "https://api.example.test",
                [AuditCase("known-id", "OWNER_TOKEN")],
                "TEST_TOKEN",
                delay_seconds=0,
            )
        self.assertEqual(report["results"][0]["outcome"], "inconclusive")
        self.assertIsNone(report["results"][0]["test_status"])
        request.assert_called_once()

    def test_scans_local_read_only_endpoint_with_separate_bearer_tokens(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200 if self.headers.get("Authorization") in {
                    "Bearer test", "Bearer owner"
                } else 403)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": "owner"}):
            report = run_audit(
                f"http://127.0.0.1:{server.server_port}/items/{{id}}",
                f"http://127.0.0.1:{server.server_port}",
                [AuditCase("fixture-id", "OWNER_TOKEN")],
                "TEST_TOKEN",
                delay_seconds=0,
            )

        self.assertEqual(report["summary"]["possible_idor"], 1)
        self.assertEqual(report["results"][0]["owner_status"], 200)
        self.assertEqual(report["results"][0]["test_status"], 200)


if __name__ == "__main__":
    unittest.main()
