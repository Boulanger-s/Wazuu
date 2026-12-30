import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from wazuu.cli import _to_sarif, main
from wazuu.scanner import (
    AuditCase,
    AuditError,
    HttpResponse,
    create_plan,
    load_cases,
    run_audit,
)


class LoadCasesTests(unittest.TestCase):
    def test_loads_known_ids_and_token_variable_names(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cases.json"
            path.write_text(json.dumps([{
                "id": "item-1",
                "owner_token_env": "OWNER_TOKEN",
                "test_token_env": "TEST_B_TOKEN",
            }]))
            self.assertEqual(
                load_cases(path),
                [AuditCase("item-1", "OWNER_TOKEN", "TEST_B_TOKEN")],
            )

    def test_rejects_more_than_one_hundred_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cases.json"
            path.write_text(json.dumps([{"id": index, "owner_token_env": "OWNER"} for index in range(101)]))
            with self.assertRaisesRegex(AuditError, "Maximum 100"):
                load_cases(path)


class AuditTests(unittest.TestCase):
    @patch(
        "wazuu.scanner._request_status",
        side_effect=[HttpResponse(200), HttpResponse(200)],
    )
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

    @patch(
        "wazuu.scanner._request_status",
        side_effect=[
            HttpResponse(200, '{"itemId": 1}'),
            HttpResponse(200, '{"itemId": 1}'),
        ],
    )
    def test_success_marker_confirms_matching_owner_and_test_responses(self, request):
        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": "owner"}):
            report = run_audit(
                "https://api.example.test/items/{id}",
                "https://api.example.test",
                [AuditCase("known-id", "OWNER_TOKEN")],
                "TEST_TOKEN",
                delay_seconds=0,
                success_text='"itemId"',
            )
        result = report["results"][0]
        self.assertEqual(result["outcome"], "possible_idor")
        self.assertTrue(result["owner_success_text_matched"])
        self.assertTrue(result["test_success_text_matched"])
        self.assertNotIn("itemId", json.dumps(report))
        request.assert_called()

    @patch(
        "wazuu.scanner._request_status",
        side_effect=[
            HttpResponse(200, "authorized object"),
            HttpResponse(200, "generic response"),
            HttpResponse(200, "authorized object"),
            HttpResponse(200, "truncated response", True),
        ],
    )
    def test_missing_or_truncated_success_marker_is_inconclusive(self, request):
        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": "owner"}):
            report = run_audit(
                "https://api.example.test/items/{id}",
                "https://api.example.test",
                [
                    AuditCase("case-one", "OWNER_TOKEN"),
                    AuditCase("case-two", "OWNER_TOKEN"),
                ],
                "TEST_TOKEN",
                delay_seconds=0,
                success_text="authorized object",
            )
        self.assertEqual(
            [result["outcome"] for result in report["results"]],
            ["inconclusive", "inconclusive"],
        )
        self.assertIsNone(report["results"][1]["test_success_text_matched"])
        self.assertEqual(request.call_count, 4)

    def test_dry_run_lists_scope_without_reading_credentials_or_sending_requests(self):
        plan = create_plan(
            "https://api.example.test/items/{id}",
            "https://api.example.test",
            [AuditCase("private-id", "OWNER_TOKEN", "TEST_B_TOKEN")],
            delay_seconds=0,
        )
        self.assertEqual(plan["network_requests_sent"], 0)
        self.assertEqual(plan["scope"]["maximum_requests"], 2)
        self.assertEqual(plan["credentials_required"], ["OWNER_TOKEN", "TEST_B_TOKEN"])
        self.assertNotIn("private-id", json.dumps(plan))

    def test_sarif_contains_only_candidates_and_minimal_status_evidence(self):
        sarif = _to_sarif({
            "version": "0.1.0",
            "scope": {"origin": "https://api.example.test", "method": "GET"},
            "results": [
                {
                    "case": 1,
                    "outcome": "possible_idor",
                    "owner_status": 200,
                    "test_status": 200,
                },
                {
                    "case": 2,
                    "outcome": "access_denied",
                    "owner_status": 200,
                    "test_status": 403,
                },
            ],
        })
        findings = sarif["runs"][0]["results"]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["ruleId"], "WAZUU001")
        self.assertNotIn("object-id", json.dumps(sarif))

    def test_cli_dry_run_never_calls_network_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            cases_path = Path(directory) / "cases.json"
            cases_path.write_text(json.dumps([{
                "id": "known-id",
                "owner_token_env": "OWNER_TOKEN",
                "test_token_env": "TEST_TOKEN",
            }]))
            output = StringIO()
            with patch("wazuu.cli.run_audit", side_effect=AssertionError("network called")):
                with redirect_stdout(output):
                    status = main([
                        "audit",
                        "--url-template", "https://api.example.test/items/{id}",
                        "--allow-origin", "https://api.example.test",
                        "--cases", str(cases_path),
                        "--dry-run",
                        "--i-have-authorization",
                    ])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue())["network_requests_sent"], 0)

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

    def test_accepts_same_origin_account_and_file_ids_in_query_strings(self):
        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": "owner"}):
            with patch(
                "wazuu.scanner._request_status",
                side_effect=[HttpResponse(200), HttpResponse(403)],
            ) as request:
                report = run_audit(
                    "https://app.example.test/account?userId={id}",
                    "https://app.example.test",
                    [AuditCase("user-7", "OWNER_TOKEN")],
                    "TEST_TOKEN",
                    delay_seconds=0,
                    auth_header="Cookie",
                    auth_prefix="",
                )
        self.assertEqual(report["results"][0]["outcome"], "access_denied")
        self.assertEqual(request.call_args_list[0].args[0], "https://app.example.test/account?userId=user-7")

    def test_rejects_malformed_urls_and_port_zero_cleanly(self):
        cases = [AuditCase("known-id", "OWNER_TOKEN", "TEST_TOKEN")]
        with self.assertRaisesRegex(AuditError, "Configuration d’URL invalide"):
            create_plan(
                "https://[invalid/items/{id}",
                "https://api.example.test",
                cases,
            )
        with self.assertRaisesRegex(AuditError, "port 0"):
            create_plan(
                "https://api.example.test:0/items/{id}",
                "https://api.example.test:0",
                cases,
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

    def test_rejects_invalid_token_characters_without_echoing_token(self):
        secret = "owner\x01private"
        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": secret}):
            with self.assertRaisesRegex(AuditError, "caractères d’en-tête interdits") as error:
                run_audit(
                    "https://api.example.test/items/{id}",
                    "https://api.example.test",
                    [AuditCase("known-id", "OWNER_TOKEN")],
                    "TEST_TOKEN",
                    delay_seconds=0,
                )
        self.assertNotIn("private", str(error.exception))

    @patch("wazuu.scanner._request_status", return_value=HttpResponse(404))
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

    @patch(
        "wazuu.scanner._request_status",
        return_value=HttpResponse(200, "access denied"),
    )
    def test_owner_denial_marker_prevents_cross_account_probe(self, request):
        with patch.dict(os.environ, {"TEST_TOKEN": "test", "OWNER_TOKEN": "owner"}):
            report = run_audit(
                "https://api.example.test/items/{id}",
                "https://api.example.test",
                [AuditCase("known-id", "OWNER_TOKEN")],
                "TEST_TOKEN",
                delay_seconds=0,
                denied_text="access denied",
            )
        self.assertEqual(report["results"][0]["outcome"], "inconclusive")
        self.assertIsNone(report["results"][0]["test_status"])
        request.assert_called_once()

    def test_scans_local_read_only_endpoint_with_separate_bearer_tokens(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                object_id = self.path.rsplit("/", 1)[-1]
                body = b"access denied" if (
                    self.headers.get("X-API-Key") == "test" and object_id == "denied"
                ) else b"record response"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

        with patch.dict(os.environ, {
            "TEST_TOKEN": "global-token-is-overridden",
            "TEST_B_TOKEN": "test",
            "OWNER_TOKEN": "owner",
        }):
            report = run_audit(
                f"http://127.0.0.1:{server.server_port}/items/{{id}}",
                f"http://127.0.0.1:{server.server_port}",
                [
                    AuditCase("candidate", "OWNER_TOKEN", "TEST_B_TOKEN"),
                    AuditCase("denied", "OWNER_TOKEN", "TEST_B_TOKEN"),
                ],
                "TEST_TOKEN",
                delay_seconds=0,
                auth_header="X-API-Key",
                auth_prefix="",
                denied_text="ACCESS DENIED",
            )

        self.assertEqual(report["summary"]["possible_idor"], 1)
        self.assertEqual(report["summary"]["access_denied"], 1)
        self.assertTrue(report["results"][1]["test_denied_text_matched"])
        self.assertNotIn("record response", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
