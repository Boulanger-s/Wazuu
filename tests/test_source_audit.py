import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from wazuu.cli import _source_to_sarif, main
from wazuu.source_audit import SourceAuditError, scan_source


class SourceAuditTests(unittest.TestCase):
    def _project(self, files: dict[str, str]) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for relative, source in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")
        return root

    def test_detects_unguarded_sibling_with_path_object_id(self):
        root = self._project({
            "app/api/teams/[teamId]/documents/route.ts": """
export async function GET(req: Request, { params }: Context) {
  return db.document.findMany({ where: { teamId: params.teamId } });
}
""",
            "app/api/teams/[teamId]/documents/[id]/route.ts": """
export async function GET(req: Request, { params }: Context) {
  return db.document.findUnique({ where: { id: params.id } });
}
""",
        })

        report = scan_source(root)

        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["confidence"], "medium")
        self.assertEqual(finding["resource"], "document")
        self.assertEqual(finding["route"], "/api/teams/:teamId/documents/:id")
        self.assertEqual(finding["guarded_siblings"][0].split()[0], "GET")
        self.assertEqual(report["scope"]["network_requests_sent"], 0)

    def test_ignores_comments_strings_and_unrelated_resources(self):
        root = self._project({
            "app/api/items/[id]/route.ts": """
export async function GET() {
  // prisma.record.findUnique({ where: { userId: req.user.id } })
  const example = "authorizeItem()";
  return db.document.findUnique({ where: { id: "literal" } });
}
""",
            "app/api/items/route.ts": """
export async function GET(req: Request) {
  return db.account.findMany({ where: { tenantId: req.tenantId } });
}
""",
        })

        report = scan_source(root)

        self.assertEqual(report["findings"], [])

    def test_only_emits_a_finding_when_a_guarded_sibling_exists(self):
        root = self._project({
            "app/api/items/[id]/route.ts": """
export async function GET() {
  return db.document.findUnique({ where: { id: "known" } });
}
"""
        })
        self.assertEqual(scan_source(root)["findings"], [])

    def test_detects_wrapped_arrow_handlers_and_shorthand_scope_keys(self):
        root = self._project({
            "app/api/documents/route.ts": """
export const GET = withTeamApi(async (req, { params }) => {
  return db.document.findMany({ where: { teamId } });
});
""",
            "app/api/documents/[id]/route.ts": """
export const GET = withTeamApi(async (req, { params }) => {
  return db.document.findUnique({ where: { id: params.id } });
});
""",
        })

        report = scan_source(root)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["confidence"], "medium")

    def test_suppression_requires_reason_and_is_recorded_in_report(self):
        root = self._project({
            "app/api/items/route.ts": """
export async function GET() {
  return db.document.findMany({ where: { teamId: "team" } });
}
""",
            "app/api/items/[id]/route.ts": """
// wazuu:ignore-next-line -- Public fixture data by product design.
export async function GET() {
  return db.document.findUnique({ where: { id: "known" } });
}
""",
        })

        report = scan_source(root)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["suppressed"], 1)
        suppression = report["suppressed_findings"][0]
        self.assertEqual(suppression["reason"], "Public fixture data by product design.")
        self.assertEqual(suppression["route"], "/api/items/:id")

    def test_suppression_without_a_reason_does_not_hide_a_finding(self):
        root = self._project({
            "app/api/items/route.ts": """
export async function GET() {
  return db.document.findMany({ where: { teamId: "team" } });
}
""",
            "app/api/items/[id]/route.ts": """
// wazuu:ignore-next-line
export async function GET() {
  return db.document.findUnique({ where: { id: "known" } });
}
""",
        })
        report = scan_source(root)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["suppressed_findings"], [])

    def test_detects_user_and_file_routes_using_domain_services(self):
        root = self._project({
            "app/users/route.ts": """
export async function GET() {
  return userService.list({ tenantId });
}
""",
            "app/users/[userId]/route.ts": """
export async function GET() {
  return userService.getById(userId);
}
""",
            "app/files/route.ts": """
export async function GET() {
  return fileService.list({ workspaceId });
}
""",
            "app/files/[fileId]/download/route.ts": """
export async function GET() {
  return fileService.download(fileId);
}
""",
        })

        report = scan_source(root)

        self.assertEqual(
            {(item["resource"], item["route"]) for item in report["findings"]},
            {
                ("user", "/users/:userId"),
                ("file", "/files/:fileId/download"),
            },
        )

    def test_sarif_includes_precise_source_location(self):
        root = self._project({
            "app/api/items/route.ts": """
export async function GET() {
  return db.document.findMany({ where: { teamId: "team" } });
}
""",
            "app/api/items/[id]/route.ts": """
export async function GET() {
  return db.document.findUnique({ where: { id: "known" } });
}
""",
        })

        sarif = _source_to_sarif(scan_source(root))
        finding = sarif["runs"][0]["results"][0]
        location = finding["locations"][0]["physicalLocation"]
        self.assertEqual(finding["ruleId"], "WAZUU002")
        self.assertEqual(location["artifactLocation"]["uri"], "app/api/items/[id]/route.ts")
        self.assertEqual(location["region"]["startLine"], 2)

    def test_cli_source_audit_returns_nonzero_only_at_selected_threshold(self):
        root = self._project({
            "app/api/items/route.ts": """
export async function GET() {
  return db.document.findMany({ where: { teamId: "team" } });
}
""",
            "app/api/items/[id]/route.ts": """
export async function GET() {
  return db.document.findUnique({ where: { id: "known" } });
}
""",
        })
        output = StringIO()
        with redirect_stdout(output):
            status = main([
                "source-audit", str(root),
                "--min-confidence", "low",
                "--fail-on", "medium",
            ])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(output.getvalue())["summary"]["medium"], 1)

        output = StringIO()
        with redirect_stdout(output):
            status = main([
                "source-audit", str(root), "--min-confidence", "low", "--fail-on", "high"
            ])
        self.assertEqual(status, 0)

    def test_rejects_non_directory_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "file.ts"
            path.write_text("", encoding="utf-8")
            with self.assertRaisesRegex(SourceAuditError, "dossier"):
                scan_source(path)

    def test_cli_escapes_bidi_controls_in_untrusted_project_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "project\u202e"
            root.mkdir()
            output = StringIO()
            with redirect_stdout(output):
                status = main(["source-audit", str(root)])
        self.assertEqual(status, 0)
        self.assertIn("\\u202e", output.getvalue())
        self.assertNotIn("\u202e", output.getvalue())


if __name__ == "__main__":
    unittest.main()
