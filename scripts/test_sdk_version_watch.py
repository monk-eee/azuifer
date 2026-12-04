# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Hermetic unit tests for scripts/sdk_version_watch.py (ADR-0079)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sdk_version_watch as watch  # noqa: E402


SAMPLE_POLICY = {
    "schema_version": 2,
    "published": [
        "2019-02-02",
        "2023-11-03",
        "2026-10-06",
        "2026-12-06",
        "2027-03-07",
    ],
    "services": {
        "blob": {"baseline": "2023-11-03", "strict_max": "2026-12-06", "reports": "baseline"},
        "dfs": {"baseline": "2023-11-03", "strict_max": "2026-12-06", "reports": "baseline"},
        "queue": {"baseline": "2023-11-03", "strict_max": "2026-10-06", "reports": "baseline"},
        "table": {"baseline": "2023-11-03", "strict_max": "2023-11-03", "reports": "requested"},
        "file": {"baseline": "2023-11-03", "strict_max": "2026-10-06", "reports": "baseline"},
    },
}


class AnalysisTests(unittest.TestCase):
    def test_clients_within_strict_max_report_no_drift(self) -> None:
        bundles = [
            {
                "client": "python-sdk",
                "package_version": "blob=12.27.0",
                "exit_code": 0,
                "expected_services": ["blob", "queue", "table"],
                "observations": [
                    {"service": "blob", "sent_version": "2026-10-06", "status": 200, "error_code": None},
                    {"service": "queue", "sent_version": "2026-10-06", "status": 200, "error_code": None},
                    {"service": "table", "sent_version": "2019-02-02", "status": 200, "error_code": None},
                ],
            }
        ]
        result = watch.analyze_observations(SAMPLE_POLICY, bundles)
        self.assertFalse(result["has_drift"])
        self.assertEqual(result["drift_findings"], [])
        self.assertEqual(result["probe_warnings"], [])
        report = watch.render_markdown_report(result)
        self.assertIn("No API-version drift detected", report)

    def test_client_above_strict_max_and_rejected_triggers_drift(self) -> None:
        bundles = [
            {
                "client": "go-sdk",
                "package_version": "azblob=v1.9.0",
                "exit_code": 1,
                "expected_services": ["blob", "dfs"],
                "observations": [
                    {
                        "service": "blob",
                        "sent_version": "2027-03-07",
                        "status": 400,
                        "error_code": "InvalidHeaderValue",
                    },
                    {
                        "service": "dfs",
                        "sent_version": "2027-06-07",
                        "status": 400,
                        "error_code": "UnsupportedRestVersion",
                    },
                ],
            }
        ]
        result = watch.analyze_observations(SAMPLE_POLICY, bundles)
        self.assertTrue(result["has_drift"])
        self.assertEqual(
            result["drifted_services"],
            {"blob": ["2027-03-07"], "dfs": ["2027-06-07"]},
        )
        self.assertEqual(
            watch.build_issue_title(result),
            "[api-version-drift] blob->2027-03-07, dfs->2027-06-07",
        )
        dfs_finding = [f for f in result["drift_findings"] if f["service"] == "dfs"][0]
        self.assertTrue(any("not in crates/azuifer-core/specs/versions.json published list" in r for r in dfs_finding["reasons"]))
        self.assertTrue(any("UnsupportedRestVersion" in r for r in dfs_finding["reasons"]))
        self.assertEqual(result["probe_warnings"], [])

        report = watch.render_markdown_report(result, run_url="https://example.invalid/run/1")
        self.assertEqual(watch.extract_fingerprint(report), result["fingerprint"])
        self.assertIn("raising-api-version-ceilings.md", report)
        self.assertIn("2027-03-07", report)

    def test_non_drift_failure_and_missing_service_emit_probe_warnings_only(self) -> None:
        bundles = [
            {
                "client": "azcopy",
                "package_version": "10.35.0",
                "exit_code": 1,
                "expected_services": ["blob", "file"],
                "observations": [
                    {"service": "blob", "sent_version": "2026-10-06", "status": 200, "error_code": None},
                ],
            }
        ]
        result = watch.analyze_observations(SAMPLE_POLICY, bundles)
        self.assertFalse(result["has_drift"])
        self.assertEqual(len(result["probe_warnings"]), 2)
        self.assertTrue(any("file" in w["detail"] for w in result["probe_warnings"]))

    def test_real_versions_file_loads_cleanly(self) -> None:
        policy = json.loads(watch.DEFAULT_VERSIONS_FILE.read_text(encoding="utf-8"))
        result = watch.analyze_observations(policy, [])
        self.assertFalse(result["has_drift"])
        self.assertEqual(set(result["policy_strict_max"]), set(watch.SERVICES))


class ProxyRecordingTests(unittest.TestCase):
    def test_recording_proxy_captures_version_header_and_rejection_code(self) -> None:
        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                version = self.headers.get("x-ms-version", "")
                if version > "2026-12-06":
                    body = b"<Error><Code>InvalidHeaderValue</Code></Error>"
                    self.send_response(400)
                    self.send_header("x-ms-error-code", "InvalidHeaderValue")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b"ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        upstream = HTTPServer(("127.0.0.1", 0), Upstream)
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        upstream_thread.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)

        sink: list[dict[str, object]] = []
        proxy = watch.RecordingProxy(
            "blob",
            0,
            f"http://127.0.0.1:{upstream.server_port}",
            sink,
            threading.Lock(),
        )
        proxy.start()
        self.addCleanup(proxy.stop)

        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{proxy.port}/devstoreaccount1?comp=list",
            headers={"x-ms-version": "2026-10-06"},
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        req_bad = urllib.request.Request(
            f"http://127.0.0.1:{proxy.port}/devstoreaccount1?comp=list",
            headers={"x-ms-version": "2027-03-07"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_bad, timeout=5)
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()

        self.assertEqual(len(sink), 2)
        self.assertEqual(sink[0]["sent_version"], "2026-10-06")
        self.assertEqual(sink[0]["status"], 200)
        self.assertEqual(sink[1]["sent_version"], "2027-03-07")
        self.assertEqual(sink[1]["status"], 400)
        self.assertEqual(sink[1]["error_code"], "InvalidHeaderValue")


class IssueSyncTests(unittest.TestCase):
    def _drift_analysis(self, sent_version: str = "2027-03-07") -> tuple[dict, str]:
        bundles = [
            {
                "client": "python-sdk",
                "package_version": "blob=12.99.0",
                "exit_code": 1,
                "expected_services": ["blob"],
                "observations": [
                    {
                        "service": "blob",
                        "sent_version": sent_version,
                        "status": 400,
                        "error_code": "InvalidHeaderValue",
                    }
                ],
            }
        ]
        analysis = watch.analyze_observations(SAMPLE_POLICY, bundles)
        report = watch.render_markdown_report(analysis)
        return analysis, report

    def test_noop_when_no_drift_never_calls_gh(self) -> None:
        calls: list[list[str]] = []
        analysis = watch.analyze_observations(SAMPLE_POLICY, [])
        outcome = watch.sync_drift_issue(
            analysis,
            watch.render_markdown_report(analysis),
            gh_runner=lambda args, stdin: calls.append(args) or "",
        )
        self.assertEqual(outcome["action"], "noop")
        self.assertEqual(calls, [])

    def test_creates_single_issue_when_none_exists(self) -> None:
        analysis, report = self._drift_analysis()
        calls: list[tuple[list[str], str | None]] = []

        def fake_gh(args: list[str], stdin_text: str | None) -> str:
            calls.append((args, stdin_text))
            if args[:2] == ["issue", "list"]:
                return "[]"
            if args[:2] == ["issue", "create"]:
                return "https://github.com/monk-eee/azuifer/issues/999\n"
            raise AssertionError(f"unexpected gh call: {args}")

        outcome = watch.sync_drift_issue(analysis, report, repo="monk-eee/azuifer", gh_runner=fake_gh)
        self.assertEqual(outcome["action"], "created")
        self.assertEqual(outcome["url"], "https://github.com/monk-eee/azuifer/issues/999")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1], report)

    def test_updates_existing_issue_without_comment_when_fingerprint_unchanged(self) -> None:
        analysis, report = self._drift_analysis()
        calls: list[list[str]] = []

        def fake_gh(args: list[str], stdin_text: str | None) -> str:
            calls.append(args)
            if args[:2] == ["issue", "list"]:
                return json.dumps(
                    [
                        {
                            "number": 42,
                            "title": "[api-version-drift] blob->2027-03-07",
                            "body": report,
                        }
                    ]
                )
            if args[:2] == ["issue", "edit"]:
                return ""
            raise AssertionError(f"unexpected gh call: {args}")

        outcome = watch.sync_drift_issue(analysis, report, gh_runner=fake_gh)
        self.assertEqual(outcome["action"], "updated")
        self.assertEqual(outcome["number"], 42)
        self.assertFalse(outcome["fingerprint_changed"])
        self.assertEqual([c[:2] for c in calls], [["issue", "list"], ["issue", "edit"]])

    def test_updates_existing_issue_and_comments_when_fingerprint_changes(self) -> None:
        _, old_report = self._drift_analysis("2027-03-07")
        new_analysis, new_report = self._drift_analysis("2027-06-07")
        calls: list[list[str]] = []

        def fake_gh(args: list[str], stdin_text: str | None) -> str:
            calls.append(args)
            if args[:2] == ["issue", "list"]:
                return json.dumps(
                    [
                        {
                            "number": 42,
                            "title": "[api-version-drift] blob->2027-03-07",
                            "body": old_report,
                        }
                    ]
                )
            return ""

        outcome = watch.sync_drift_issue(new_analysis, new_report, gh_runner=fake_gh)
        self.assertEqual(outcome["action"], "updated")
        self.assertTrue(outcome["fingerprint_changed"])
        self.assertEqual(
            [c[:2] for c in calls],
            [["issue", "list"], ["issue", "edit"], ["issue", "comment"]],
        )

    def test_dry_run_never_mutates_issues(self) -> None:
        analysis, report = self._drift_analysis()
        calls: list[list[str]] = []

        def fake_gh(args: list[str], stdin_text: str | None) -> str:
            calls.append(args)
            if args[:2] == ["issue", "list"]:
                return "[]"
            raise AssertionError(f"dry-run must not mutate: {args}")

        outcome = watch.sync_drift_issue(analysis, report, dry_run=True, gh_runner=fake_gh)
        self.assertEqual(outcome["action"], "would_create")
        self.assertEqual(len(calls), 1)

    def test_cli_analyze_writes_outputs_and_exits_2_when_fail_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            obs = root / "obs.json"
            obs.write_text(
                json.dumps(
                    {
                        "client": "js-sdk",
                        "package_version": "blob=13.0.0",
                        "exit_code": 1,
                        "expected_services": ["blob"],
                        "observations": [
                            {
                                "service": "blob",
                                "sent_version": "2027-03-07",
                                "status": 400,
                                "error_code": "InvalidHeaderValue",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            policy_path = root / "versions.json"
            policy_path.write_text(json.dumps(SAMPLE_POLICY), encoding="utf-8")
            json_out = root / "analysis.json"
            md_out = root / "report.md"

            rc = watch.main(
                [
                    "analyze",
                    "--versions",
                    str(policy_path),
                    "--observations",
                    str(obs),
                    "--json-out",
                    str(json_out),
                    "--markdown-out",
                    str(md_out),
                    "--fail-on-drift",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertTrue(json.loads(json_out.read_text(encoding="utf-8"))["has_drift"])
            self.assertIn("2027-03-07", md_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
