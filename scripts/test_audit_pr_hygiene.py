# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Exercise the PR hygiene CLI with GitHub event payloads."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

SCRIPT = Path(__file__).resolve().with_name("audit-pr-hygiene.py")


class PrHygieneTests(unittest.TestCase):
    def setUp(self) -> None:
        # Keep event fixtures in the checkout, including a space in the path.
        token = uuid.uuid4().hex
        self.event_path = Path(f".pr-hygiene-event {token}.json").resolve()
        self.marker = Path(f".pr-hygiene-executed-{token}").resolve()
        self.addCleanup(self.event_path.unlink, missing_ok=True)
        self.addCleanup(self.marker.unlink, missing_ok=True)

    def run_audit(self, event: object, *, explicit_path: bool = False) -> subprocess.CompletedProcess:
        self.event_path.write_text(json.dumps(event), encoding="utf-8")
        command = [sys.executable, str(SCRIPT)]
        if explicit_path:
            command.append(str(self.event_path))
        return subprocess.run(
            command,
            env={**os.environ, "GITHUB_EVENT_PATH": str(self.event_path)},
            capture_output=True,
            text=True,
            check=False,
        )

    def test_unchecked_event_body_fails_and_lists_every_line(self) -> None:
        result = self.run_audit(
            {
                "action": "edited",
                "body": "- [x] Not the PR body",
                "pull_request": {
                    "body": "## Validation\n- [ ] fmt\n- [x] tested\n  - [ ] docs\n"
                },
            }
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('line 2: "- [ ] fmt"', result.stderr)
        self.assertIn('line 4: "  - [ ] docs"', result.stderr)
        for alternative in ("[x]", "N/A — <reason>", "Deferred to #<number>"):
            self.assertIn(alternative, result.stderr)

    def test_blank_null_and_absent_bodies_pass(self) -> None:
        for pr in ({"body": ""}, {"body": None}, {"body": " \n\t"}, {}):
            with self.subTest(pr=pr):
                result = self.run_audit({"pull_request": pr})
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_checked_and_replaced_items_pass(self) -> None:
        result = self.run_audit(
            {
                "pull_request": {
                    "body": "- [x] Signed off\n- [X] Tested\n"
                    "- N/A — no Rust changes\n- Deferred to #123\n"
                    "Inline example: - [ ] is not a checklist line\n"
                },
                "issue": {"body": "- [ ] Not the PR body"},
            },
            explicit_path=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_whitespace_and_unchecked_items_with_explanations_fail(self) -> None:
        lines = [
            "- [ ]",
            " \t- \t[ ] whitespace",
            "-[ ] no gap",
            "- [ ] N/A — still unchecked",
            "- [ ] Deferred to #123",
        ]
        result = self.run_audit({"pull_request": {"body": "\r\n".join(lines)}})
        self.assertEqual(result.returncode, 1, result.stderr)
        for number, line in enumerate(lines, start=1):
            self.assertIn(f"line {number}: {json.dumps(line)}", result.stderr)

    def test_fenced_and_commented_unchecked_lines_are_not_exempt(self) -> None:
        result = self.run_audit(
            {"pull_request": {"body": "```\n- [ ] example\n```\n<!--\n- [ ] hidden\n-->"}}
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('line 2: "- [ ] example"', result.stderr)
        self.assertIn('line 5: "- [ ] hidden"', result.stderr)

    def test_untrusted_text_stays_inert_in_body_and_diagnostics(self) -> None:
        payload = (
            f'$(python -c "from pathlib import Path; Path({str(self.marker)!r}).touch()")'
            '\n::error::not an annotation\n::add-mask::not a command'
            "\n`whoami` ${{ secrets.GITHUB_TOKEN }} '; exit 99; # \x1b[31m"
        )
        for prefix, expected in (("- [x] ", 0), ("- [ ] ", 1)):
            with self.subTest(prefix=prefix):
                body = "\n".join(prefix + line for line in payload.split("\n"))
                result = self.run_audit({"pull_request": {"body": body}})
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertFalse(self.marker.exists())
                output = result.stdout + result.stderr
                self.assertFalse(any(line.startswith("::") for line in output.splitlines()))
                self.assertNotIn("\x1b", output)
                if expected:
                    self.assertIn("\\u001b", result.stderr)

    def test_malformed_event_or_non_string_body_fails_closed(self) -> None:
        for event in ([], {}, {"pull_request": None}, {"pull_request": {"body": 42}}):
            with self.subTest(event=event):
                result = self.run_audit(event)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("PR hygiene could not read event", result.stderr)
        self.event_path.write_text("{", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.event_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("PR hygiene could not read event", result.stderr)


if __name__ == "__main__":
    unittest.main()
