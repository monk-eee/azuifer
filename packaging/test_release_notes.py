import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "packaging" / "release_notes.py"


class ReleaseNotesTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.changelog = self.root / "CHANGELOG.md"

    def run_cli(self, text, version="v0.3.1", *extra):
        self.changelog.write_bytes(text.encode("utf-8"))
        return subprocess.run(
            [
                sys.executable, str(SCRIPT), "--changelog", str(self.changelog),
                "--version", version, *extra,
            ],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )

    def test_exact_section_preserves_utf8_formatting_and_stops_at_any_level_two_heading(self):
        body = "What's new: café fixtures.\n\n### Upgrade notes\n\n- Keep `--strict`.\n  Indented detail.\n"
        result = self.run_cli(
            "# Changelog\n\n## [Unreleased]\nFuture.\n\n"
            "## [v0.3.10]\nNot this release.\n\n## [v0.3.1]\n\n"
            + body + "\n## Other notes\nNot part of this release.\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, body)

    def test_crlf_input_and_output_file_are_utf8_with_lf_and_one_final_newline(self):
        output = self.root / "notes.md"
        result = self.run_cli(
            "## [v0.3.1]\r\n\r\nWhat's fixed: naïve parsing.\r\n\r\n",
            "v0.3.1", "--output", str(output),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(output.read_bytes(), "What's fixed: naïve parsing.\n".encode("utf-8"))

    def test_missing_version_fails_without_creating_output(self):
        output = self.root / "notes.md"
        result = self.run_cli("## [v0.3.10]\nWrong version.\n", "v0.3.1", "--output", str(output))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing section ## [v0.3.1]", result.stderr)
        self.assertFalse(output.exists())

    def test_empty_comment_only_or_heading_only_section_fails(self):
        for body in ("", " \t\n", "<!-- Write a summary.\nStill a comment. -->\n", "### Added\n\n<!-- TODO -->"):
            with self.subTest(body=body):
                result = self.run_cli(f"## [v0.3.1]\n{body}\n## [v0.3.0]\nOlder.\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("empty section ## [v0.3.1]", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_duplicate_release_section_fails(self):
        result = self.run_cli("## [v0.3.1]\nFirst.\n\n## [v0.3.1]\nSecond.\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate section ## [v0.3.1]", result.stderr)

    def test_invalid_versions_fail_explicitly(self):
        for version in ("", "0.3.1", "v0.3", "v00.3.1", "v0.3.1-01", "v0.3.1\nanything"):
            with self.subTest(version=version):
                result = self.run_cli("## [v0.3.1]\nNotes.\n", version)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid release version", result.stderr)

    def test_prerelease_exact_match_and_eof(self):
        result = self.run_cli(
            "## [v0.4.0-rc.1]\nPreview only.", "v0.4.0-rc.1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "Preview only.\n")

    def test_examples_and_commented_headings_are_not_release_boundaries(self):
        body = "Notes.\n\n```markdown\n## [v0.3.1]\n```\n\n<!--\n## Hidden\n-->\n"
        result = self.run_cli("## [v0.3.1]\n\n" + body + "\n## [v0.3.0]\nOlder.\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, body)

    def test_unreadable_changelog_is_a_helpful_cli_error(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--version", "v0.3.1",
             "--changelog", str(self.root / "missing.md")],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing.md", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
