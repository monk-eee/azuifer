import contextlib
import io
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

if __package__:
    from . import homebrew, homebrew_tap, release
else:
    import homebrew
    import homebrew_tap
    import release

WORKFLOWS = release.ROOT / ".github" / "workflows"


def write_release(directory, ver):
    lines = [f"{index:064x}  {release.archive_name(ver, target)}" for index, target in enumerate(release.TARGETS, 1)]
    checksums = directory / "SHA256SUMS"
    checksums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    formula = directory / "azuifer.rb"
    formula.write_text(
        homebrew.render_formula(ver, homebrew.parse_checksums(checksums)), encoding="utf-8", newline="\n"
    )
    return formula, checksums


def git(tap, *args):
    return subprocess.run(["git", "-C", str(tap), *args], check=True, capture_output=True, text=True).stdout


def init_tap(root):
    tap = root / "tap"
    tap.mkdir()
    git(tap, "init", "--quiet", "--initial-branch=main")
    git(tap, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "--allow-empty", "-m", "init")
    return tap


class HomebrewTapTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tap = init_tap(self.root)

    def release(self, ver):
        directory = self.root / ver
        directory.mkdir()
        return write_release(directory, ver)

    def sync(self, ver, **kwargs):
        formula, checksums = self.release(ver)
        return homebrew_tap.sync(ver, formula, checksums, self.tap, commit=True, **kwargs)

    def test_sync_commits_the_generated_formula_once_and_is_idempotent(self):
        self.assertEqual(self.sync("0.4.0"), "updated")
        written = (self.tap / "Formula" / "azuifer.rb").read_text(encoding="utf-8")
        self.assertEqual(written, (self.root / "0.4.0" / "azuifer.rb").read_text(encoding="utf-8"))
        self.assertEqual(git(self.tap, "log", "-1", "--format=%s"), "azuifer 0.4.0\n")
        self.assertIn("releases/tag/v0.4.0", git(self.tap, "log", "-1", "--format=%b"))
        self.assertEqual(git(self.tap, "status", "--porcelain"), "")

        formula, checksums = self.root / "0.4.0" / "azuifer.rb", self.root / "0.4.0" / "SHA256SUMS"
        self.assertEqual(homebrew_tap.sync("v0.4.0", formula, checksums, self.tap, commit=True), "unchanged")
        self.assertEqual(git(self.tap, "rev-list", "--count", "HEAD"), "2\n")

        self.assertEqual(self.sync("0.4.1"), "updated")
        self.assertEqual(git(self.tap, "log", "-1", "--format=%s"), "azuifer 0.4.1\n")

    def test_prerelease_versions_never_touch_the_tap(self):
        self.assertEqual(self.sync("0.5.0-rc.1"), "skipped")
        self.assertFalse((self.tap / "Formula").exists())
        self.assertEqual(git(self.tap, "rev-list", "--count", "HEAD"), "1\n")

    def test_refuses_to_downgrade_a_newer_stable_formula(self):
        self.sync("0.5.0")
        with self.assertRaisesRegex(ValueError, "refusing to downgrade"):
            self.sync("0.4.0")
        self.assertEqual(
            homebrew_tap.formula_version((self.tap / "Formula" / "azuifer.rb").read_text(encoding="utf-8")),
            "0.5.0",
        )

    def test_validation_rejects_a_formula_that_does_not_match_the_release(self):
        formula, checksums = self.release("0.4.0")
        sums = homebrew.parse_checksums(checksums)
        text = formula.read_text(encoding="utf-8")
        homebrew_tap.validate_formula(text, "v0.4.0", sums)
        with self.assertRaisesRegex(ValueError, "does not match release"):
            homebrew_tap.validate_formula(text, "0.4.1", sums)
        tampered = re.sub(r'sha256 "[0-9a-f]{64}"', 'sha256 "' + "f" * 64 + '"', text, count=1)
        with self.assertRaisesRegex(ValueError, "do not match SHA256SUMS"):
            homebrew_tap.validate_formula(tampered, "0.4.0", sums)
        with self.assertRaisesRegex(ValueError, "do not match SHA256SUMS"):
            homebrew_tap.validate_formula(text, "0.4.0", sums, "someone/else")
        with self.assertRaisesRegex(ValueError, "not a generated"):
            homebrew_tap.validate_formula("class Other < Formula\nend\n", "0.4.0", sums)
        missing = {name: digest for name, digest in sums.items() if "x86_64-apple" not in name}
        with self.assertRaisesRegex(ValueError, "no entry"):
            homebrew_tap.validate_formula(text, "0.4.0", missing)

    def test_refuses_a_non_git_tap_or_a_symlinked_formula_path(self):
        formula, checksums = self.release("0.4.0")
        plain = self.root / "plain"
        plain.mkdir()
        with self.assertRaisesRegex(ValueError, "not a Git checkout"):
            homebrew_tap.sync("0.4.0", formula, checksums, plain)
        outside = self.root / "outside"
        outside.mkdir()
        try:
            (self.tap / "Formula").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are unavailable")
        with self.assertRaisesRegex(ValueError, "symlink"):
            homebrew_tap.sync("0.4.0", formula, checksums, self.tap)
        self.assertEqual(list(outside.iterdir()), [])

    def test_cli_reports_status_and_errors(self):
        formula, checksums = self.release("0.4.0")
        output = self.root / "github-output"
        args = ["sync", "--version", "v0.4.0", "--formula", str(formula), "--checksums", str(checksums),
                "--tap", str(self.tap), "--commit", "--github-output", str(output)]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(homebrew_tap.main(args), 0)
            self.assertEqual(homebrew_tap.main(args), 0)
        self.assertEqual(output.read_text(encoding="utf-8"), "status=updated\nstatus=unchanged\n")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(homebrew_tap.main([*args[:2], "0.4.1", *args[3:]]), 1)
        self.assertIn("does not match release", stderr.getvalue())

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(homebrew_tap.main(["assets", "--version", "0.4.0"]), 0)
        self.assertEqual(stdout.getvalue().split(), homebrew_tap.homebrew_assets("0.4.0"))
        self.assertTrue(all(name.endswith(".tar.gz") for name in stdout.getvalue().split()))


class TapWorkflowTests(unittest.TestCase):
    def test_release_calls_the_tap_sync_only_for_opted_in_stable_tags(self):
        workflow = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        job = workflow[workflow.index("\n  homebrew-tap:"):]
        job = job[: job.index("\n\n  ", 1)]
        self.assertIn("needs: [metadata, publish]", job)
        self.assertIn(
            "if: github.event_name == 'push' && !contains(needs.metadata.outputs.version, '-') "
            "&& vars.HOMEBREW_TAP_SYNC == 'true'",
            job,
        )
        self.assertIn("uses: ./.github/workflows/sync-homebrew-tap.yml", job)
        self.assertIn("dry_run: false", job)
        self.assertIn("artifact: release-bundle", job)

    def test_sync_workflow_is_bound_to_the_environment_and_reuses_this_tool(self):
        workflow = (WORKFLOWS / "sync-homebrew-tap.yml").read_text(encoding="utf-8")
        for needle in ("workflow_dispatch:", "workflow_call:", "environment: homebrew-tap",
                       "secrets.HOMEBREW_TAP_TOKEN", "sha256sum --check", "packaging/homebrew_tap.py sync"):
            self.assertIn(needle, workflow)
        self.assertNotIn("python3 packaging/homebrew.py", workflow)
        self.assertNotRegex(workflow, r"(?m)^\s+(contents|pull-requests): write")


if __name__ == "__main__":
    unittest.main()
