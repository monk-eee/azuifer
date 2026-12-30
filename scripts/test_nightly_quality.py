# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Exercise campaign selection, failure handling and native outcome reporting."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import nightly_quality as quality

CAPPED_TEST_ENV = quality.capped_test_env


class QualityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.fuzz = self.folder / "src" / "hostile" / "__fuzz__"
        fuzz_root = patch.object(quality, "FUZZ_ROOT", self.fuzz)
        fuzz_root.start()
        self.addCleanup(fuzz_root.stop)
        # Campaign tests must not depend on the host toolchain or OS.
        capped = patch.object(quality, "capped_test_env", return_value=None)
        capped.start()
        self.addCleanup(capped.stop)
        self.env = patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.stdout = contextlib.redirect_stdout(io.StringIO())
        self.stdout.__enter__()
        self.addCleanup(self.stdout.__exit__, None, None, None)

    def test_discovers_all_targets_and_rejects_unknown_selection(self) -> None:
        listing = '\n'.join((
            'build noise',
            '{"package":"azuifer","test":"hostile::bolero::fuzz_first"}',
            '{"package":"azuifer","test":"hostile::bolero::prop_future_target"}',
            '{"package":"azuifer","test":"unrelated::test"}',
        ))
        self.assertEqual(quality.bolero_targets(listing, ""), [
            "hostile::bolero::fuzz_first", "hostile::bolero::prop_future_target",
        ])
        self.assertEqual(
            quality.bolero_targets(listing, "hostile::bolero::prop_future_target"),
            ["hostile::bolero::prop_future_target"],
        )
        for selected in ("--help", "$(touch bad)", "hostile::bolero::missing"):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                quality.bolero_targets(listing, selected)
        with self.assertRaises(ValueError):
            quality.bolero_targets("no targets", "")

    def test_seed_corpus_preserves_cached_inputs_and_is_idempotent(self) -> None:
        source = self.folder / "fuzz" / "corpus" / "parser"
        source.mkdir(parents=True)
        (source / "valid.ok").write_bytes(b"accepted\n")
        (source / "invalid.err").write_bytes(b"rejected\n")
        dest = self.fuzz / "parser" / "corpus"
        dest.mkdir(parents=True)
        cached = dest / "cached"
        cached.write_bytes(b"accumulated input")
        with patch.object(quality, "ROOT", self.folder), patch.object(
            quality, "SEED_CORPORA", {"fuzz_parser": "parser"}
        ):
            quality.seed_fuzz_corpus()
            quality.seed_fuzz_corpus()
        self.assertEqual(
            sorted(path.read_bytes() for path in dest.iterdir()),
            [b"accepted\n", b"accumulated input", b"rejected\n"],
        )
        self.assertEqual(cached.read_bytes(), b"accumulated input")

    def test_seed_corpus_refuses_empty_or_unrecognized_entries(self) -> None:
        source = self.folder / "fuzz" / "corpus" / "parser"
        source.mkdir(parents=True)
        with patch.object(quality, "ROOT", self.folder), patch.object(
            quality, "SEED_CORPORA", {"fuzz_parser": "parser"}
        ):
            with self.assertRaisesRegex(ValueError, "Empty parser corpus"):
                quality.seed_fuzz_corpus()
            (source / "unexpected.txt").write_text("not a parser case", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Invalid parser corpus entry"):
                quality.seed_fuzz_corpus()

    def test_rotation_covers_every_module_and_dispatch_is_allowlisted(self) -> None:
        modules = {quality.mutation_scope("", "0/1", day) for day in range(10)}
        self.assertEqual(modules, set(quality.MODULES))
        self.assertEqual(
            quality.mutation_scope("crates/azuifer-files/src/lease.rs", "0/100", 42),
            "crates/azuifer-files/src/lease.rs",
        )
        self.assertEqual(
            quality.mutation_scope("crates/azuifer-files/src/lease.rs", "99/100", 42),
            "crates/azuifer-files/src/lease.rs",
        )
        for module, shard in (
            ("src/main.rs", "0/1"), ("src/*", "0/1"),
            ("", "1/1"), ("", "2/1"), ("", "0/0"), ("", "00/1"), ("", "0/10001"),
            ("", "0/1 --check"),
        ):
            with self.subTest(module=module, shard=shard), self.assertRaises(ValueError):
                quality.mutation_scope(module, shard, 0)

    def test_fuzz_failure_is_reported_without_retrying_without_asan(self) -> None:
        calls = []
        crashes = self.fuzz / "hostile__bolero__first" / "crashes"
        crashes.mkdir(parents=True)
        (crashes / "stale").write_bytes(b"old example")

        def fake_run(command: list[str], log: Path) -> int:
            calls.append(command)
            if "list" in command:
                log.write_text(
                    '{"test":"hostile::bolero::fuzz_first"}\n'
                    '{"test":"hostile::bolero::fuzz_build_error"}\n'
                    '{"test":"hostile::bolero::fuzz_interrupted"}\n'
                    '{"test":"hostile::bolero::prop_second"}\n', encoding="utf-8"
                )
                return 0
            log.write_text("native fuzz output\n", encoding="utf-8")
            if "hostile::bolero::fuzz_first" in command:
                (crashes / "new").write_bytes(b"synthetic regression")
                return 1
            if "hostile::bolero::fuzz_interrupted" in command:
                log.write_text("INFO: Seed: 42\n", encoding="utf-8")
                return 1
            return 101 if "hostile::bolero::fuzz_build_error" in command else 0

        os.environ["FUZZ_SECONDS"] = "5"
        os.environ["GITHUB_STEP_SUMMARY"] = str(self.folder / "github.md")
        with patch.object(quality, "run", side_effect=fake_run):
            self.assertEqual(quality.bolero(self.folder), 1)
        self.assertEqual(len(calls), 5)
        # A floating `+nightly` can break the build overnight; every call uses the dated pin.
        self.assertRegex(quality.NIGHTLY_TOOLCHAIN, r"^nightly-\d{4}-\d{2}-\d{2}$")
        self.assertTrue(all(command[1] == f"+{quality.NIGHTLY_TOOLCHAIN}" for command in calls))
        self.assertTrue(all("address" in command and "NONE" not in command for command in calls[1:]))
        self.assertTrue(all("5s" in command for command in calls[1:]))
        report = json.loads((self.folder / "summary.json").read_text())
        self.assertEqual([row["exit_code"] for row in report["outcomes"]], [101, 1, 1, 0])
        self.assertEqual([row["crash_artifacts"] for row in report["outcomes"]], [0, 1, 0, 0])
        self.assertEqual(quality.crash_targets(self.folder), [
            "hostile::bolero::fuzz_first", "hostile::bolero::fuzz_interrupted",
        ])
        self.assertIn("fuzz_first", (self.folder / "github.md").read_text())

    def test_completed_crash_is_not_lost_if_a_later_target_cannot_start(self) -> None:
        def fake_run(command, log):
            if "list" in command:
                log.write_text('{"test":"hostile::bolero::a"}\n{"test":"hostile::bolero::b"}\n', encoding="utf-8")
                return 0
            if "hostile::bolero::a" in command:
                log.write_text("INFO: Seed: 42\n", encoding="utf-8")
                return 1
            raise OSError("later command unavailable")

        with patch.object(quality, "run", side_effect=fake_run):
            self.assertEqual(quality.bolero(self.folder), 1)
        report = json.loads((self.folder / "summary.json").read_text())
        self.assertIn("later command unavailable", report["error"])
        self.assertEqual(quality.crash_targets(self.folder), ["hostile::bolero::a"])

    def test_cache_preparation_preserves_old_and_new_seeds_but_not_crash_copies(self) -> None:
        self.assertFalse(quality.prepare_fuzz_cache(self.fuzz))
        files = {
            "first/corpus/old": b"restored from last night", "first/corpus/new": b"new coverage",
            "first/crashes/repro": b"example", "first/corpus/old-name-for-repro": b"example",
            "first/corpus/nested/crashes/repro": b"nested example", "second/corpus/keep": b"example",
        }
        for name, payload in files.items():
            path = self.fuzz / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        output = self.folder / "outputs"
        with patch.dict(os.environ, GITHUB_OUTPUT=str(output)), patch("sys.argv", ["nightly_quality.py", "prepare-fuzz-cache"]):
            self.assertEqual(quality.main(), 0)
        self.assertEqual(output.read_text().splitlines(), ["has_corpus=true"])
        self.assertFalse(any(self.fuzz.rglob("crashes")))
        self.assertEqual({p.relative_to(self.fuzz).as_posix(): p.read_bytes()
                          for p in self.fuzz.rglob("*") if p.is_file()},
                         {k: files[k] for k in ("first/corpus/old", "first/corpus/new", "second/corpus/keep")})
        only_crash = self.folder / "empty" / "target" / "crashes"
        only_crash.mkdir(parents=True)
        (only_crash / "example").touch()
        self.assertFalse(quality.prepare_fuzz_cache(self.folder / "empty"))
        # If the only restored seed now crashes, a clean empty cache must replace it.
        bad_seed = self.folder / "empty" / "target" / "corpus" / "seed"
        bad_seed.parent.mkdir()
        bad_seed.write_bytes(b"example")
        only_crash.mkdir()
        (only_crash / "repro").write_bytes(b"example")
        self.assertTrue(quality.prepare_fuzz_cache(self.folder / "empty"))
        self.assertEqual(list(bad_seed.parent.iterdir()), [])

    def test_report_skips_setup_and_non_crash_failures_but_rejects_bad_summaries(self) -> None:
        gh = Mock()
        summary = self.folder / "summary.json"
        quality.report_fuzz_issue(self.folder, gh)  # No campaign started.
        for data in ({"error": "discovery failed"}, {"outcomes": []}, {"outcomes": [
            {"target": "hostile::bolero::fuzz_a", "exit_code": 101, "crash_artifacts": 0, "tool_failure": True},
            {"target": "hostile::bolero::prop_ok", "exit_code": 0},
        ]}):
            summary.write_text(json.dumps(data), encoding="utf-8")
            quality.report_fuzz_issue(self.folder, gh)
        for data in ({"outcomes": {}}, {"outcomes": [
            {"target": "not a target\n", "exit_code": 1, "crash_artifacts": 1}
        ]}):
            summary.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                quality.report_fuzz_issue(self.folder, gh)
        gh.assert_not_called()

    def test_issue_created_then_commented_once_per_run_for_the_same_target_set(self) -> None:
        repo, sha = "owner/repo", "a" * 40
        os.environ.update(GITHUB_REPOSITORY=repo, GITHUB_RUN_ID="123", GITHUB_SHA=sha,
                          GITHUB_SERVER_URL="https://github.com")
        targets = ["hostile::bolero::prop_b", "hostile::bolero::fuzz_a"]
        rows = [{"target": t, "exit_code": 1, "crash_artifacts": 1} for t in targets]
        summary = self.folder / "summary.json"
        summary.write_text(json.dumps({"outcomes": rows}), encoding="utf-8")
        gh = Mock(side_effect=["[[]]", "[[]]", "", "issue URL"])
        quality.report_fuzz_issue(self.folder, gh)
        self.assertEqual([c.args[:2] for c in gh.call_args_list],
                         [("api", "--paginate"), ("api", "--paginate"), ("label", "create"), ("issue", "create")])
        self.assertIn("state=open&labels=fuzz-crash", gh.call_args_list[0].args[-1])
        self.assertIn("fuzz-crash", gh.call_args.args)
        body = gh.call_args.kwargs["body"]
        for text in (*targets, sha, "/owner/repo/actions/runs/123", "gh run download 123 -n bolero-fuzz",
                     "fuzz/corpus/", "open a PR"):
            self.assertIn(text, body)

        pages = json.dumps([[{"number": 7, "body": body, "pull_request": {}}], [
            {"number": 42, "title": "renamed by a maintainer", "body": body}
        ]])
        # A retry of the creating run needs neither an issue nor a comment.
        gh = Mock(side_effect=[pages])
        quality.report_fuzz_issue(self.folder, gh)
        self.assertEqual(gh.call_count, 1)

        os.environ["GITHUB_RUN_ID"] = "456"
        summary.write_text(json.dumps({"outcomes": list(reversed(rows))}), encoding="utf-8")
        gh = Mock(side_effect=[pages, "[[]]", "comment URL"])
        quality.report_fuzz_issue(self.folder, gh)
        comment = gh.call_args.kwargs["body"]
        self.assertIn("gh run download 456 -n bolero-fuzz", comment)
        self.assertEqual(gh.call_args, call("issue", "comment", "42", "--repo", repo, "--body-file", "-", body=comment))
        # Even if the matching comment isn't on the first page, don't post a second one.
        gh = Mock(side_effect=[pages, json.dumps([[], [{"body": comment}]])])
        quality.report_fuzz_issue(self.folder, gh)
        self.assertEqual([c.args[0] for c in gh.call_args_list], ["api", "api"])

        # A different crash set opens a new issue without changing the existing label.
        summary.write_text(json.dumps({"outcomes": rows[1:]}), encoding="utf-8")
        gh = Mock(side_effect=[pages, json.dumps([[{"name": "fuzz-crash"}]]), "new URL"])
        quality.report_fuzz_issue(self.folder, gh)
        self.assertEqual([c.args[0] for c in gh.call_args_list], ["api", "api", "issue"])
        self.assertEqual(gh.call_args.args[:2], ("issue", "create"))

    def test_issue_lookup_failure_never_falls_through_to_creation(self) -> None:
        os.environ.update(GITHUB_REPOSITORY="owner/repo", GITHUB_RUN_ID="123", GITHUB_SHA="a" * 40,
                          GITHUB_SERVER_URL="https://github.com")
        (self.folder / "summary.json").write_text(json.dumps({"outcomes": [
            {"target": "hostile::bolero::fuzz_a", "exit_code": 1}
        ]}), encoding="utf-8")
        gh = Mock(side_effect=RuntimeError("GitHub unavailable"))
        with self.assertRaisesRegex(RuntimeError, "GitHub unavailable"):
            quality.report_fuzz_issue(self.folder, gh)
        self.assertEqual([c.args[0] for c in gh.call_args_list], ["api"])

    def test_mutation_native_counts_and_failure_exit_are_preserved(self) -> None:
        def fake_run(command: list[str], log: Path, env=None) -> int:
            self.assertIn("crates/azuifer-core/src/conditions.rs", command)
            self.assertIn("--cargo-arg=--locked", command)
            shard_idx = command.index("--shard")
            self.assertEqual(command[shard_idx + 1], "0/1")
            output = log.parent / "mutants.out"
            output.mkdir()
            (output / "outcomes.json").write_text(json.dumps({
                "caught": 7, "missed": 2, "timeout": 1, "unviable": 3,
                "outcomes": [],
            }), encoding="utf-8")
            return 2

        os.environ["MUTATION_MODULE"] = "crates/azuifer-core/src/conditions.rs"
        with patch.object(quality, "run", side_effect=fake_run):
            self.assertEqual(quality.mutants(self.folder), 2)
        report = json.loads((self.folder / "summary.json").read_text())
        self.assertEqual(report["counts"], {"caught": 7, "missed": 2, "timeout": 1, "unviable": 3})
        self.assertIn("| 7 | 2 | 1 | 3 |", (self.folder / "summary.md").read_text())

    def test_missing_outcomes_is_an_error_not_zero_mutants(self) -> None:
        with patch.object(quality, "run", return_value=4):
            self.assertEqual(quality.mutants(self.folder), 4)
        report = json.loads((self.folder / "summary.json").read_text())
        self.assertIsNone(report["counts"])
        self.assertIn("ERROR:", (self.folder / "summary.md").read_text())

    def test_empty_campaign_fails_and_a_retry_does_not_read_old_outcomes(self) -> None:
        def fake_run(command: list[str], log: Path, env=None) -> int:
            output = log.parent / "mutants.out"
            output.mkdir()
            (output / "outcomes.json").write_text(json.dumps({
                "caught": 0, "missed": 0, "timeout": 0, "unviable": 0,
            }), encoding="utf-8")
            return code

        for code, message in ((0, "No mutants tested"), (4, "baseline/tool failure")):
            with self.subTest(code=code):
                with patch.object(quality, "run", side_effect=fake_run):
                    self.assertEqual(quality.mutants(self.folder), code or 1)
                report = json.loads((self.folder / "summary.json").read_text())
                self.assertIn(message, report["error"])
        with patch.object(quality, "run", return_value=4):
            self.assertEqual(quality.mutants(self.folder), 4)
        report = json.loads((self.folder / "summary.json").read_text())
        self.assertIsNone(report["counts"])

    def test_linux_mutant_test_binaries_run_under_a_memory_cap(self) -> None:
        rustc = Mock(stdout="rustc 1.100.0\nhost: x86_64-unknown-linux-gnu\n")
        with patch.object(quality.subprocess, "run", return_value=rustc):
            env = CAPPED_TEST_ENV(2048, "linux")
            self.assertIsNone(CAPPED_TEST_ENV(2048, "darwin"))
            self.assertIsNone(CAPPED_TEST_ENV(2048, "win32"))
        runner = env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"].split()
        self.assertEqual(runner[-2:], ["run-capped", "2048"])
        self.assertEqual(Path(runner[-3]).name, "nightly_quality.py")

        def fake_run(command: list[str], log: Path, env=None) -> int:
            self.assertEqual(env, {"CARGO_TARGET_X_RUNNER": "capped"})
            return 4

        quality.capped_test_env.return_value = {"CARGO_TARGET_X_RUNNER": "capped"}
        with patch.object(quality, "run", side_effect=fake_run):
            self.assertEqual(quality.mutants(self.folder), 4)
        quality.capped_test_env.assert_called_with(4096)
        report = json.loads((self.folder / "summary.json").read_text())
        self.assertEqual(report["test_memory_mb"], 4096)
        self.assertIn("limited to 4096 MiB", (self.folder / "summary.md").read_text())
        for bad in ("0", "511", "65537", "4g", "-1"):
            os.environ["MUTATION_TEST_MEMORY_MB"] = bad
            with self.assertRaises(ValueError, msg=bad):
                quality.mutants(self.folder)

    @unittest.skipUnless(sys.platform.startswith("linux"), "RLIMIT_AS is enforced on Linux")
    def test_capped_runner_fails_only_the_runaway_process(self) -> None:
        def capped(code: str) -> int:
            command = [sys.executable, str(Path(quality.__file__).resolve()), "run-capped", "512",
                       sys.executable, "-c", code]
            return subprocess.run(command, stderr=subprocess.DEVNULL, check=False).returncode

        self.assertEqual(capped("bytearray(64 << 20)"), 0)
        self.assertNotEqual(capped("bytearray(2 << 30)"), 0)


if __name__ == "__main__":
    unittest.main()
