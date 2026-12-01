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
import tempfile
import unittest
from unittest.mock import patch

import nightly_quality as quality


class QualityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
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

    def test_rotation_covers_every_module_and_dispatch_is_allowlisted(self) -> None:
        modules = {quality.mutation_scope("", "1/1", day) for day in range(10)}
        self.assertEqual(modules, set(quality.MODULES))
        self.assertEqual(
            quality.mutation_scope("src/files/lease.rs", "1/100", 42),
            "src/files/lease.rs",
        )
        for module, shard in (
            ("src/main.rs", "1/1"), ("src/*", "1/1"),
            ("", "0/1"), ("", "2/1"), ("", "1/0"), ("", "1/10001"),
            ("", "1/1 --check"),
        ):
            with self.subTest(module=module, shard=shard), self.assertRaises(ValueError):
                quality.mutation_scope(module, shard, 0)

    def test_fuzz_failure_is_reported_without_retrying_without_asan(self) -> None:
        calls = []

        def fake_run(command: list[str], log: Path) -> int:
            calls.append(command)
            if "list" in command:
                log.write_text(
                    '{"test":"hostile::bolero::fuzz_first"}\n'
                    '{"test":"hostile::bolero::prop_second"}\n', encoding="utf-8"
                )
                return 0
            log.write_text("native fuzz output\n", encoding="utf-8")
            return 1 if "hostile::bolero::fuzz_first" in command else 0

        os.environ["FUZZ_SECONDS"] = "5"
        os.environ["GITHUB_STEP_SUMMARY"] = str(self.folder / "github.md")
        with patch.object(quality, "run", side_effect=fake_run):
            self.assertEqual(quality.bolero(self.folder), 1)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all("address" in command and "NONE" not in command for command in calls[1:]))
        self.assertTrue(all("5s" in command for command in calls[1:]))
        report = json.loads((self.folder / "summary.json").read_text())
        self.assertEqual([row["exit_code"] for row in report["outcomes"]], [1, 0])
        self.assertIn("fuzz_first", (self.folder / "github.md").read_text())

    def test_mutation_native_counts_and_failure_exit_are_preserved(self) -> None:
        def fake_run(command: list[str], log: Path) -> int:
            self.assertIn("src/conditions.rs", command)
            self.assertIn("--cargo-arg=--locked", command)
            output = log.parent / "mutants.out"
            output.mkdir()
            (output / "outcomes.json").write_text(json.dumps({
                "caught": 7, "missed": 2, "timeout": 1, "unviable": 3,
                "outcomes": [],
            }), encoding="utf-8")
            return 2

        os.environ["MUTATION_MODULE"] = "src/conditions.rs"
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
        def fake_run(command: list[str], log: Path) -> int:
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


if __name__ == "__main__":
    unittest.main()
