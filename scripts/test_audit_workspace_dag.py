# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Tests for scripts/audit-workspace-dag.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "audit-workspace-dag.py"
SPEC = importlib.util.spec_from_file_location("audit_workspace_dag", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
AUDIT = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = AUDIT
SPEC.loader.exec_module(AUDIT)


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def make_fixture(root: Path) -> dict:
    write(
        root / "Cargo.toml",
        '[package]\nname = "azuifer"\n\n'
        '[workspace]\nmembers = ["crates/azuifer-core", "crates/azuifer-blob", '
        '"crates/azuifer-files", "crates/azuifer-queue", "crates/azuifer-table", "."]\n\n'
        '[workspace.lints.rust]\nunsafe_code = "forbid"\n\n'
        "[lints]\nworkspace = true\n",
    )
    write(root / "src" / "main.rs", "fn main() {}\n")

    packages = [
        {
            "name": "azuifer",
            "manifest_path": str(root / "Cargo.toml"),
            "dependencies": [
                {"name": name, "path": str(root / "crates" / name), "kind": None}
                for name in sorted(AUDIT.EXPECTED_CRATES - {"azuifer"})
            ],
        }
    ]
    for name in sorted(AUDIT.EXPECTED_CRATES - {"azuifer"}):
        manifest = root / "crates" / name / "Cargo.toml"
        write(
            manifest,
            f'[package]\nname = "{name}"\n\n[lints]\nworkspace = true\n',
        )
        write(root / "crates" / name / "src" / "lib.rs", "pub fn ok() {}\n")
        deps = (
            []
            if name == "azuifer-core"
            else [
                {
                    "name": "azuifer-core",
                    "path": str(root / "crates" / "azuifer-core"),
                    "kind": None,
                }
            ]
        )
        packages.append(
            {
                "name": name,
                "manifest_path": str(manifest),
                "dependencies": deps,
            }
        )
    return {"packages": packages}


class WorkspaceDagAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.metadata = make_fixture(self.root)

    def test_valid_six_crate_workspace_passes(self) -> None:
        self.assertEqual(AUDIT.audit(self.root, self.metadata), [])
        metadata_file = self.root / "meta.json"
        metadata_file.write_text(json.dumps(self.metadata), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = AUDIT.main(["--root", str(self.root), "--metadata", str(metadata_file)])
        self.assertEqual(rc, 0)
        self.assertIn("workspace ok: 6 crates verified", out.getvalue())

    def test_missing_and_unexpected_workspace_members_fail(self) -> None:
        self.metadata["packages"] = [
            pkg for pkg in self.metadata["packages"] if pkg["name"] != "azuifer-table"
        ]
        self.metadata["packages"].append(
            {
                "name": "azuifer-extra",
                "manifest_path": str(self.root / "crates" / "azuifer-core" / "Cargo.toml"),
                "dependencies": [],
            }
        )
        errors = AUDIT.audit(self.root, self.metadata)
        self.assertTrue(any("missing expected workspace crate(s): azuifer-table" in e for e in errors), errors)
        self.assertTrue(any("unexpected workspace crate(s): azuifer-extra" in e for e in errors), errors)

    def test_cross_service_and_core_upward_dependencies_fail(self) -> None:
        for pkg in self.metadata["packages"]:
            if pkg["name"] == "azuifer-core":
                pkg["dependencies"].append(
                    {"name": "azuifer-queue", "path": "../azuifer-queue", "kind": "dev"}
                )
            elif pkg["name"] == "azuifer-queue":
                pkg["dependencies"].append(
                    {"name": "azuifer-table", "path": "../azuifer-table", "kind": None}
                )
        errors = AUDIT.audit(self.root, self.metadata)
        self.assertTrue(
            any("azuifer-core must not depend on workspace crate 'azuifer-queue' (dev dependency)" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("service crate 'azuifer-queue' must not depend on workspace crate 'azuifer-table' (normal dependency)" in e for e in errors),
            errors,
        )

    def test_service_crate_with_a_normal_tokio_dependency_fails_but_dev_is_allowed(self) -> None:
        for allowed in ("azuifer-core", "azuifer"):
            pkg = next(p for p in self.metadata["packages"] if p["name"] == allowed)
            pkg["dependencies"].append({"name": "tokio", "kind": None})
        self.assertEqual(AUDIT.audit(self.root, self.metadata), [])

        for service in sorted(AUDIT.SERVICE_CRATES):
            with self.subTest(service=service):
                pkg = next(p for p in self.metadata["packages"] if p["name"] == service)
                pkg["dependencies"].append({"name": "tokio", "kind": "dev"})
                self.assertEqual(AUDIT.audit(self.root, self.metadata), [])
                pkg["dependencies"].append({"name": "tokio", "kind": None})
                errors = AUDIT.audit(self.root, self.metadata)
                self.assertTrue(
                    any(f"'{service}' must not have a normal dependency on 'tokio'" in e for e in errors),
                    errors,
                )
                pkg["dependencies"].pop()

    def test_any_workspace_crate_with_normal_reqwest_fails_but_dev_is_allowed(self) -> None:
        for name in sorted(AUDIT.EXPECTED_CRATES):
            with self.subTest(crate=name):
                pkg = next(p for p in self.metadata["packages"] if p["name"] == name)
                pkg["dependencies"].append({"name": "reqwest", "kind": "dev"})
                self.assertEqual(AUDIT.audit(self.root, self.metadata), [])
                pkg["dependencies"].append({"name": "reqwest", "kind": None})
                errors = AUDIT.audit(self.root, self.metadata)
                self.assertTrue(
                    any(
                        f"workspace crate '{name}' must not have a normal dependency on 'reqwest'" in e
                        for e in errors
                    ),
                    errors,
                )
                pkg["dependencies"].pop()

    def test_shaving_zone_files_are_reported_informational_without_failing(self) -> None:
        write(self.root / "src" / "watch_a.rs", "// line\n" * 700)
        write(self.root / "crates" / "azuifer-blob" / "src" / "watch_b.rs", "// line\n" * 799)
        write(self.root / "src" / "small.rs", "// line\n" * 699)
        self.assertEqual(
            AUDIT.find_shaving_zone_files(self.root),
            [("crates/azuifer-blob/src/watch_b.rs", 799), ("src/watch_a.rs", 700)],
        )
        metadata_file = self.root / "meta.json"
        metadata_file.write_text(json.dumps(self.metadata), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = AUDIT.main(["--root", str(self.root), "--metadata", str(metadata_file)])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("shaving-zone watch (700..799 lines, 2 file(s))", text)
        self.assertIn("crates/azuifer-blob/src/watch_b.rs (799)", text)
        self.assertIn("src/watch_a.rs (700)", text)
        self.assertNotIn("src/small.rs", text)

    def test_missing_workspace_lint_inheritance_fails(self) -> None:
        write(
            self.root / "crates" / "azuifer-files" / "Cargo.toml",
            '[package]\nname = "azuifer-files"\n',
        )
        errors = AUDIT.audit(self.root, self.metadata)
        self.assertTrue(
            any("crates/azuifer-files/Cargo.toml (azuifer-files): must declare [lints] workspace = true" in e for e in errors),
            errors,
        )

        write(
            self.root / "Cargo.toml",
            '[package]\nname = "azuifer"\n[lints]\nworkspace = true\n',
        )
        errors = AUDIT.audit(self.root, self.metadata)
        self.assertTrue(any('unsafe_code = "forbid"' in e for e in errors), errors)

    def test_source_file_at_or_above_800_lines_fails(self) -> None:
        write(self.root / "src" / "large.rs", "// line\n" * 800)
        write(
            self.root / "crates" / "azuifer-queue" / "src" / "edge.rs",
            "// line\n" * 799,
        )
        errors = AUDIT.audit(self.root, self.metadata)
        self.assertEqual(
            errors,
            ["src/large.rs: 800 lines (must be < 800)"],
        )


if __name__ == "__main__":
    unittest.main()
