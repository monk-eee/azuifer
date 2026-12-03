# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Enforce the ADR-0076 six-crate workspace DAG, lint inheritance, and file length cap.

Checks, all offline and deterministic:

* the Cargo workspace contains exactly the six expected crates:
  ``azuifer-core``, ``azuifer-blob``, ``azuifer-files``, ``azuifer-queue``,
  ``azuifer-table``, and ``azuifer``;
* ``azuifer-core`` depends on no workspace crate, and each service crate depends
  only on ``azuifer-core`` among workspace crates (no cross-service edges across
  normal, dev, or build dependencies);
* no service crate has a normal (non-dev) dependency on ``tokio`` (ADR-0078 Phase 1);
* no workspace crate has a normal (non-dev) dependency on ``reqwest`` (ADR-0078 Phase 3);
* root ``Cargo.toml`` sets ``[workspace.lints.rust] unsafe_code = "forbid"`` and
  every workspace crate manifest sets ``[lints] workspace = true``;
* every ``.rs`` file under ``src/`` and ``crates/*/src/`` has fewer than 800 lines
  (files in the 700..799 shaving-zone band are surfaced as an informational watch).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CRATES = frozenset(
    {
        "azuifer-core",
        "azuifer-blob",
        "azuifer-files",
        "azuifer-queue",
        "azuifer-table",
        "azuifer",
    }
)
SERVICE_CRATES = frozenset(
    {
        "azuifer-blob",
        "azuifer-files",
        "azuifer-queue",
        "azuifer-table",
    }
)
MAX_SOURCE_LINES = 800
SHAVING_ZONE_MIN_LINES = 700


def load_metadata(root: Path, metadata_path: Path | None = None) -> dict:
    if metadata_path is not None:
        return json.loads(metadata_path.read_text(encoding="utf-8"))
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"cargo metadata failed (exit {result.returncode}): {detail}")
    return json.loads(result.stdout)


def check_workspace_dag(metadata: dict) -> list[str]:
    errors: list[str] = []
    packages = metadata.get("packages")
    if not isinstance(packages, list):
        return ["cargo metadata output is missing a 'packages' list"]

    by_name: dict[str, dict] = {}
    for pkg in packages:
        name = pkg.get("name")
        if not isinstance(name, str):
            errors.append("workspace package is missing a string 'name'")
            continue
        if name in by_name:
            errors.append(f"duplicate workspace package '{name}'")
        by_name[name] = pkg

    actual = set(by_name)
    missing = sorted(EXPECTED_CRATES - actual)
    unexpected = sorted(actual - EXPECTED_CRATES)
    if missing:
        errors.append(f"missing expected workspace crate(s): {', '.join(missing)}")
    if unexpected:
        errors.append(f"unexpected workspace crate(s): {', '.join(unexpected)}")

    workspace_names = actual | EXPECTED_CRATES
    for name in sorted(by_name):
        pkg = by_name[name]
        deps = pkg.get("dependencies", [])
        ws_deps: list[tuple[str, str]] = []
        for dep in deps:
            dep_name = dep.get("name")
            if not isinstance(dep_name, str):
                continue
            if dep.get("path") is not None or dep_name in workspace_names:
                kind = dep.get("kind") or "normal"
                ws_deps.append((dep_name, kind))

        # ADR-0078 Phase 3: production HTTP uses Oxidizer fetch; reqwest is dev-only.
        if any(dep.get("name") == "reqwest" and not dep.get("kind") for dep in deps):
            errors.append(
                f"workspace crate '{name}' must not have a normal dependency on 'reqwest' (ADR-0078 Phase 3; dev-dependencies only)"
            )

        if name == "azuifer-core":
            for dep_name, kind in sorted(set(ws_deps)):
                errors.append(
                    f"azuifer-core must not depend on workspace crate '{dep_name}' ({kind} dependency)"
                )
        elif name in SERVICE_CRATES:
            # ADR-0078 Phase 1: services run on the runtime seam in azuifer-core, not on Tokio.
            if any(dep.get("name") == "tokio" and not dep.get("kind") for dep in deps):
                errors.append(
                    f"service crate '{name}' must not have a normal dependency on 'tokio' (ADR-0078)"
                )
            for dep_name, kind in sorted(set(ws_deps)):
                if dep_name != "azuifer-core":
                    errors.append(
                        f"service crate '{name}' must not depend on workspace crate '{dep_name}' ({kind} dependency)"
                    )
        elif name == "azuifer":
            for dep_name, kind in sorted(set(ws_deps)):
                if dep_name not in EXPECTED_CRATES - {"azuifer"}:
                    errors.append(
                        f"root crate 'azuifer' has unexpected workspace dependency '{dep_name}' ({kind} dependency)"
                    )

    return errors


def check_workspace_lints(root: Path, metadata: dict) -> list[str]:
    errors: list[str] = []
    root_manifest_path = root / "Cargo.toml"
    if not root_manifest_path.is_file():
        return ["Cargo.toml is missing at repository root"]

    try:
        root_manifest = tomllib.loads(root_manifest_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        return [f"Cargo.toml: unreadable manifest ({error})"]

    unsafe_lint = (
        root_manifest.get("workspace", {})
        .get("lints", {})
        .get("rust", {})
        .get("unsafe_code")
    )
    if unsafe_lint != "forbid":
        errors.append(
            "Cargo.toml: [workspace.lints.rust] must set unsafe_code = \"forbid\""
        )

    for pkg in metadata.get("packages", []):
        name = pkg.get("name", "<unknown>")
        manifest_raw = pkg.get("manifest_path")
        if not isinstance(manifest_raw, str):
            errors.append(f"{name}: missing manifest_path in cargo metadata")
            continue
        manifest_path = Path(manifest_raw)
        if not manifest_path.is_absolute():
            manifest_path = root / manifest_path
        try:
            label = manifest_path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            label = manifest_path.as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            errors.append(f"{label}: unreadable manifest ({error})")
            continue
        if manifest.get("lints", {}).get("workspace") is not True:
            errors.append(
                f"{label} ({name}): must declare [lints] workspace = true"
            )

    return errors


def _source_files(root: Path) -> list[tuple[str, int]]:
    entries: list[tuple[str, int]] = []
    roots = [root / "src"]
    crates_dir = root / "crates"
    if crates_dir.is_dir():
        for entry in sorted(crates_dir.iterdir()):
            src = entry / "src"
            if src.is_dir():
                roots.append(src)

    for src_root in roots:
        if not src_root.is_dir():
            continue
        for path in sorted(src_root.rglob("*.rs")):
            lines = len(path.read_text(encoding="utf-8").splitlines())
            entries.append((path.relative_to(root).as_posix(), lines))
    return entries


def check_source_line_caps(root: Path) -> list[str]:
    return [
        f"{label}: {lines} lines (must be < {MAX_SOURCE_LINES})"
        for label, lines in _source_files(root)
        if lines >= MAX_SOURCE_LINES
    ]


def find_shaving_zone_files(root: Path) -> list[tuple[str, int]]:
    return sorted(
        (
            (label, lines)
            for label, lines in _source_files(root)
            if SHAVING_ZONE_MIN_LINES <= lines < MAX_SOURCE_LINES
        ),
        key=lambda item: (-item[1], item[0]),
    )


def audit(root: Path, metadata: dict | None = None) -> list[str]:
    if metadata is None:
        metadata = load_metadata(root)
    return (
        check_workspace_dag(metadata)
        + check_workspace_lints(root, metadata)
        + check_source_line_caps(root)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="repository root to audit",
    )
    parser.add_argument(
        "--metadata",
        type=Path,
        default=None,
        help="optional pre-captured cargo metadata JSON file",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        metadata = load_metadata(root, args.metadata)
        errors = audit(root, metadata)
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        print(f"{len(errors)} workspace DAG/hygiene problem(s)", file=sys.stderr)
        return 1
    print(
        f"workspace ok: {len(EXPECTED_CRATES)} crates verified, strict DAG, "
        f"workspace lints inherited, all sources < {MAX_SOURCE_LINES} lines"
    )
    shaving_zone = find_shaving_zone_files(root)
    if shaving_zone:
        preview = ", ".join(f"{label} ({lines})" for label, lines in shaving_zone)
        print(
            f"shaving-zone watch ({SHAVING_ZONE_MIN_LINES}..{MAX_SOURCE_LINES - 1} lines, "
            f"{len(shaving_zone)} file(s)): {preview}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
