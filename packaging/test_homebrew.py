import contextlib
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import homebrew, release
else:
    import homebrew
    import release


BINSTALL_VAR = re.compile(r"\{\s*([a-z0-9-]+)\s*\}")


def expand_binstall_template(template, values):
    def replace(match):
        key = match.group(1)
        if key not in values:
            raise KeyError(f"unsupported binstall template variable: {key!r}")
        return values[key]

    return BINSTALL_VAR.sub(replace, template)


def resolve_binstall_for_target(binstall_meta, target):
    resolved = {
        key: value
        for key, value in binstall_meta.items()
        if key != "overrides"
    }
    overrides = binstall_meta.get("overrides", {})
    if target in overrides:
        resolved.update(overrides[target])
    return resolved


def write_full_release_bundle(root, release_version):
    dist = root / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    binary = root / "azuifer-fixture"
    binary.write_bytes(b"azuifer-binary-fixture")
    for target in release.TARGETS:
        release.make_archive(binary, target, release_version, dist)

    (root / "Cargo.lock").write_text(
        'version = 4\n'
        '[[package]]\nname = "serde"\nversion = "1.0.1"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        encoding="utf-8",
    )
    sbom = dist / f"azuifer-{release_version}-cargo.spdx.json"
    sbom.write_text(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "SPDXID": "SPDXRef-DOCUMENT",
                "packages": [
                    {
                        "name": "serde",
                        "versionInfo": "1.0.1",
                        "externalRefs": [
                            {
                                "referenceType": "purl",
                                "referenceLocator": "pkg:cargo/serde@1.0.1",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with patch.object(release, "ROOT", root):
        release.write_checksums(release_version, dist)
    return dist


class BinstallMetadataTests(unittest.TestCase):
    def test_binstall_templates_match_release_archives_for_every_target(self):
        with (release.ROOT / "Cargo.toml").open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
        package = manifest["package"]

        binstall = package["metadata"]["binstall"]
        release_version = release.version()
        repo = package["repository"].rstrip("/")
        name = package["name"]

        overrides = binstall.get("overrides", {})
        self.assertTrue(
            set(overrides).issubset(set(release.TARGETS)),
            f"unexpected binstall override target(s): {sorted(set(overrides) - set(release.TARGETS))}",
        )

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            binary = root / "azuifer-bin"
            binary.write_bytes(b"binstall-fixture")

            for target in release.TARGETS:
                with self.subTest(target=target):
                    windows = target.endswith("-windows-msvc")
                    effective = resolve_binstall_for_target(binstall, target)
                    expected_fmt = "zip" if windows else "tgz"
                    self.assertEqual(effective["pkg-fmt"], expected_fmt)

                    variables = {
                        "repo": repo,
                        "version": release_version,
                        "name": name,
                        "bin": name,
                        "target": target,
                        "binary-ext": ".exe" if windows else "",
                    }
                    pkg_url = expand_binstall_template(effective["pkg-url"], variables)
                    bin_dir = expand_binstall_template(effective["bin-dir"], variables)

                    expected_asset = release.archive_name(release_version, target)
                    expected_url = (
                        f"{repo}/releases/download/v{release_version}/{expected_asset}"
                    )
                    self.assertEqual(pkg_url, expected_url)

                    archive_path = release.make_archive(
                        binary, target, release_version, root / "out"
                    )
                    self.assertEqual(archive_path.name, expected_asset)
                    if windows:
                        with zipfile.ZipFile(archive_path) as archive:
                            self.assertIn(bin_dir, archive.namelist())
                            self.assertEqual(bin_dir, "azuifer.exe")
                    else:
                        with tarfile.open(archive_path) as archive:
                            self.assertIn(bin_dir, archive.getnames())
                            self.assertEqual(bin_dir, "azuifer")


class HomebrewFormulaTests(unittest.TestCase):
    def test_generates_deterministic_formula_from_real_release_archives(self):
        value = release.version()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            dist = write_full_release_bundle(root, value)
            checksums_path = dist / "SHA256SUMS"
            checksums = homebrew.parse_checksums(checksums_path)

            first = homebrew.render_formula(f"v{value}", checksums, "monk-eee/azuifer")
            second = homebrew.render_formula(value, checksums, "monk-eee/azuifer")
            self.assertEqual(first, second)

            self.assertIn("class Azuifer < Formula\n", first)
            self.assertIn('desc "Local Azure Storage data-plane emulator"\n', first)
            self.assertIn('homepage "https://github.com/monk-eee/azuifer"\n', first)
            self.assertNotIn('version "', first)
            self.assertIn('license any_of: ["MIT", "Apache-2.0"]\n', first)
            self.assertIn('bin.install "azuifer"\n', first)
            self.assertIn(
                'assert_match "azuifer #{version}", shell_output("#{bin}/azuifer --version")\n',
                first,
            )

            for _, _, target in homebrew.HOMEBREW_TARGETS:
                asset = release.archive_name(value, target)
                digest = hashlib.sha256((dist / asset).read_bytes()).hexdigest()
                expected_url = (
                    f"https://github.com/monk-eee/azuifer/releases/download/v{value}/{asset}"
                )
                self.assertIn(f'url "{expected_url}"', first)
                self.assertIn(f'sha256 "{digest}"', first)

            # Windows archives must never appear in a Homebrew formula.
            self.assertNotIn("windows-msvc", first)
            self.assertNotIn(".zip", first)

            # Basic Ruby block balance check (runs on all platforms even without Ruby installed).
            openers = len(re.findall(r"^\s*(?:class\b|def\b|.*\bdo$)", first, re.M))
            closers = len(re.findall(r"^\s*end$", first, re.M))
            self.assertEqual(openers, closers)

            ruby = shutil.which("ruby")
            if ruby is not None:
                formula_path = root / "azuifer.rb"
                formula_path.write_text(first, encoding="utf-8", newline="\n")
                checked = subprocess.run(
                    [ruby, "-c", str(formula_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_cli_writes_output_file_and_defaults_version_from_cargo_toml(self):
        value = release.version()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            dist = write_full_release_bundle(root, value)
            checksums_path = dist / "SHA256SUMS"
            output_path = root / "out" / "azuifer.rb"

            homebrew.main(
                [
                    "--checksums",
                    str(checksums_path),
                    "--repo",
                    "monk-eee/azuifer",
                    "--output",
                    str(output_path),
                ]
            )
            written = output_path.read_text(encoding="utf-8")
            self.assertNotIn('version "', written)
            self.assertIn(f"releases/download/v{value}/azuifer-{value}-", written)
            self.assertNotIn("\r\n", output_path.read_bytes().decode("utf-8"))

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                homebrew.main(
                    [
                        "--version",
                        f"v{value}",
                        "--checksums",
                        str(checksums_path),
                        "--repo",
                        "monk-eee/azuifer",
                    ]
                )
            self.assertEqual(stdout.getvalue(), written)

            script = release.ROOT / "packaging" / "homebrew.py"
            direct = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--version",
                    f"v{value}",
                    "--checksums",
                    str(checksums_path),
                    "--repo",
                    "monk-eee/azuifer",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(direct.returncode, 0, direct.stderr)
            self.assertEqual(direct.stdout, written)

    def test_missing_or_malformed_checksums_fail_hard(self):
        value = release.version()
        valid_hex = "a" * 64
        complete = {
            release.archive_name(value, target): valid_hex
            for _, _, target in homebrew.HOMEBREW_TARGETS
        }

        for _, _, target in homebrew.HOMEBREW_TARGETS:
            partial = dict(complete)
            asset = release.archive_name(value, target)
            del partial[asset]
            with self.subTest(missing=asset), self.assertRaisesRegex(
                ValueError, re.escape(asset)
            ):
                homebrew.render_formula(value, partial)

        for bad_digest in ("", "abc123", "A" * 64, "g" * 64, "a" * 63, "a" * 65):
            broken = dict(complete)
            broken[release.archive_name(value, "aarch64-apple-darwin")] = bad_digest
            with self.subTest(bad_digest=bad_digest), self.assertRaisesRegex(
                ValueError, "invalid SHA-256"
            ):
                homebrew.render_formula(value, broken)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for label, content, pattern in (
                ("empty", "\n\n", "empty"),
                ("bad-hex", f"{'Z' * 64}  azuifer-{value}-aarch64-apple-darwin.tar.gz\n", "malformed"),
                ("single-space", f"{valid_hex} azuifer-{value}-aarch64-apple-darwin.tar.gz\n", "malformed"),
                ("triple-space", f"{valid_hex}   azuifer-{value}-aarch64-apple-darwin.tar.gz\n", "malformed"),
                (
                    "duplicate",
                    f"{valid_hex}  azuifer-{value}-aarch64-apple-darwin.tar.gz\n"
                    f"{'b' * 64}  azuifer-{value}-aarch64-apple-darwin.tar.gz\n",
                    "duplicate",
                ),
            ):
                path = root / f"{label}.sums"
                path.write_text(content, encoding="utf-8")
                with self.subTest(label=label), self.assertRaisesRegex(ValueError, pattern):
                    homebrew.parse_checksums(path)

    def test_invalid_version_and_repo_fail_hard(self):
        for bad_version in ("", "vv0.1.0", "0.1", "latest", "0.1.0; rm -rf /"):
            with self.subTest(bad_version=bad_version), self.assertRaisesRegex(
                ValueError, "unsupported release version"
            ):
                homebrew.parse_version(bad_version)

        for bad_repo in (
            "",
            "azuifer",
            "https://github.com/monk-eee/azuifer",
            "monk-eee/azuifer/extra",
            "monk-eee/..azuifer",
            "-monk/azuifer",
            "monk-eee/azuifer-",
            'monk-eee/azuifer"#{exit}',
        ):
            with self.subTest(bad_repo=bad_repo), self.assertRaisesRegex(
                ValueError, "invalid GitHub repository"
            ):
                homebrew.validate_repo(bad_repo)

    def test_cli_exits_nonzero_when_required_checksum_is_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sums = root / "SHA256SUMS"
            sums.write_text(
                f"{'a' * 64}  azuifer-0.1.0-aarch64-apple-darwin.tar.gz\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as exited:
                homebrew.main(["--version", "v0.1.0", "--checksums", str(sums)])
            self.assertEqual(exited.exception.code, 1)
            self.assertIn("missing required Homebrew checksums", stderr.getvalue())

    def test_release_workflow_generates_homebrew_formula_after_checksums(self):
        workflow = (release.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        checksums_pos = workflow.find("python3 packaging/release.py checksums --directory dist")
        homebrew_pos = workflow.find("python3 packaging/homebrew.py")
        self.assertGreater(checksums_pos, -1)
        self.assertGreater(homebrew_pos, checksums_pos)
        self.assertIn("--checksums dist/SHA256SUMS", workflow)
        self.assertIn("--output dist/azuifer.rb", workflow)


if __name__ == "__main__":
    unittest.main()
