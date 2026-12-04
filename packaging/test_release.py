import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import release
else:
    import release


def fake_archives(directory, value):
    for target in release.TARGETS:
        (directory / release.archive_name(value, target)).write_bytes(target.encode("ascii"))


class ReleaseTests(unittest.TestCase):
    def test_release_tag_must_match_the_manifest(self):
        self.assertEqual(release.version(f"v{release.version()}"), release.version())
        with self.assertRaisesRegex(ValueError, "does not match"):
            release.version("v999.0.0")

    def test_workspace_and_internal_dependency_versions_must_match_the_package(self):
        manifest = (release.ROOT / "Cargo.toml").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Cargo.toml"
            path.write_text(manifest, encoding="utf-8")
            self.assertEqual(release.version(manifest_path=path), release.version())
            value = release.version()
            for needle, message in (
                (f'[workspace.package]\nversion = "{value}"', r"\[workspace.package\] version"),
                (f'azuifer-table = {{ version = "{value}"', r"azuifer-table version"),
            ):
                path.write_text(manifest.replace(needle, needle.replace(value, "9.9.9")), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, message):
                    release.version(manifest_path=path)

    def test_every_library_crate_packages_the_root_license_texts(self):
        for crate in release.INTERNAL_CRATES:
            for name in ("LICENSE-MIT", "LICENSE-APACHE"):
                self.assertEqual(
                    (release.ROOT / "crates" / crate / name).read_bytes(),
                    (release.ROOT / name).read_bytes(),
                    f"crates/{crate}/{name} differs from the root copy",
                )

    def test_ghcr_image_normalizes_case_and_rejects_invalid_repositories(self):
        self.assertEqual(release.ghcr_image("monk-eee/azuifer"), "ghcr.io/monk-eee/azuifer")
        self.assertEqual(release.ghcr_image("Monk-Eee/Azuifer"), "ghcr.io/monk-eee/azuifer")
        self.assertEqual(release.ghcr_image("Org_1/my.repo-2"), "ghcr.io/org_1/my.repo-2")
        for bad in (
            "",
            "azuifer",
            "monk-eee/azuifer:0.1.0",
            "monk-eee/azuifer@sha256:" + "a" * 64,
            "monk-eee/azuifer/extra",
            "monk-eee/..azuifer",
            "-monk/azuifer",
            "monk-eee/azuifer-",
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "GHCR image"):
                release.ghcr_image(bad)

    def test_index_digest_requires_an_oci_index_descriptor_with_sha256(self):
        valid_digest = "sha256:" + "0123456789abcdef" * 4
        with tempfile.TemporaryDirectory() as folder:
            metadata = Path(folder) / "metadata.json"
            metadata.write_text(
                json.dumps({
                    "containerimage.descriptor": {
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "digest": valid_digest,
                        "size": 1234,
                    },
                    "image.name": "ghcr.io/monk-eee/azuifer",
                }),
                encoding="utf-8",
            )
            self.assertEqual(release.index_digest(metadata), valid_digest)

            for payload, pattern in (
                ("[]", "JSON object"),
                (json.dumps({}), "containerimage.descriptor"),
                (
                    json.dumps({
                        "containerimage.descriptor": {
                            "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "digest": valid_digest,
                        }
                    }),
                    "mediaType",
                ),
                (
                    json.dumps({
                        "containerimage.descriptor": {
                            "mediaType": "application/vnd.oci.image.index.v1+json",
                            "digest": "sha256:not-a-full-digest",
                        }
                    }),
                    "sha256 image digest",
                ),
            ):
                with self.subTest(pattern=pattern):
                    metadata.write_text(payload, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, pattern):
                        release.index_digest(metadata)

    def test_archives_preserve_the_binary_name_and_unix_execute_bit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            binary = root / "test-executable"
            binary.write_bytes(b"fixture")
            tar_path = release.make_archive(binary, "aarch64-unknown-linux-gnu", release.version(), root)
            zip_path = release.make_archive(binary, "x86_64-pc-windows-msvc", release.version(), root)
            with tarfile.open(tar_path) as archive:
                self.assertEqual(set(archive.getnames()), {"azuifer", "LICENSE-APACHE", "LICENSE-MIT"})
                self.assertEqual(archive.getmember("azuifer").mode, 0o755)
                self.assertEqual(archive.extractfile("azuifer").read(), b"fixture")
            with zipfile.ZipFile(zip_path) as archive:
                self.assertEqual(set(archive.namelist()), {"azuifer.exe", "LICENSE-APACHE", "LICENSE-MIT"})
                self.assertEqual(archive.read("azuifer.exe"), b"fixture")

    def test_incomplete_releases_cannot_emit_a_checksum_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            value = release.version()
            fake_archives(root, value)
            with self.assertRaisesRegex(ValueError, "missing"):
                release.write_checksums(value, root)
            self.assertFalse((root / "SHA256SUMS").exists())

    def test_only_a_complete_cargo_spdx_inventory_can_be_checksummed(self):
        value = release.version()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            dist = root / "dist"
            dist.mkdir()
            fake_archives(dist, value)
            (root / "Cargo.lock").write_text(
                'version = 4\n'
                '[[package]]\nname = "serde"\nversion = "1.0.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                '[[package]]\nname = "serde"\nversion = "1.0.2"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
                encoding="utf-8",
            )
            sbom = dist / f"azuifer-{value}-cargo.spdx.json"
            checksums = dist / "SHA256SUMS"

            def write_sbom(*versions):
                sbom.write_text(json.dumps({
                    "spdxVersion": "SPDX-2.3",
                    "SPDXID": "SPDXRef-DOCUMENT",
                    "packages": [{
                        "name": "serde",
                        "versionInfo": version,
                        "externalRefs": [{
                            "referenceType": "purl",
                            "referenceLocator": f"pkg:cargo/serde@{version}",
                        }],
                    } for version in versions],
                }), encoding="utf-8")

            with patch.object(release, "ROOT", root):
                sbom.write_text("{}", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "SPDX"):
                    release.write_checksums(value, dist)
                self.assertFalse(checksums.exists())

                write_sbom("1.0.1")
                with self.assertRaisesRegex(ValueError, r"missing.*serde@1\.0\.2"):
                    release.write_checksums(value, dist)
                self.assertFalse(checksums.exists())

                write_sbom("1.0.1", "1.0.2")
                release.write_checksums(value, dist)

            lines = checksums.read_text(encoding="ascii").splitlines()
            self.assertEqual(len(lines), len(release.TARGETS) + 1)
            self.assertIn(f"{hashlib.sha256(sbom.read_bytes()).hexdigest()}  {sbom.name}", lines)

    def test_archives_are_byte_for_byte_reproducible(self):
        value = release.version()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            binary = root / "azuifer-bin"
            binary.write_bytes(b"reproducible-binary")
            for target in ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"):
                first = release.make_archive(binary, target, value, root / "a")
                second = release.make_archive(binary, target, value, root / "b")
                self.assertEqual(
                    hashlib.sha256(first.read_bytes()).hexdigest(),
                    hashlib.sha256(second.read_bytes()).hexdigest(),
                    f"archive for {target} was not deterministic",
                )

    def test_archive_cli_verifies_the_binary_version(self):
        value = release.version()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            binary = root / "fake-azuifer"
            binary.write_bytes(b"fake")
            script = release.ROOT / "packaging" / "release.py"

            with (
                patch.object(subprocess, "check_output", return_value=f"azuifer {value}\n"),
                patch.object(
                    sys,
                    "argv",
                    [
                        str(script),
                        "archive",
                        "--target",
                        "x86_64-unknown-linux-gnu",
                        "--binary",
                        str(binary),
                        "--output",
                        str(root / "out-ok"),
                    ],
                ),
                contextlib.redirect_stdout(io.StringIO()) as stdout,
            ):
                release.main()
            self.assertIn(release.archive_name(value, "x86_64-unknown-linux-gnu"), stdout.getvalue())
            self.assertTrue((root / "out-ok" / release.archive_name(value, "x86_64-unknown-linux-gnu")).is_file())

            with (
                patch.object(subprocess, "check_output", return_value="azuifer 9.9.9\n"),
                patch.object(
                    sys,
                    "argv",
                    [
                        str(script),
                        "archive",
                        "--target",
                        "x86_64-unknown-linux-gnu",
                        "--binary",
                        str(binary),
                        "--output",
                        str(root / "out-bad"),
                    ],
                ),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
                self.assertRaises(SystemExit) as exited,
            ):
                release.main()
            self.assertEqual(exited.exception.code, 1)
            self.assertIn(f"azuifer {value}", stderr.getvalue())
            self.assertFalse((root / "out-bad").exists())

    def test_release_workflow_targets_and_non_linux_build_steps_stay_aligned(self):
        workflow = (release.ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        targets = tuple(re.findall(r"^\s*target:\s*(\S+)\s*$", workflow, re.M))
        self.assertEqual(targets, release.TARGETS)
        # Keep cargo test and cargo build in separate steps so Windows PowerShell cannot
        # swallow a failing cargo test exit code and still package a release archive.
        self.assertNotRegex(
            workflow,
            r"cargo test[^\n]*\n\s+cargo build",
        )


if __name__ == "__main__":
    unittest.main()
