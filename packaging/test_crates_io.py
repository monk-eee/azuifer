import io
import json
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import crates_io, release
else:
    import crates_io
    import release


def member(name, *dependencies):
    return {
        "id": name,
        "name": name,
        "dependencies": [{"name": dep, "req": req, "kind": kind} for dep, req, kind in dependencies],
    }


def metadata(*packages):
    return {"packages": list(packages), "workspace_members": [package["id"] for package in packages]}


def workspace(**overrides):
    packages = {
        "azuifer-core": member("azuifer-core", ("serde", "^1", None)),
        "azuifer": member("azuifer", *[(name, "^0.4.0", None) for name in crates_io.WAVES[1]]),
    }
    for name in crates_io.WAVES[1]:
        packages[name] = member(name, ("azuifer-core", "^0.4.0", None), ("azuifer-core", "*", "dev"))
    packages.update(overrides)
    return metadata(*packages.values())


def write_crate(path, name, version, files, padding=0):
    with tarfile.open(path, "w:gz") as archive:
        for file in files:
            data = b"x" * (padding if file == "Cargo.toml" else 1)
            info = tarfile.TarInfo(f"{name}-{version}/{file}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


class WaveTests(unittest.TestCase):
    def test_waves_follow_the_workspace_dependency_graph(self):
        crates_io.check_waves(workspace())
        with self.assertRaisesRegex(ValueError, "later wave"):
            crates_io.check_waves(workspace(**{"azuifer-core": member("azuifer-core", ("azuifer-blob", "^0.4.0", None))}))
        with self.assertRaisesRegex(ValueError, "without a version requirement"):
            crates_io.check_waves(workspace(**{"azuifer-queue": member("azuifer-queue", ("azuifer-core", "*", None))}))
        with self.assertRaisesRegex(ValueError, "do not match"):
            crates_io.check_waves(workspace(**{"azuifer-extra": member("azuifer-extra")}))

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not on PATH")
    def test_waves_match_the_real_workspace(self):
        output = subprocess.check_output(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=release.ROOT
        )
        crates_io.check_waves(json.loads(output))


class ArchiveTests(unittest.TestCase):
    def test_archives_need_the_readme_licenses_and_must_fit_the_upload_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "azuifer-core-0.4.0.crate"
            write_crate(path, "azuifer-core", "0.4.0", crates_io.REQUIRED_FILES)
            self.assertEqual(crates_io.check_archive(path, "azuifer-core", "0.4.0"), path.stat().st_size)

            write_crate(path, "azuifer-core", "0.4.0", ("Cargo.toml", "README.md", "LICENSE-MIT"))
            with self.assertRaisesRegex(ValueError, "missing LICENSE-APACHE"):
                crates_io.check_archive(path, "azuifer-core", "0.4.0")

            write_crate(path, "azuifer-core", "0.4.0", crates_io.REQUIRED_FILES)
            with patch.object(crates_io, "MAX_CRATE_BYTES", path.stat().st_size):
                with self.assertRaisesRegex(ValueError, "crates.io accepts less than"):
                    crates_io.check_archive(path, "azuifer-core", "0.4.0")


class IndexTests(unittest.TestCase):
    def test_sparse_index_paths_follow_the_registry_layout(self):
        self.assertEqual(crates_io.index_url("a"), "https://index.crates.io/1/a")
        self.assertEqual(crates_io.index_url("ab"), "https://index.crates.io/2/ab")
        self.assertEqual(crates_io.index_url("abc"), "https://index.crates.io/3/a/abc")
        self.assertEqual(crates_io.index_url("Azuifer-Core"), "https://index.crates.io/az/ui/azuifer-core")

    def test_waiting_gives_up_after_the_last_attempt(self):
        sleeps = []
        with self.assertRaises(TimeoutError):
            crates_io.wait_until_indexed("azuifer", "0.4.0", fetch=lambda _: "", attempts=3, sleep=sleeps.append)
        self.assertEqual(len(sleeps), 2)


class PublishTests(unittest.TestCase):
    def run_publish(self, indexed, dry_run):
        commands, waited = [], []

        def fetch(name):
            return json.dumps({"name": name, "vers": "0.4.0"}) if name in indexed else ""

        crates_io.publish(
            "0.4.0",
            dry_run,
            run=lambda command, check: commands.append(command[3]),
            fetch=fetch,
            wait=lambda name, version, fetch: waited.append(name),
            log=lambda _: None,
        )
        return commands, waited

    def test_publish_uploads_in_wave_order_and_skips_versions_already_on_crates_io(self):
        commands, waited = self.run_publish({"azuifer-core", "azuifer-queue"}, dry_run=False)
        self.assertEqual(commands, ["azuifer-blob", "azuifer-files", "azuifer-table", "azuifer"])
        self.assertEqual(waited, commands)

    def test_dry_run_checks_only_the_first_wave_and_never_waits_for_the_index(self):
        commands, waited = self.run_publish(set(), dry_run=True)
        self.assertEqual(commands, ["azuifer-core"])
        self.assertEqual(waited, [])

    def test_a_live_publish_requires_a_registry_token(self):
        with patch.dict("os.environ", {}, clear=True), patch.object(crates_io, "publish") as publish:
            with patch("sys.stderr", io.StringIO()) as stderr:
                self.assertEqual(crates_io.main(["publish"]), 1)
        publish.assert_not_called()
        self.assertIn("CARGO_REGISTRY_TOKEN is not set", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
