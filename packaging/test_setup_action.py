import importlib.util
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

if __package__:
    from . import release
else:
    import release

ACTION_DIR = release.ROOT / ".github" / "actions" / "setup"
spec = importlib.util.spec_from_file_location("setup_azuifer", ACTION_DIR / "setup_azuifer.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)

HOST_TARGET = None
try:
    HOST_TARGET = setup.detect_target()
except setup.SetupError:
    pass


def write_release(directory, version, target, binary_bytes=b"binary"):
    """Lay out a release the way the release workflow does, using the real packager."""
    binary = directory / "built"
    binary.write_bytes(binary_bytes)
    archive = release.make_archive(binary, target, version, directory)
    digest = setup.file_digest(archive)
    (directory / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    return archive


def serve_from(directory, calls=None):
    def fetch(url, destination):
        if calls is not None:
            calls.append(url)
        name = url.rsplit("/", 1)[1]
        Path(destination).write_bytes((directory / name).read_bytes())

    return fetch


class TargetTests(unittest.TestCase):
    def test_every_platform_the_release_builds_is_detected(self):
        expected = {
            ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
            ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
            ("Linux", "arm64"): "aarch64-unknown-linux-gnu",
            ("Darwin", "x86_64"): "x86_64-apple-darwin",
            ("Darwin", "arm64"): "aarch64-apple-darwin",
            ("Windows", "AMD64"): "x86_64-pc-windows-msvc",
            ("Windows", "ARM64"): "aarch64-pc-windows-msvc",
        }
        for (system, machine), target in expected.items():
            with self.subTest(system=system, machine=machine):
                self.assertEqual(setup.detect_target(system, machine), target)
                self.assertIn(target, release.TARGETS)
        self.assertEqual(
            {setup.detect_target(*pair) for pair in expected}, set(release.TARGETS)
        )

    def test_unsupported_platforms_are_refused(self):
        for system, machine in (("FreeBSD", "x86_64"), ("Linux", "riscv64"), ("Linux", "i686")):
            with self.subTest(system=system, machine=machine), self.assertRaisesRegex(
                setup.SetupError, "no Azuifer release"
            ):
                setup.detect_target(system, machine)


class NamingTests(unittest.TestCase):
    def test_asset_names_match_the_release_packager(self):
        for target in release.TARGETS:
            with self.subTest(target=target):
                self.assertEqual(setup.archive_name("0.1.0", target), release.archive_name("0.1.0", target))

    def test_asset_url_points_at_the_tagged_release(self):
        self.assertEqual(
            setup.asset_url("monk-eee/azuifer", "v0.1.0", "azuifer-0.1.0-x86_64-apple-darwin.tar.gz"),
            "https://github.com/monk-eee/azuifer/releases/download/v0.1.0/"
            "azuifer-0.1.0-x86_64-apple-darwin.tar.gz",
        )

    def test_the_checksum_file_is_the_one_the_release_writes(self):
        workflow = (release.ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertEqual(setup.CHECKSUMS_ASSET, "SHA256SUMS")
        self.assertIn("SHA256SUMS", workflow)

    def test_versions_are_normalized_and_validated(self):
        self.assertEqual(setup.release_tag("v0.1.0"), ("v0.1.0", "0.1.0"))
        self.assertEqual(setup.release_tag(" 1.2.3 "), ("v1.2.3", "1.2.3"))
        self.assertEqual(setup.release_tag("v1.0.0-rc.1"), ("v1.0.0-rc.1", "1.0.0-rc.1"))
        for bad in ("latest", "", "1.0", "v1.0.0/../x", "v1.0.0; rm -rf /", "v01.0.0", "../v1.0.0"):
            with self.subTest(bad=bad), self.assertRaisesRegex(setup.SetupError, "version must be"):
                setup.release_tag(bad)

    def test_repository_must_be_owner_and_name(self):
        self.assertEqual(setup.check_repository("monk-eee/azuifer"), "monk-eee/azuifer")
        for bad in ("azuifer", "a/b/c", "a/..", "../b", "a/b c", "https://github.com/a/b", ""):
            with self.subTest(bad=bad), self.assertRaisesRegex(setup.SetupError, "owner/name"):
                setup.check_repository(bad)


class ChecksumTests(unittest.TestCase):
    def test_parses_the_format_the_release_writes(self):
        first, second = "a" * 64, "b" * 64
        digests = setup.parse_checksums(f"{first}  one.tar.gz\n{second}  two.zip\n")
        self.assertEqual(digests, {"one.tar.gz": first, "two.zip": second})

    def test_rejects_malformed_and_duplicate_lines(self):
        digest = "a" * 64
        for bad in (
            f"{digest} one.tar.gz\n",
            f"{digest.upper()}  one.tar.gz\n",
            f"{digest[:-1]}  one.tar.gz\n",
            f"{digest}  one.tar.gz\nnot a checksum\n",
            f"{digest}  one.tar.gz\n{digest}  one.tar.gz\n",
        ):
            with self.subTest(bad=bad), self.assertRaises(setup.SetupError):
                setup.parse_checksums(bad)

    def test_a_matching_digest_passes_and_a_tampered_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "asset"
            path.write_bytes(b"genuine")
            digests = {"asset": setup.file_digest(path)}
            setup.verify_checksum(path, "asset", digests)
            path.write_bytes(b"tampered")
            with self.assertRaisesRegex(setup.SetupError, "checksum mismatch"):
                setup.verify_checksum(path, "asset", digests)

    def test_an_asset_missing_from_the_checksums_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "asset"
            path.write_bytes(b"x")
            with self.assertRaisesRegex(setup.SetupError, "no entry for asset"):
                setup.verify_checksum(path, "asset", {"other": "0" * 64})


class DownloadTests(unittest.TestCase):
    def test_plain_http_is_refused_before_any_request(self):
        with patch.object(setup.urllib.request, "urlopen") as urlopen:
            with self.assertRaisesRegex(setup.SetupError, "non-HTTPS"):
                setup.download("http://example.com/x", "unused")
            urlopen.assert_not_called()

    def test_transient_failures_are_retried_then_reported(self):
        sleeps = []
        with tempfile.TemporaryDirectory() as directory, patch.object(
            setup.urllib.request, "urlopen", side_effect=urllib.error.URLError("down")
        ) as urlopen:
            with self.assertRaisesRegex(setup.SetupError, "down"):
                setup.download("https://example.com/x", Path(directory) / "x", sleep=sleeps.append)
            self.assertEqual(urlopen.call_count, 3)
        self.assertEqual(sleeps, [1, 2])

    def test_a_missing_asset_is_not_retried(self):
        error = urllib.error.HTTPError("https://example.com/x", 404, "Not Found", {}, io.BytesIO(b""))
        with tempfile.TemporaryDirectory() as directory, patch.object(
            setup.urllib.request, "urlopen", side_effect=error
        ) as urlopen:
            with self.assertRaisesRegex(setup.SetupError, "HTTP 404"):
                setup.download("https://example.com/x", Path(directory) / "x")
            self.assertEqual(urlopen.call_count, 1)

    def test_transient_http_errors_back_off_then_download_successfully(self):
        for code in (429, 503, 618):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                errors = [
                    urllib.error.HTTPError(
                        "https://example.com/x",
                        code,
                        "jwt:expired" if code == 618 else "transient",
                        {},
                        io.BytesIO(b""),
                    )
                    for _ in range(2)
                ]
                for error in errors:
                    self.addCleanup(error.close)
                response = MagicMock()
                response.__enter__.return_value = io.BytesIO(b"verified later")
                sleeps = []
                with patch.object(
                    setup.urllib.request, "urlopen", side_effect=[*errors, response]
                ) as urlopen:
                    target = Path(directory) / "x"
                    setup.download("https://example.com/x", target, sleep=sleeps.append)
                    self.assertEqual(target.read_bytes(), b"verified later")
                self.assertEqual(urlopen.call_count, 3)
                self.assertEqual(sleeps, [1, 2])

    def test_persistent_transient_http_errors_stop_at_the_retry_limit(self):
        for code in (429, 503, 618):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                error = urllib.error.HTTPError(
                    "https://example.com/x",
                    code,
                    "jwt:expired" if code == 618 else "transient",
                    {},
                    io.BytesIO(b""),
                )
                self.addCleanup(error.close)
                sleeps = []
                with patch.object(
                    setup.urllib.request, "urlopen", side_effect=error
                ) as urlopen:
                    with self.assertRaisesRegex(setup.SetupError, f"HTTP.*{code}"):
                        setup.download(
                            "https://example.com/x", Path(directory) / "x", sleep=sleeps.append
                        )
                self.assertEqual(urlopen.call_count, 3)
                self.assertEqual(sleeps, [1, 2])

    def test_a_response_is_written_to_disk(self):
        response = MagicMock()
        response.__enter__.return_value = io.BytesIO(b"payload")
        with tempfile.TemporaryDirectory() as directory, patch.object(
            setup.urllib.request, "urlopen", return_value=response
        ):
            target = Path(directory) / "x"
            setup.download("https://example.com/x", target)
            self.assertEqual(target.read_bytes(), b"payload")


class ExtractionTests(unittest.TestCase):
    def test_extracts_the_executable_from_every_archive_kind(self):
        for target in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                directory = Path(directory)
                archive = write_release(directory, "0.1.0", target, b"the executable")
                out = directory / "out"
                out.mkdir()
                binary = setup.extract_binary(archive, setup.binary_name(target), out)
                self.assertEqual(binary.name, setup.binary_name(target))
                self.assertEqual(binary.read_bytes(), b"the executable")
                self.assertEqual(sorted(path.name for path in out.iterdir()), [binary.name])
                if os.name != "nt":
                    self.assertTrue(os.access(binary, os.X_OK))

    def test_an_archive_without_the_executable_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            archive = directory / "a.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                info = tarfile.TarInfo("LICENSE-MIT")
                info.size = 1
                bundle.addfile(info, io.BytesIO(b"x"))
            with self.assertRaisesRegex(setup.SetupError, "does not contain azuifer"):
                setup.extract_binary(archive, "azuifer", directory)
            bundle_zip = directory / "a.zip"
            with zipfile.ZipFile(bundle_zip, "w") as bundle:
                bundle.writestr("LICENSE-MIT", "x")
            with self.assertRaisesRegex(setup.SetupError, "does not contain azuifer.exe"):
                setup.extract_binary(bundle_zip, "azuifer.exe", directory)

    def test_only_an_exact_member_name_is_extracted(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            archive = directory / "a.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                for name in ("../azuifer", "./azuifer", "bin/azuifer"):
                    info = tarfile.TarInfo(name)
                    info.size = 1
                    bundle.addfile(info, io.BytesIO(b"x"))
                link = tarfile.TarInfo("azuifer")
                link.type = tarfile.SYMTYPE
                link.linkname = "/etc/passwd"
                bundle.addfile(link)
            out = directory / "out"
            out.mkdir()
            with self.assertRaisesRegex(setup.SetupError, "does not contain azuifer"):
                setup.extract_binary(archive, "azuifer", out)
            self.assertEqual(list(out.iterdir()), [])
            self.assertFalse((directory.parent / "azuifer").exists())


class InstallTests(unittest.TestCase):
    def test_installs_a_verified_release(self):
        target = "x86_64-unknown-linux-gnu"
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            served = directory / "served"
            served.mkdir()
            write_release(served, "0.1.0", target, b"real")
            calls = []
            binary = setup.install(
                "v0.1.0", "monk-eee/azuifer", directory / "tool", "Linux", "x86_64", serve_from(served, calls)
            )
            self.assertEqual(binary, directory / "tool" / "azuifer")
            self.assertEqual(binary.read_bytes(), b"real")
            self.assertEqual(
                calls,
                [
                    "https://github.com/monk-eee/azuifer/releases/download/v0.1.0/SHA256SUMS",
                    "https://github.com/monk-eee/azuifer/releases/download/v0.1.0/"
                    f"azuifer-0.1.0-{target}.tar.gz",
                ],
            )
            self.assertEqual([path.name for path in (directory / "tool").iterdir()], ["azuifer"])

    def test_a_tampered_archive_is_rejected_and_never_extracted(self):
        target = "x86_64-pc-windows-msvc"
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            served = directory / "served"
            served.mkdir()
            archive = write_release(served, "0.1.0", target)
            archive.write_bytes(archive.read_bytes() + b"tampered")
            tool = directory / "tool"
            with self.assertRaisesRegex(setup.SetupError, "checksum mismatch"):
                setup.install("0.1.0", "monk-eee/azuifer", tool, "Windows", "AMD64", serve_from(served))
            self.assertEqual(list(tool.iterdir()), [])

    def test_a_forged_checksum_file_cannot_approve_a_different_archive(self):
        target = "aarch64-apple-darwin"
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            served = directory / "served"
            served.mkdir()
            archive = write_release(served, "0.1.0", target)
            (served / "SHA256SUMS").write_text(f"{'0' * 64}  {archive.name}\n", encoding="ascii")
            with self.assertRaisesRegex(setup.SetupError, "checksum mismatch"):
                setup.install("0.1.0", "monk-eee/azuifer", directory / "t", "Darwin", "arm64", serve_from(served))

    def test_linux_prefers_a_glibc_archive_and_falls_back_to_musl_for_older_releases(self):
        for listed, expected in (
            (["x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl"], "x86_64-unknown-linux-gnu"),
            (["x86_64-unknown-linux-musl"], "x86_64-unknown-linux-musl"),
            (["aarch64-apple-darwin"], "x86_64-unknown-linux-gnu"),
        ):
            digests = {setup.archive_name("0.3.1", target): "0" * 64 for target in listed}
            self.assertEqual(setup.available_target("x86_64-unknown-linux-gnu", "0.3.1", digests), expected)

    def test_a_release_without_this_platforms_archive_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            served = directory / "served"
            served.mkdir()
            write_release(served, "0.1.0", "aarch64-apple-darwin")
            (served / "azuifer-0.1.0-x86_64-unknown-linux-gnu.tar.gz").write_bytes(b"x")
            with self.assertRaisesRegex(setup.SetupError, "no entry for azuifer-0.1.0-x86_64-unknown-linux-gnu"):
                setup.install("0.1.0", "monk-eee/azuifer", directory / "t", "Linux", "x86_64", serve_from(served))


class StartTests(unittest.TestCase):
    def test_admin_port_follows_the_arguments_then_the_environment(self):
        self.assertEqual(setup.admin_port([], {}), 10005)
        self.assertEqual(setup.admin_port([], {"AZUIFER_ADMIN_PORT": "20005"}), 20005)
        self.assertEqual(setup.admin_port(["--admin-port", "30005"], {"AZUIFER_ADMIN_PORT": "20005"}), 30005)
        self.assertEqual(setup.admin_port(["--in-memory", "--admin-port=40005"], {}), 40005)
        for bad in (["--admin-port", "0"], ["--admin-port=http"], ["--admin-port", "70000"]):
            with self.subTest(bad=bad), self.assertRaisesRegex(setup.SetupError, "admin port"):
                setup.admin_port(bad, {})

    def test_start_runs_serve_detached_with_output_in_a_file(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(setup.subprocess, "Popen") as popen:
            log = Path(directory) / "azuifer.log"
            setup.start(Path("/tools/azuifer"), ["--in-memory"], log)
            command = popen.call_args.args[0]
            options = popen.call_args.kwargs
            self.assertEqual(command, [str(Path("/tools/azuifer")), "serve", "--in-memory"])
            self.assertIs(options["stdin"], subprocess.DEVNULL)
            self.assertIs(options["stderr"], subprocess.STDOUT)
            self.assertTrue(log.exists())
            if os.name == "nt":
                self.assertTrue(options["creationflags"] & subprocess.DETACHED_PROCESS)
            else:
                self.assertTrue(options["start_new_session"])

    def test_wait_ready_returns_once_the_probe_succeeds(self):
        process = MagicMock()
        process.poll.return_value = None
        answers = iter([False, False, True])
        setup.wait_ready(process, lambda: next(answers), 10, sleep=lambda _: None, clock=iter(range(100)).__next__)

    def test_wait_ready_fails_fast_when_the_server_exits(self):
        process = MagicMock()
        process.poll.return_value = 2
        process.returncode = 2
        with self.assertRaisesRegex(setup.SetupError, "exited with code 2"):
            setup.wait_ready(process, lambda: False, 10, sleep=lambda _: None)

    def test_wait_ready_times_out(self):
        process = MagicMock()
        process.poll.return_value = None
        ticks = iter(range(0, 100, 5))
        with self.assertRaisesRegex(setup.SetupError, "not ready after 10 seconds"):
            setup.wait_ready(process, lambda: False, 10, sleep=lambda _: None, clock=lambda: next(ticks))


class RunTests(unittest.TestCase):
    def setUp(self):
        printing = patch("builtins.print")
        printing.start()
        self.addCleanup(printing.stop)

    def environment(self, directory, **overrides):
        values = {
            "INPUT_VERSION": "v0.1.0",
            "RUNNER_TEMP": str(directory),
            "GITHUB_PATH": str(directory / "path"),
            "GITHUB_OUTPUT": str(directory / "output"),
        }
        values.update(overrides)
        return values

    def test_input_errors_are_reported_before_any_download(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(setup, "install") as install:
            cases = {
                "the version input is required": {"INPUT_VERSION": " "},
                "start must be true or false": {"INPUT_START": "yes"},
                "wait-ready must be true or false": {"INPUT_WAIT_READY": "1"},
                "whole number": {"INPUT_READY_TIMEOUT": "soon"},
                "version must be": {"INPUT_VERSION": "latest"},
            }
            for message, overrides in cases.items():
                with self.subTest(message=message), self.assertRaisesRegex(setup.SetupError, message):
                    setup.run(self.environment(Path(directory), **overrides))
            install.assert_not_called()

    def test_install_only_adds_the_binary_to_path(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=False):
            directory = Path(directory)
            environment = self.environment(directory)
            with patch.dict(os.environ, environment), patch.object(setup, "install") as install, patch.object(
                setup, "check_version"
            ), patch.object(setup, "start") as start:
                install.return_value = directory / "azuifer" / "v0.1.0" / "t" / "azuifer"
                setup.run(environment)
                start.assert_not_called()
            installed = directory / "azuifer" / "v0.1.0" / setup.detect_target()
            self.assertEqual((directory / "path").read_text(), f"{installed}\n")
            outputs = (directory / "output").read_text()
            self.assertIn("version=0.1.0\n", outputs)
            self.assertIn(f"install-dir={installed}\n", outputs)
            self.assertNotIn("pid=", outputs)

    def test_start_waits_for_the_admin_port_named_in_the_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            environment = self.environment(
                directory,
                INPUT_START="true",
                INPUT_ARGS="--in-memory --admin-port 20005",
                INPUT_READY_TIMEOUT="7",
            )
            process = MagicMock(pid=4321)
            process.poll.return_value = None
            with patch.dict(os.environ, environment), patch.object(setup, "install") as install, patch.object(
                setup, "check_version"
            ), patch.object(setup, "start", return_value=process) as start, patch.object(
                setup, "ready_check"
            ) as ready_check, patch.object(setup, "wait_ready") as wait_ready:
                install.return_value = directory / "azuifer"
                setup.run(environment)
            self.assertEqual(start.call_args.args[1], ["--in-memory", "--admin-port", "20005"])
            self.assertEqual(ready_check.call_args.args[1], 20005)
            self.assertEqual(wait_ready.call_args.args[2], 7)
            self.assertIn("pid=4321\n", (directory / "output").read_text())

    def test_a_server_that_never_becomes_ready_is_stopped_and_fails_the_step(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            environment = self.environment(directory, INPUT_START="true")
            process = MagicMock(pid=1)
            process.poll.return_value = None
            with patch.dict(os.environ, environment), patch.object(setup, "install"), patch.object(
                setup, "check_version"
            ), patch.object(setup, "start", return_value=process), patch.object(
                setup, "wait_ready", side_effect=setup.SetupError("not ready")
            ):
                with self.assertRaisesRegex(setup.SetupError, "not ready"):
                    setup.run(environment)
            process.terminate.assert_called_once()

    def test_wait_ready_false_does_not_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            environment = self.environment(
                directory, INPUT_START="true", INPUT_WAIT_READY="false", INPUT_ARGS="--admin-port 0"
            )
            with patch.dict(os.environ, environment), patch.object(setup, "install"), patch.object(
                setup, "check_version"
            ), patch.object(setup, "start", return_value=MagicMock(pid=9)), patch.object(
                setup, "wait_ready"
            ) as wait_ready:
                setup.run(environment)
            wait_ready.assert_not_called()


class ActionDefinitionTests(unittest.TestCase):
    """Structure checks that need no YAML parser, which the standard library lacks."""

    def setUp(self):
        self.text = (ACTION_DIR / "action.yml").read_text(encoding="utf-8")
        self.script = (ACTION_DIR / "setup_azuifer.py").read_text(encoding="utf-8")

    def section(self, name):
        match = re.search(rf"^{name}:\n((?:[ \t].*\n|\n)*)", self.text, re.M)
        self.assertIsNotNone(match, f"{name} section")
        return match.group(1)

    def keys(self, name):
        return re.findall(r"^  ([a-z-]+):\s*$", self.section(name), re.M)

    def test_it_is_a_composite_action_with_the_requested_inputs(self):
        self.assertRegex(self.text, r"(?m)^  using: composite$")
        self.assertEqual(
            self.keys("inputs"),
            ["version", "repository", "start", "args", "wait-ready", "ready-timeout"],
        )
        inputs = self.section("inputs")
        version = re.search(r"  version:\n((?:    .*\n)+)", inputs).group(1)
        self.assertIn("required: true", version)
        for name, default in (
            ("repository", "monk-eee/azuifer"),
            ("start", "'false'"),
            ("wait-ready", "'true'"),
            ("args", "''"),
        ):
            block = re.search(rf"  {name}:\n((?:    .*\n)+)", inputs).group(1)
            self.assertIn(f"default: {default}", block, name)

    def test_every_run_step_names_its_shell_and_never_interpolates_inputs(self):
        steps = re.split(r"(?m)^    - ", self.section("runs").split("steps:\n", 1)[1])
        steps = [step for step in steps if step.strip()]
        self.assertTrue(steps)
        for step in steps:
            if "run:" in step:
                self.assertIn("shell: bash", step)
                body = step.split("run:", 1)[1]
                self.assertNotIn("${{", body, "pass inputs through env, not into the script text")

    def test_the_script_is_the_one_the_step_runs_and_reads_only_declared_inputs(self):
        self.assertIn('"$GITHUB_ACTION_PATH/setup_azuifer.py"', self.text)
        declared = set(re.findall(r"^\s+(INPUT_[A-Z_]+):", self.text, re.M))
        used = set(re.findall(r'"(INPUT_[A-Z_]+)"', self.script))
        self.assertEqual(used, declared)
        for name in declared:
            self.assertRegex(self.text, rf"{name}: \$\{{\{{ inputs\.[a-z-]+ \}}\}}")

    def test_every_output_is_written_by_the_script(self):
        outputs = self.keys("outputs")
        self.assertEqual(outputs, ["version", "install-dir", "pid", "log-file"])
        for name in outputs:
            self.assertIn(f"value: ${{{{ steps.setup.outputs.{name} }}}}", self.section("outputs"))
            self.assertIn(f"{name}=", self.script)
        self.assertRegex(self.text, r"(?m)^    - id: setup$")


ROOT_ACTION = release.ROOT / "action.yml"
MARKETPLACE_DESCRIPTION_LIMIT = 125
# Colors GitHub accepts for `branding.color`; icons come from its Feather subset.
BRANDING_COLORS = {"white", "black", "yellow", "blue", "green", "orange", "red", "purple", "gray-dark"}


def top_level_scalar(text, name):
    """Reads a top-level scalar, joining a `>-` folded block the way YAML does."""
    match = re.search(rf"^{name}:[ \t]*(.*)\n((?:[ \t]+.*\n)*)", text, re.M)
    if match is None:
        return None
    inline, block = match.group(1).strip(), match.group(2)
    if inline and inline != ">-":
        return inline
    return " ".join(line.strip() for line in block.splitlines() if line.strip())


def entries(text, section):
    """Maps each `inputs`/`outputs` id to its fields; descriptions are compared verbatim too."""
    body = re.search(rf"^{section}:\n((?:[ \t].*\n|\n)*)", text, re.M).group(1)
    result = {}
    for name, block in re.findall(r"^  ([A-Za-z_][\w-]*):\n((?:    .*\n|\n)*)", body, re.M):
        result[name] = block.rstrip()
    return result


class RootActionTests(unittest.TestCase):
    """The Marketplace manifest at the repository root must stay a thin twin of the setup action."""

    def setUp(self):
        self.root = ROOT_ACTION.read_text(encoding="utf-8")
        self.nested = (ACTION_DIR / "action.yml").read_text(encoding="utf-8")

    def test_it_carries_the_metadata_marketplace_requires(self):
        self.assertEqual(top_level_scalar(self.root, "name"), "Set up Azuifer")
        self.assertEqual(top_level_scalar(self.root, "author"), "monk-eee")
        description = top_level_scalar(self.root, "description")
        self.assertTrue(description)
        self.assertLessEqual(len(description), MARKETPLACE_DESCRIPTION_LIMIT, description)
        branding = re.search(r"^branding:\n((?:  .*\n)+)", self.root, re.M)
        self.assertIsNotNone(branding)
        self.assertRegex(branding.group(1), r"(?m)^  icon: database$")
        color = re.search(r"(?m)^  color: (\S+)$", branding.group(1)).group(1)
        self.assertIn(color, BRANDING_COLORS)

    def test_it_runs_the_one_canonical_setup_script(self):
        self.assertIn(
            '"$python_bin" "$GITHUB_ACTION_PATH/.github/actions/setup/setup_azuifer.py"', self.root
        )
        self.assertTrue((ACTION_DIR / "setup_azuifer.py").is_file())
        self.assertEqual(list(release.ROOT.glob("setup_azuifer.py")), [])

    def test_inputs_and_outputs_match_the_setup_action(self):
        for section in ("inputs", "outputs"):
            root, nested = entries(self.root, section), entries(self.nested, section)
            self.assertTrue(nested, section)
            self.assertEqual(list(root), list(nested), section)
            for name in nested:
                self.assertEqual(root[name], nested[name], f"{section}.{name}")

    def test_the_run_step_differs_only_in_the_script_path(self):
        def runs(text):
            return re.search(r"^runs:\n((?:[ \t].*\n|\n)*)", text, re.M).group(1)

        self.assertEqual(
            runs(self.root).replace(
                "$GITHUB_ACTION_PATH/.github/actions/setup/", "$GITHUB_ACTION_PATH/"
            ),
            runs(self.nested),
        )


FIXTURES = Path(__file__).parent / "fixtures"
# Each fixture directory holds the SHA256SUMS downloaded from that published release.
PUBLISHED_VERSIONS = tuple(
    sorted(
        (path.parent.name[1:] for path in FIXTURES.glob("v*/SHA256SUMS")),
        key=lambda version: tuple(int(part) for part in version.split(".")),
    )
)
MUSL_VERSIONS = ("0.1.0", "0.2.0", "0.3.0", "0.3.1")
PLATFORMS = [
    ("Linux", "x86_64"),
    ("Linux", "aarch64"),
    ("Darwin", "x86_64"),
    ("Darwin", "arm64"),
    ("Windows", "AMD64"),
    ("Windows", "ARM64"),
]


class PublishedReleaseTests(unittest.TestCase):
    """Verify published checksum fixtures offline without downloading archives."""

    def checksums(self, version):
        return FIXTURES / f"v{version}" / "SHA256SUMS"

    def test_the_examples_name_the_newest_published_release(self):
        self.assertIn("0.1.0", PUBLISHED_VERSIONS)
        newest = PUBLISHED_VERSIONS[-1]
        self.assertEqual(setup.EXAMPLE_VERSION, f"v{newest}")
        smoke = (release.ROOT / ".github" / "workflows" / "release-smoke.yml").read_text(encoding="utf-8")
        self.assertRegex(smoke, rf"(?m)^        description: .*, for example v{re.escape(newest)}$")
        self.assertRegex(smoke, rf"(?m)^        default: v{re.escape(newest)}$")
        for manifest in (ROOT_ACTION, ACTION_DIR / "action.yml"):
            with self.subTest(manifest=manifest.name):
                example = entries(manifest.read_text(encoding="utf-8"), "inputs")["version"]
                self.assertIn(f"for example v{newest} (a bare {newest} also works)", example)

    def test_the_published_checksum_file_names_every_archive_the_packager_builds(self):
        for version in PUBLISHED_VERSIONS:
            with self.subTest(version=version):
                digests = setup.parse_checksums(self.checksums(version).read_text(encoding="ascii"))
                for target in release.TARGETS:
                    with self.subTest(target=target):
                        # Releases up to v0.3.1 published static musl archives for Linux; v0.4.0 onward publish glibc.
                        listed = setup.available_target(target, version, digests)
                        self.assertRegex(digests[release.archive_name(version, listed)], r"^[0-9a-f]{64}$")
                self.assertEqual(len(digests), len(release.TARGETS) + 1, "six archives and the SBOM")
                self.assertIn(f"azuifer-{version}-cargo.spdx.json", digests)

    def test_every_platform_asks_for_an_archive_that_release_published(self):
        for version in PUBLISHED_VERSIONS:
            digests = setup.parse_checksums(self.checksums(version).read_text(encoding="ascii"))
            for system, machine in PLATFORMS:
                with self.subTest(version=version, system=system, machine=machine):
                    target = setup.available_target(setup.detect_target(system, machine), version, digests)
                    self.assertIn(setup.archive_name(version, target), digests)
                    if system == "Linux":
                        # v0.4.0 moved the Linux archives from static musl to glibc (ADR-0078).
                        libc = "-linux-musl" if version in MUSL_VERSIONS else "-linux-gnu"
                        self.assertTrue(target.endswith(libc), f"v{version} Linux archives use {libc}")

    def test_a_forged_archive_cannot_pass_the_published_digest(self):
        for version in PUBLISHED_VERSIONS:
            published = self.checksums(version).read_bytes()

            def fetch(url, destination):
                name = url.rsplit("/", 1)[1]
                Path(destination).write_bytes(published if name == "SHA256SUMS" else b"not the release")

            for system, machine in PLATFORMS:
                with self.subTest(version=version, platform=(system, machine)), tempfile.TemporaryDirectory() as directory:
                    with self.assertRaises(setup.SetupError) as raised:
                        setup.install(f"v{version}", "monk-eee/azuifer", directory, system, machine, fetch)
                    self.assertIn("checksum", str(raised.exception).lower())
                    self.assertEqual([path.name for path in Path(directory).rglob("azuifer*")], [])


@unittest.skipUnless(os.environ.get("AZUIFER_SETUP_BINARY"), "set AZUIFER_SETUP_BINARY to a built azuifer")
class RealBinarySmokeTest(unittest.TestCase):
    def test_install_start_and_wait_with_the_built_binary(self):
        binary = Path(os.environ["AZUIFER_SETUP_BINARY"]).resolve(strict=True)
        version = release.version()
        target = setup.detect_target()
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            served = directory / "served"
            served.mkdir()
            archive = release.make_archive(binary, target, version, served)
            (served / "SHA256SUMS").write_text(f"{setup.file_digest(archive)}  {archive.name}\n", encoding="ascii")
            tool = directory / "tool"
            installed = setup.install(f"v{version}", "monk-eee/azuifer", tool, fetch=serve_from(served))
            setup.check_version(installed, version)
            args = (
                "--in-memory --port 21100 --queue-port 21101 --table-port 21102 "
                "--dfs-port 21103 --file-port 21104 --admin-port 21105"
            ).split()
            process = setup.start(installed, args, directory / "azuifer.log")
            try:
                setup.wait_ready(process, setup.ready_check(installed, 21105), 60)
            finally:
                process.terminate()
                process.wait(timeout=30)


if __name__ == "__main__":
    unittest.main()
