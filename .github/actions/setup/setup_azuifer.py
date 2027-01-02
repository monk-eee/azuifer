"""Install a released Azuifer binary, and optionally start it, for CI jobs.

Standard library only (Python 3.9 or newer), so the same file runs on every GitHub-hosted runner
and in the unit tests. Names and layout follow packaging/release.py: the archive is
azuifer-<version>-<target>.<tar.gz|zip>, and SHA256SUMS lists a digest for every asset.
A download is never used before its digest has been checked against SHA256SUMS.
"""

import hashlib
import hmac
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

DEFAULT_REPOSITORY = "monk-eee/azuifer"
DEFAULT_ADMIN_PORT = 10005
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
CHECKSUMS_ASSET = "SHA256SUMS"
# Newest published release, quoted in input errors; packaging/test_setup_action.py ties it to the fixtures.
EXAMPLE_VERSION = "v0.7.0"
VERSION = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?"
)
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64})  (\S+)")
ARCHITECTURES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
TARGET_TEMPLATES = {
    "linux": "{}-unknown-linux-gnu",
    "darwin": "{}-apple-darwin",
    "windows": "{}-pc-windows-msvc",
}


class SetupError(Exception):
    pass


def detect_target(system=None, machine=None):
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    template = TARGET_TEMPLATES.get(system)
    architecture = ARCHITECTURES.get(machine)
    if template is None or architecture is None:
        raise SetupError(f"no Azuifer release for {system} on {machine}")
    return template.format(architecture)


def available_target(target, version, digests):
    """The Linux archive a release lists: glibc from v0.4.0, static musl for earlier releases."""
    if target.endswith("-linux-gnu") and archive_name(version, target) not in digests:
        fallback = target[: -len("-linux-gnu")] + "-linux-musl"
        if archive_name(version, fallback) in digests:
            return fallback
    return target


def release_tag(version):
    value = version.strip()
    bare = value[1:] if value.startswith("v") else value
    if not VERSION.fullmatch(bare):
        raise SetupError(
            f"version must be a release tag such as {EXAMPLE_VERSION}, got {version!r}; `latest` is not accepted"
        )
    return f"v{bare}", bare


def check_repository(repository):
    value = repository.strip()
    if not REPOSITORY.fullmatch(value) or ".." in value:
        raise SetupError(f"repository must be owner/name, got {repository!r}")
    return value


def archive_name(version, target):
    suffix = "zip" if target.endswith("-windows-msvc") else "tar.gz"
    return f"azuifer-{version}-{target}.{suffix}"


def binary_name(target):
    return "azuifer.exe" if target.endswith("-windows-msvc") else "azuifer"


def asset_url(repository, tag, name):
    return f"https://github.com/{repository}/releases/download/{tag}/{name}"


def parse_checksums(text):
    digests = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = CHECKSUM_LINE.fullmatch(line)
        if match is None:
            raise SetupError(f"{CHECKSUMS_ASSET} line {number} is not '<sha256>  <name>'")
        digest, name = match.groups()
        if name in digests:
            raise SetupError(f"{CHECKSUMS_ASSET} lists {name} twice")
        digests[name] = digest
    return digests


def file_digest(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        while chunk := file.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def verify_checksum(path, name, digests):
    expected = digests.get(name)
    if expected is None:
        raise SetupError(f"{CHECKSUMS_ASSET} has no entry for {name}")
    actual = file_digest(path)
    if not hmac.compare_digest(actual, expected):
        raise SetupError(f"checksum mismatch for {name}: expected {expected}, got {actual}")


def download(url, destination, attempts=3, sleep=time.sleep):
    if not url.startswith("https://"):
        raise SetupError(f"refusing to download over a non-HTTPS URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "azuifer-setup-action"})
    last = None
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=60) as response, Path(destination).open("wb") as file:
                received = 0
                while chunk := response.read(1 << 20):
                    received += len(chunk)
                    if received > MAX_DOWNLOAD_BYTES:
                        raise SetupError(f"{url} is larger than {MAX_DOWNLOAD_BYTES} bytes")
                    file.write(chunk)
            return
        except urllib.error.HTTPError as error:
            error.close()
            if error.code not in (429, 618) and not 500 <= error.code < 600:
                raise SetupError(f"downloading {url}: HTTP {error.code}") from error
            last = error
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last = error
        if attempt + 1 < attempts:
            delay = 2**attempt
            print(
                f"downloading {url}: {last}; retrying in {delay}s "
                f"(attempt {attempt + 2}/{attempts})",
                file=sys.stderr,
            )
            sleep(delay)
    raise SetupError(f"downloading {url}: {last}")


def extract_binary(archive, name, directory):
    """Copy only the member called `name`, so no archive path can write elsewhere."""
    destination = Path(directory) / name
    archive = Path(archive)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            if name not in bundle.namelist():
                raise SetupError(f"{archive.name} does not contain {name}")
            with bundle.open(name) as source, destination.open("wb") as target:
                shutil.copyfileobj(source, target)
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            member = next((item for item in bundle.getmembers() if item.name == name), None)
            if member is None or not member.isfile():
                raise SetupError(f"{archive.name} does not contain {name}")
            with bundle.extractfile(member) as source, destination.open("wb") as target:
                shutil.copyfileobj(source, target)
    destination.chmod(0o755)
    return destination


def check_version(binary, version):
    try:
        reported = subprocess.run(
            [str(binary), "--version"], capture_output=True, text=True, timeout=30, check=True
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError) as error:
        raise SetupError(f"the downloaded binary does not run: {error}") from error
    if reported != f"azuifer {version}":
        raise SetupError(f"expected 'azuifer {version}', the binary reports {reported!r}")


def install(version, repository, directory, system=None, machine=None, fetch=download):
    """Download, verify and extract a release into `directory`; return the binary path."""
    tag, bare = release_tag(version)
    repository = check_repository(repository)
    target = detect_target(system, machine)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as scratch:
        sums = Path(scratch) / CHECKSUMS_ASSET
        fetch(asset_url(repository, tag, CHECKSUMS_ASSET), sums)
        digests = parse_checksums(sums.read_text(encoding="ascii"))
        target = available_target(target, bare, digests)
        name = archive_name(bare, target)
        archive = Path(scratch) / name
        fetch(asset_url(repository, tag, name), archive)
        verify_checksum(archive, name, digests)
        return extract_binary(archive, binary_name(target), directory)


def admin_port(args, environ):
    """The admin port `status --ready` must probe, from `--admin-port` or AZUIFER_ADMIN_PORT."""
    value = environ.get("AZUIFER_ADMIN_PORT") or str(DEFAULT_ADMIN_PORT)
    for index, token in enumerate(args):
        if token == "--admin-port" and index + 1 < len(args):
            value = args[index + 1]
        elif token.startswith("--admin-port="):
            value = token.split("=", 1)[1]
    if not value.isdigit() or not 0 < int(value) < 65536:
        raise SetupError(f"cannot wait for readiness: the admin port must be 1-65535, got {value!r}")
    return int(value)


def start(binary, args, log_path):
    """Run `azuifer serve` detached, with its output in a log file so no step waits on it."""
    options = {}
    if os.name == "nt":
        options["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True
    with Path(log_path).open("ab") as log:
        return subprocess.Popen(
            [str(binary), "serve", *args],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            **options,
        )


def log_tail(log_path, limit=4000):
    try:
        return Path(log_path).read_text(encoding="utf-8", errors="replace")[-limit:]
    except OSError:
        return ""


def wait_ready(process, check, timeout, interval=0.5, sleep=time.sleep, clock=time.monotonic):
    deadline = clock() + timeout
    while True:
        if process.poll() is not None:
            raise SetupError(f"azuifer exited with code {process.returncode} before it was ready")
        if check():
            return
        if clock() >= deadline:
            raise SetupError(f"azuifer was not ready after {timeout} seconds")
        sleep(interval)


def ready_check(binary, port):
    def check():
        try:
            return (
                subprocess.run(
                    [str(binary), "status", "--ready", "--admin-url", f"http://127.0.0.1:{port}"],
                    capture_output=True,
                    timeout=10,
                ).returncode
                == 0
            )
        except (OSError, subprocess.SubprocessError):
            return False

    return check


def boolean(name, value):
    text = value.strip().lower()
    if text not in ("true", "false"):
        raise SetupError(f"{name} must be true or false, got {value!r}")
    return text == "true"


def write_lines(variable, lines):
    path = os.environ.get(variable)
    if path:
        with open(path, "a", encoding="utf-8", newline="\n") as file:
            for line in lines:
                file.write(line + "\n")


def tool_directory(environ, tag, target):
    base = environ.get("RUNNER_TOOL_CACHE") or environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    return Path(base) / "azuifer" / tag / target


def run(environ):
    version = environ.get("INPUT_VERSION", "")
    if not version.strip():
        raise SetupError(f"the version input is required, for example {EXAMPLE_VERSION}")
    repository = environ.get("INPUT_REPOSITORY") or DEFAULT_REPOSITORY
    launch = boolean("start", environ.get("INPUT_START") or "false")
    wait = boolean("wait-ready", environ.get("INPUT_WAIT_READY") or "true")
    try:
        timeout = int(environ.get("INPUT_READY_TIMEOUT") or "60")
    except ValueError:
        raise SetupError("ready-timeout must be a whole number of seconds") from None
    args = shlex.split(environ.get("INPUT_ARGS") or "")

    tag, bare = release_tag(version)
    target = detect_target()
    directory = tool_directory(environ, tag, target)
    if directory.exists():
        shutil.rmtree(directory)
    binary = install(version, repository, directory)
    check_version(binary, bare)
    print(f"Installed azuifer {bare} for {target} at {binary}")
    write_lines("GITHUB_PATH", [str(directory)])
    outputs = [f"version={bare}", f"install-dir={directory}"]

    if launch:
        port = admin_port(args, environ) if wait else None
        log_path = directory / "azuifer.log"
        process = start(binary, args, log_path)
        outputs += [f"pid={process.pid}", f"log-file={log_path}"]
        print(f"Started azuifer serve (pid {process.pid}), logging to {log_path}")
        if wait:
            try:
                wait_ready(process, ready_check(binary, port), timeout)
            except SetupError:
                if process.poll() is None:
                    process.terminate()
                print(log_tail(log_path), file=sys.stderr)
                raise
            print(f"azuifer is ready on admin port {port}")
    write_lines("GITHUB_OUTPUT", outputs)


def main():
    try:
        run(os.environ)
    except SetupError as error:
        print(f"::error::{error}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
