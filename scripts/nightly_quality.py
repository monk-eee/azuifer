# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Run ADR-0069 campaigns; keep test-strength evidence separate from conformance."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FUZZ_ROOT = ROOT / "src" / "hostile" / "__fuzz__"
# Fuzzing needs nightly for the sanitizer. A floating nightly broke the build overnight
# (asn1-rs 0.7.2 with rustc 543beefeb, 2026-12-28), so the campaign uses a dated nightly
# (rustc 087137af9, 2026-12-26) that built and ran every target in Nightly quality run 52625873332.
# Move this date on purpose, after a dispatched Nightly quality run passes with the new one.
NIGHTLY_TOOLCHAIN = "nightly-2026-12-27"
TARGET = re.compile(r"hostile::bolero::[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*")
CRASH_LABEL = "fuzz-crash"
SEED_CORPORA = {
    "fuzz_shared_key_canonicalization": "shared_key",
    "fuzz_seed_toml": "seed_toml",
    "fuzz_seed_entity_json": "seed_entity_json",
    "fuzz_checkpoint_manifest": "checkpoint_manifest",
    "fuzz_checkpoint_name": "checkpoint_name",
    "fuzz_table_batch_multipart": "table_batch_multipart",
    "fuzz_cors_rules_and_headers": "cors_preflight",
    "fuzz_lease_headers": "lease_headers",
    "fuzz_delegation_key_and_bindings": "delegation_key",
}
MODULES = (
    "crates/azuifer-core/src/conditions.rs",
    "crates/azuifer-core/src/ranges.rs",
    "crates/azuifer-core/src/lease.rs",
    "crates/azuifer-files/src/lease.rs",
    "crates/azuifer-core/src/sas.rs",
    "crates/azuifer-core/src/auth.rs",
    "crates/azuifer-core/src/posix.rs",
    "crates/azuifer-table/src/filter.rs",
    "crates/azuifer-blob/src/blob/query/sql/eval.rs",
    "crates/azuifer-files/src/sd.rs",
)


def run(command: list[str], log: Path, env: dict[str, str] | None = None) -> int:
    print("+ " + " ".join(command), flush=True)
    with log.open("w", encoding="utf-8") as output:
        result = subprocess.run(
            command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, check=False,
            env=env,
        )
    print(log.read_text(encoding="utf-8", errors="replace"), flush=True)
    return result.returncode


def publish(folder: Path, result: dict, markdown: str) -> None:
    (folder / "summary.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    (folder / "summary.md").write_text(markdown, encoding="utf-8")
    print(markdown, flush=True)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(path).open("a", encoding="utf-8") as summary:
            summary.write(markdown)


def bolero_targets(text: str, selected: str) -> list[str]:
    targets = sorted(
        {
            item["test"]
            for line in text.splitlines()
            if line.startswith("{")
            for item in [json.loads(line)]
            if item.get("test", "").startswith("hostile::bolero::")
        }
    )
    if not targets:
        raise ValueError("cargo bolero list discovered no hostile::bolero targets")
    if not all(TARGET.fullmatch(target) for target in targets):
        raise ValueError("Invalid Bolero target name in discovery output")
    if selected:
        if selected not in targets:
            raise ValueError(f"Unknown Bolero target: {selected!r}")
        return [selected]
    return targets


def seed_fuzz_corpus() -> None:
    for target, category in SEED_CORPORA.items():
        source = ROOT / "fuzz" / "corpus" / category
        cases = sorted(source.iterdir())
        if not cases:
            raise ValueError(f"Empty parser corpus: {category}")
        dest = FUZZ_ROOT / category / "corpus"
        dest.mkdir(parents=True, exist_ok=True)
        for case in cases:
            if not case.is_file() or case.suffix not in (".ok", ".err"):
                raise ValueError(f"Invalid parser corpus entry: {case}")
            data = case.read_bytes()
            # Content addressing preserves accumulated inputs and makes repeat seeding idempotent.
            (dest / hashlib.sha256(data).hexdigest()).write_bytes(data)
        print(f"Seeded {len(cases)} inputs for hostile::bolero::{target}.")


def crash_files(root: Path) -> dict[Path, tuple[int, int]]:
    # Bolero runs targets sequentially. Compare metadata rather than guessing its
    # work_dir name (e.g. Bolero strips `fuzz_`) or reading potentially sensitive bytes.
    return {
        path: (info.st_mtime_ns, info.st_size)
        for path in root.glob("*/crashes/*")
        if stat.S_ISREG((info := path.lstat()).st_mode)
    }


def fuzzer_started(log: Path) -> bool:
    # libFuzzer prints its seed at startup, before running inputs. Some runtime
    # failures (e.g. a killed process) can't finish writing a reproducer.
    with log.open(encoding="utf-8", errors="replace") as stream:
        return any(line.startswith("INFO: Seed: ") for line in stream)


def prepare_fuzz_cache(root: Path) -> bool:
    """Run after artifact upload. Only target/corpus directories are passed to cache/save."""
    def on_error(error: OSError) -> None:
        raise error

    def checked(path: Path) -> os.stat_result:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or (
            os.name == "nt" and info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Refusing to cache links in the Bolero working directory")
        return info

    def fingerprint(path: Path) -> bytes:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
        return digest.digest()

    try:
        if not stat.S_ISDIR(checked(root).st_mode):
            raise ValueError("Expected a Bolero working directory")
    except FileNotFoundError:
        return False
    crash_dirs, corpus, crash_hashes = [], [], {}
    has_corpus_dir = False
    for parent, dirs, files in os.walk(root, onerror=on_error):
        directory = Path(parent)
        parts = directory.relative_to(root).parts
        if len(parts) == 2 and parts[1] == "corpus":
            has_corpus_dir = True
        for name in dirs:
            checked(directory / name)  # Reject linked directories before descending.
        if parts and parts[-1] == "crashes" and "crashes" not in parts[:-1]:
            crash_dirs.append(directory)
        for name in files:
            path = directory / name
            if not stat.S_ISREG(checked(path).st_mode):
                raise ValueError("Expected regular files in the Bolero working directory")
            if "crashes" in parts:
                crash_hashes.setdefault(parts[0], set()).add(fingerprint(path))
            elif len(parts) >= 2 and parts[1] == "corpus":
                corpus.append((parts[0], path))
    for directory in crash_dirs:
        shutil.rmtree(directory)
    kept = 0
    for target, path in corpus:
        # A previously useful seed may itself trigger a new regression.
        if target in crash_hashes and fingerprint(path) in crash_hashes[target]:
            path.unlink()
        else:
            kept += 1
    print(f"Prepared {kept} corpus inputs; removed {len(crash_dirs)} crash directories.")
    # Publish even an emptied corpus directory: otherwise a prefix restore would
    # fall back to yesterday's cache containing the quarantined seed.
    return has_corpus_dir


def bolero(folder: Path) -> int:
    seconds = int(os.environ.get("FUZZ_SECONDS", "60"))
    if not 1 <= seconds <= 600:
        raise ValueError("FUZZ_SECONDS must be between 1 and 600")
    sanitizer = os.environ.get("FUZZ_SANITIZER", "address")
    if sanitizer not in ("address", "NONE"):
        raise ValueError("FUZZ_SANITIZER must be address or NONE")
    listing = folder / "discovery.log"
    if run(
        ["cargo", f"+{NIGHTLY_TOOLCHAIN}", "bolero", "list", "--all-features", "--profile", "dev"],
        listing,
    ):
        raise RuntimeError(f"Bolero target discovery failed; see {listing}")
    targets = bolero_targets(
        listing.read_text(encoding="utf-8"), os.environ.get("FUZZ_TARGET", "")
    )
    outcomes = []
    error = None
    try:
        for target in targets:
            before = crash_files(FUZZ_ROOT)
            log = folder / f"{target.rsplit('::', 1)[-1]}.log"
            code = run(
                [
                    "cargo", f"+{NIGHTLY_TOOLCHAIN}", "bolero", "test", target,
                    "--all-features", "--sanitizer", sanitizer,
                    "-T", f"{seconds}s", "--timeout", "10s",
                    "--max-input-length", "4096",
                ],
                log,
            )
            crashes = sum(before.get(path) != stamp for path, stamp in crash_files(FUZZ_ROOT).items()) if code else 0
            outcomes.append({
                "target": target, "exit_code": code, "crash_artifacts": crashes,
                "tool_failure": bool(code and not crashes and not fuzzer_started(log)),
            })
    except (OSError, RuntimeError) as exc:
        error = str(exc)  # Preserve earlier confirmed crashes if a later target cannot run.
    finally:
        rows = "\n".join(f"| `{row['target']}` | {row['exit_code']} | {row['crash_artifacts']} |" for row in outcomes)
        result = {"sanitizer": sanitizer, "seconds_per_target": seconds, "outcomes": outcomes}
        if error is not None:
            result["error"] = error
        publish(
            folder, result,
            f"## Bolero fuzzing\n\nSanitizer: `{sanitizer}`; budget: {seconds}s per target.\n\n"
            "| Target | Exit code | New crash inputs |\n| --- | ---: | ---: |\n" + rows
            + (f"\n\nCampaign error: {error}\n" if error is not None else "")
            + "\n\nA nonzero exit is a failure, not a sanitizer retry. "
            "For a confirmed native-dependency ASan build/link conflict, dispatch again "
            "with `fuzz_sanitizer=NONE`; LLVM coverage guidance remains enabled. "
            "Inspect logs and crash/corpus artifacts before triage. These results do not prove Azure parity.\n",
        )
    return int(error is not None or any(row["exit_code"] for row in outcomes))


def crash_targets(folder: Path) -> list[str]:
    try:
        report = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []  # Setup can fail before the campaign starts.
    if not isinstance(report, dict):
        raise ValueError("Expected a Bolero summary object")
    if isinstance(report.get("error"), str) and "outcomes" not in report:
        return []
    if not isinstance(report.get("outcomes"), list):
        raise ValueError("Expected a list of Bolero target outcomes")
    targets = set()
    for row in report["outcomes"]:
        if not isinstance(row, dict):
            raise ValueError("Invalid target outcome in Bolero summary")
        # Older summaries have only the target and exit code; report the named
        # failure without claiming it produced a reproducer.
        target, code, tool_failure = row.get("target"), row.get("exit_code"), row.get("tool_failure", False)
        if (not isinstance(target, str) or not TARGET.fullmatch(target)
                or type(code) is not int or type(tool_failure) is not bool):
            raise ValueError("Invalid target outcome in Bolero summary")
        if code != 0 and not tool_failure:
            targets.add(target)
    return sorted(targets)


def run_gh(*args: str, body: str | None = None) -> str:
    return subprocess.run(["gh", *args], cwd=ROOT, input=body, stdout=subprocess.PIPE,
                          encoding="utf-8", check=True).stdout


def report_fuzz_issue(folder: Path, gh=run_gh) -> None:
    targets = crash_targets(folder)
    if not targets:
        print("No failed fuzz target to report; no issue filed.")
        return
    repo, run_id, sha = (os.environ[k] for k in ("GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_SHA"))
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
            or not re.fullmatch(r"[1-9][0-9]*", run_id) or not re.fullmatch(r"[0-9a-f]{40}", sha)):
        raise ValueError("Invalid GitHub repository, run ID or commit SHA")
    url = f"{os.environ['GITHUB_SERVER_URL']}/{repo}/actions/runs/{run_id}"
    digest = hashlib.sha256("\n".join(targets).encode()).hexdigest()
    group = f"<!-- azuifer:bolero-targets:{digest} -->"
    run_marker = f"<!-- azuifer:bolero-run:{run_id} -->"
    target_list = "\n".join(f"- `{t}`" for t in targets)
    update = (
        f"{run_marker}\n[Bolero run {run_id}]({url}) at `{sha}` failed for:\n\n{target_list}\n\n"
        f"Download the 14-day artifact from a checkout of `{repo}`:\n\n"
        f"```sh\ngh run download {run_id} -n bolero-fuzz\n```\n\n"
        "Inspect the target log and any saved input locally. Promote the minimized synthetic case to "
        "the matching `.ok` or `.err` fixture in `fuzz/corpus/` (or a named test for a structured property). "
        "Run `cargo test --locked --workspace --all-features`, then open a PR linking this issue. "
        "Keep raw inputs and logs out of public issues; use SECURITY.md for suspected vulnerabilities."
    )

    def records(endpoint: str):
        pages = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/{endpoint}"))
        return (row for page in pages for row in page)

    existing = next((i for i in records(f"issues?state=open&labels={CRASH_LABEL}&per_page=100")
                     if "pull_request" not in i and group in (i["body"] or "").splitlines()), None)
    if existing is not None:
        number = str(existing["number"])
        if (run_marker in existing["body"].splitlines() or any(
            run_marker in (c["body"] or "").splitlines()
            for c in records(f"issues/{number}/comments?per_page=100")
        )):
            print(f"Run {run_id} is already recorded on issue #{number}.")
            return
        print(gh("issue", "comment", number, "--repo", repo, "--body-file", "-", body=update).strip())
        return

    if not any(label["name"].casefold() == CRASH_LABEL for label in records("labels?per_page=100")):
        gh("label", "create", CRASH_LABEL, "--repo", repo, "--color", "d73a4a",
           "--description", "A target failed during nightly Bolero fuzzing")
    title = f"Nightly Bolero failure: {targets[0]}" + (f" (+{len(targets) - 1} more)" if len(targets) > 1 else "")
    print(gh("issue", "create", "--repo", repo, "--label", CRASH_LABEL, "--title", title,
             "--body-file", "-", body=f"{group}\n{update}").strip())


def mutation_scope(selected: str, shard: str, day: int) -> str:
    if selected and selected not in MODULES:
        raise ValueError(f"Module is outside the ADR-0069 allowlist: {selected!r}")
    match = re.fullmatch(r"(0|[1-9][0-9]*)/([1-9][0-9]*)", shard)
    if not match or not 0 <= int(match[1]) < int(match[2]) <= 10000:
        raise ValueError("MUTATION_SHARD must be K/N with 0 <= K < N <= 10000")
    return selected or MODULES[day % len(MODULES)]


def mutant_counts(path: Path) -> dict[str, int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    counts = {name: data[name] for name in ("caught", "missed", "timeout", "unviable")}
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError(f"Invalid cargo-mutants counts in {path}")
    return counts


def mutation_memory_mb() -> int:
    value = os.environ.get("MUTATION_TEST_MEMORY_MB", "4096")
    if not re.fullmatch(r"[1-9][0-9]*", value) or not 512 <= int(value) <= 65536:
        raise ValueError("MUTATION_TEST_MEMORY_MB must be between 512 and 65536")
    return int(value)


def capped_test_env(memory_mb: int, platform: str = sys.platform) -> dict[str, str] | None:
    """Cap each mutant's test binary (never cargo, rustc or the CI runner) on Linux.

    A mutant that turns a loop into unbounded allocation then aborts its own test
    process, which cargo-mutants records as caught, instead of exhausting the host.
    """
    if not platform.startswith("linux"):
        return None
    info = subprocess.run(["rustc", "-vV"], cwd=ROOT, stdout=subprocess.PIPE,
                          encoding="utf-8", check=True).stdout
    host = next((line[len("host:"):].strip() for line in info.splitlines()
                 if line.startswith("host:")), "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", host):
        raise ValueError("Could not determine the Rust host target")
    runner = [sys.executable, str(Path(__file__).resolve()), "run-capped", str(memory_mb)]
    if any(char.isspace() for part in runner for char in part):
        raise ValueError("Cargo splits runner commands on whitespace; use paths without spaces")
    key = "CARGO_TARGET_" + re.sub(r"[-.]", "_", host).upper() + "_RUNNER"
    return {**os.environ, key: " ".join(runner)}


def run_capped(memory_mb: str, command: list[str]) -> None:
    """Exec `command` under an address-space limit; keeps the PID for timeout kills."""
    import resource  # POSIX-only; capped_test_env selects this runner only on Linux.

    if not command:
        raise ValueError("run-capped needs a test binary to execute")
    limit = int(memory_mb) * 1024 * 1024
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    os.execv(command[0], command)


def mutants(folder: Path) -> int:
    shard = os.environ.get("MUTATION_SHARD", "0/1")
    module = mutation_scope(
        os.environ.get("MUTATION_MODULE", ""), shard,
        datetime.now(timezone.utc).date().toordinal(),
    )
    memory_mb = mutation_memory_mb()
    env = capped_test_env(memory_mb)
    output = Path(tempfile.mkdtemp(
        prefix=module.removesuffix(".rs").replace("/", "-") + "-", dir=folder,
    ))
    code = run(
        [
            "cargo", "mutants", "--workspace", "--file", module, "--shard", shard,
            "--all-features", "--cargo-arg=--locked",
            "--minimum-test-timeout", "120", "--timeout-multiplier", "3",
            "--build-timeout", "600", "--output", str(output),
        ],
        output / "run.log",
        env,
    )
    outcome = output / "mutants.out" / "outcomes.json"
    counts = mutant_counts(outcome) if outcome.is_file() else None
    error = None
    if counts is None:
        error = "cargo-mutants produced no outcomes.json; inspect run.log."
    elif sum(counts.values()) == 0:
        error = (
            "No mutants completed; inspect baseline/tool failure in run.log."
            if code else "No mutants tested; select a smaller shard denominator."
        )
    result = {
        "module": module, "shard": shard, "exit_code": code,
        "test_memory_mb": memory_mb if env else None,
        "counts": counts, "error": error,
    }
    row = (
        " | ".join(str(counts[key]) for key in ("caught", "missed", "timeout", "unviable"))
        if counts else "- | - | - | -"
    )
    cap = (
        f"each test binary is limited to {memory_mb} MiB of address space"
        if env else "no test memory cap (Linux only)"
    )
    publish(
        folder, result,
        f"## Scoped mutation testing\n\nShard: `{shard}`; tool exit: `{code}`; {cap}.\n\n"
        "| Module | Caught | Missed | Timeout | Unviable |\n| --- | ---: | ---: | ---: | ---: |\n"
        f"| `{module}` | {row} |\n\n"
        + (f"ERROR: {error}\n" if error else "See native `outcomes.json`, diffs and logs in the artifact.\n")
        + "\nMissed mutants and timeouts fail this nightly campaign, not PR checks. "
        "No aggregate mutation-score gate is applied. These results do not prove Azure parity.\n",
    )
    if counts is None or error:
        return code or 1
    return code or int(bool(counts["missed"] or counts["timeout"]))


def main() -> int:
    if sys.argv[1:2] == ["run-capped"]:
        # Cargo invokes this as `CARGO_TARGET_<host>_RUNNER <test binary> <args>`.
        run_capped(sys.argv[2], sys.argv[3:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", choices=("bolero", "mutants", "seed-fuzz-corpus", "prepare-fuzz-cache", "report-fuzz-issue", "toolchain"))
    args = parser.parse_args()
    if args.campaign == "toolchain":
        print(NIGHTLY_TOOLCHAIN)
        return 0
    if args.campaign == "seed-fuzz-corpus":
        seed_fuzz_corpus()
        return 0
    if args.campaign == "report-fuzz-issue":
        report_fuzz_issue(ROOT / "dist" / "quality" / "bolero")
        return 0
    if args.campaign == "prepare-fuzz-cache":
        ready = prepare_fuzz_cache(FUZZ_ROOT)
        if output := os.environ.get("GITHUB_OUTPUT"):
            with Path(output).open("a", encoding="utf-8") as handle:
                handle.write(f"has_corpus={'true' if ready else 'false'}\n")
        return 0
    folder = ROOT / "dist" / "quality" / args.campaign
    folder.mkdir(parents=True, exist_ok=True)
    try:
        return {"bolero": bolero, "mutants": mutants}[args.campaign](folder)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        publish(folder, {"error": str(error)}, f"## {args.campaign} failed\n\n{error}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
