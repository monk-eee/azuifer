# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Run ADR-0069 campaigns; keep test-strength evidence separate from conformance."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = (
    "src/conditions.rs",
    "src/ranges.rs",
    "src/lease.rs",
    "src/files/lease.rs",
    "src/sas.rs",
    "src/auth.rs",
    "src/posix.rs",
    "src/table/filter.rs",
    "src/blob_query/sql/eval.rs",
    "src/files/sd.rs",
)


def run(command: list[str], log: Path) -> int:
    print("+ " + " ".join(command), flush=True)
    with log.open("w", encoding="utf-8") as output:
        result = subprocess.run(
            command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, check=False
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
    if selected:
        if selected not in targets:
            raise ValueError(f"Unknown Bolero target: {selected!r}")
        return [selected]
    return targets


def bolero(folder: Path) -> int:
    seconds = int(os.environ.get("FUZZ_SECONDS", "60"))
    if not 1 <= seconds <= 600:
        raise ValueError("FUZZ_SECONDS must be between 1 and 600")
    sanitizer = os.environ.get("FUZZ_SANITIZER", "address")
    if sanitizer not in ("address", "NONE"):
        raise ValueError("FUZZ_SANITIZER must be address or NONE")
    listing = folder / "discovery.log"
    if run(
        ["cargo", "+nightly", "bolero", "list", "--all-features", "--profile", "dev"],
        listing,
    ):
        raise RuntimeError(f"Bolero target discovery failed; see {listing}")
    targets = bolero_targets(
        listing.read_text(encoding="utf-8"), os.environ.get("FUZZ_TARGET", "")
    )
    outcomes = []
    try:
        for target in targets:
            code = run(
                [
                    "cargo", "+nightly", "bolero", "test", target,
                    "--all-features", "--sanitizer", sanitizer,
                    "-T", f"{seconds}s", "--timeout", "10s",
                    "--max-input-length", "4096",
                ],
                folder / f"{target.rsplit('::', 1)[-1]}.log",
            )
            outcomes.append({"target": target, "exit_code": code})
    finally:
        rows = "\n".join(f"| `{row['target']}` | {row['exit_code']} |" for row in outcomes)
        publish(
            folder, {"sanitizer": sanitizer, "seconds_per_target": seconds, "outcomes": outcomes},
            f"## Bolero fuzzing\n\nSanitizer: `{sanitizer}`; budget: {seconds}s per target.\n\n"
            "| Target | Exit code |\n| --- | ---: |\n" + rows
            + "\n\nA nonzero exit is a failure, not a sanitizer retry. "
            "For a confirmed native-dependency ASan build/link conflict, dispatch again "
            "with `fuzz_sanitizer=NONE`; LLVM coverage guidance remains enabled. "
            "Inspect logs and crash/corpus artifacts before triage. These results do not prove Azure parity.\n",
        )
    return int(any(row["exit_code"] for row in outcomes))


def mutation_scope(selected: str, shard: str, day: int) -> str:
    if selected and selected not in MODULES:
        raise ValueError(f"Module is outside the ADR-0069 allowlist: {selected!r}")
    match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", shard)
    if not match or not 1 <= int(match[1]) <= int(match[2]) <= 10000:
        raise ValueError("MUTATION_SHARD must be N/M with 1 <= N <= M <= 10000")
    return selected or MODULES[day % len(MODULES)]


def mutant_counts(path: Path) -> dict[str, int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    counts = {name: data[name] for name in ("caught", "missed", "timeout", "unviable")}
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError(f"Invalid cargo-mutants counts in {path}")
    return counts


def mutants(folder: Path) -> int:
    shard = os.environ.get("MUTATION_SHARD", "1/1")
    module = mutation_scope(
        os.environ.get("MUTATION_MODULE", ""), shard,
        datetime.now(timezone.utc).date().toordinal(),
    )
    output = Path(tempfile.mkdtemp(
        prefix=module.removesuffix(".rs").replace("/", "-") + "-", dir=folder,
    ))
    code = run(
        [
            "cargo", "mutants", "--file", module, "--shard", shard,
            "--all-features", "--cargo-arg=--locked",
            "--minimum-test-timeout", "120", "--timeout-multiplier", "3",
            "--build-timeout", "600", "--output", str(output),
        ],
        output / "run.log",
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
        "counts": counts, "error": error,
    }
    row = (
        " | ".join(str(counts[key]) for key in ("caught", "missed", "timeout", "unviable"))
        if counts else "- | - | - | -"
    )
    publish(
        folder, result,
        f"## Scoped mutation testing\n\nShard: `{shard}`; tool exit: `{code}`.\n\n"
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", choices=("bolero", "mutants"))
    args = parser.parse_args()
    folder = ROOT / "dist" / "quality" / args.campaign
    folder.mkdir(parents=True, exist_ok=True)
    try:
        return {"bolero": bolero, "mutants": mutants}[args.campaign](folder)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        publish(folder, {"error": str(error)}, f"## {args.campaign} failed\n\n{error}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
