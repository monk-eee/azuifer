# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Reject unchecked PR-body checklist lines from a GitHub event JSON file."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

UNCHECKED = re.compile(r"^\s*-\s*\[ \]")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "event_path",
        nargs="?",
        default=os.environ.get("GITHUB_EVENT_PATH"),
        help="GitHub event JSON file (defaults to GITHUB_EVENT_PATH)",
    )
    args = parser.parse_args(argv)
    if not args.event_path:
        parser.error("provide an event JSON file or set GITHUB_EVENT_PATH")

    try:
        event = json.loads(Path(args.event_path).read_text(encoding="utf-8"))
        if not isinstance(event, dict) or not isinstance(event.get("pull_request"), dict):
            raise ValueError("expected a pull_request object")
        body = event["pull_request"].get("body")
        if body is None:
            body = ""
        if not isinstance(body, str):
            raise ValueError("pull_request.body must be a string or null")
    except (OSError, ValueError) as error:
        print(f"PR hygiene could not read event: {error}", file=sys.stderr)
        return 2

    unchecked = [
        (number, line)
        for number, line in enumerate(body.splitlines(), start=1)
        if UNCHECKED.match(line)
    ]
    if unchecked:
        print("PR hygiene failed: unchecked PR-body checklist lines:", file=sys.stderr)
        for number, line in unchecked:
            # Quote untrusted content so control characters cannot become log commands.
            print(f"  line {number}: {json.dumps(line)}", file=sys.stderr)
        print(
            "Check completed items with [x], remove inapplicable items, or replace "
            "the whole checkbox item with 'N/A — <reason>' or 'Deferred to #<number>'. "
            "An explanation after an unchecked box still fails. "
            "Sign-off and no-credentials checks are always required.",
            file=sys.stderr,
        )
        return 1

    print("PR hygiene passed: no unchecked PR-body checklist lines.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
