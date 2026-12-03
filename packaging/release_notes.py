# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Extract one curated changelog section without contacting GitHub."""

import argparse
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
NUMBER = r"(?:0|[1-9][0-9]*)"
PRERELEASE = rf"(?:{NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = re.compile(rf"v{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{PRERELEASE}(?:\.{PRERELEASE})*)?")


def extract_notes(changelog, version):
    if not VERSION.fullmatch(version):
        raise ValueError(f"invalid release version {version!r}; expected vX.Y.Z or vX.Y.Z-prerelease")
    text = changelog.replace("\r\n", "\n").replace("\r", "\n")
    # Ignore commented examples when finding headings, but preserve their text in the output.
    visible = re.sub(r"<!--.*?(?:-->|\Z)", lambda match: re.sub(r"[^\n]", " ", match[0]), text, flags=re.S)
    headings = []
    fence = None
    offset = 0
    for line in visible.splitlines(keepends=True):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence:
            if re.fullmatch(rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*\n?", line):
                fence = None
        elif marker:
            fence = marker[1]
        else:
            heading = re.fullmatch(r"##[ \t]+(.+?)[ \t]*\n?", line)
            if heading:
                headings.append((heading[1], offset, offset + len(line)))
        offset += len(line)

    matches = [index for index, (title, _, _) in enumerate(headings) if title == f"[{version}]"]
    if not matches:
        raise ValueError(f"missing section ## [{version}] in changelog")
    if len(matches) != 1:
        raise ValueError(f"duplicate section ## [{version}] in changelog")
    index = matches[0]
    start = headings[index][2]
    end = headings[index + 1][1] if index + 1 < len(headings) else len(text)
    body = text[start:end].strip("\n")
    content = re.sub(r"<!--.*?(?:-->|\Z)", "", body, flags=re.S)
    content = re.sub(r"^#{1,6}[ \t]+.*$", "", content, flags=re.M)
    if not any(character.isalnum() for character in content):
        raise ValueError(f"empty section ## [{version}]; add a user-facing summary, not just headings or comments")
    return body + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="exact release tag, for example v0.3.1")
    parser.add_argument("--changelog", type=Path, default=ROOT / "CHANGELOG.md")
    parser.add_argument("--output", type=Path, help="write UTF-8 notes here instead of stdout")
    args = parser.parse_args(argv)
    try:
        notes = extract_notes(args.changelog.read_text(encoding="utf-8"), args.version)
        if args.output:
            args.output.write_text(notes, encoding="utf-8", newline="\n")
        else:
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
            sys.stdout.write(notes)
    except (OSError, UnicodeError, ValueError) as error:
        parser.exit(1, f"release notes: {error}\n")


if __name__ == "__main__":
    main()
