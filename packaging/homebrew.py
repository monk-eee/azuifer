import argparse
import re
import tomllib
from pathlib import Path

if __package__:
    from . import release
else:
    import release

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPO = "monk-eee/azuifer"
SEMVER = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?"
)
GITHUB_REPO = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?/[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
)
CHECKSUM_LINE = re.compile(r"^([0-9a-f]{64}) [ *]([^\s*][^\r\n]*)$")
HOMEBREW_TARGETS = (
    ("macos", "arm", "aarch64-apple-darwin"),
    ("macos", "intel", "x86_64-apple-darwin"),
    ("linux", "arm", "aarch64-unknown-linux-musl"),
    ("linux", "intel", "x86_64-unknown-linux-musl"),
)


def parse_version(raw=None):
    if raw is None:
        return release.version()
    stripped = raw.strip()
    if stripped.startswith("v"):
        stripped = stripped[1:]
    if not SEMVER.fullmatch(stripped):
        raise ValueError(f"unsupported release version: {raw!r}")
    return stripped


def validate_repo(repository):
    normalized = repository.strip()
    if not GITHUB_REPO.fullmatch(normalized) or ".." in normalized:
        raise ValueError(f"invalid GitHub repository: {repository!r}")
    return normalized


def load_package_metadata():
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        package = tomllib.load(manifest)["package"]
    description = package["description"]
    license_expr = package["license"]
    if not isinstance(description, str) or not description.strip():
        raise ValueError("Cargo.toml package.description must be a non-empty string")
    if not isinstance(license_expr, str) or not license_expr.strip():
        raise ValueError("Cargo.toml package.license must be a non-empty string")
    return description.strip(), license_expr.strip()


def ruby_string(value):
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("#{", "\\#{")
    )
    if "\n" in escaped or "\r" in escaped:
        raise ValueError(f"multiline string is not allowed in formula metadata: {value!r}")
    return f'"{escaped}"'


def format_homebrew_license(spdx_expression):
    parts = [part.strip() for part in spdx_expression.split(" OR ")]
    if any(not part for part in parts):
        raise ValueError(f"unsupported SPDX license expression: {spdx_expression!r}")
    if len(parts) == 1:
        if " AND " in parts[0]:
            and_parts = [part.strip() for part in parts[0].split(" AND ")]
            if any(not part for part in and_parts):
                raise ValueError(f"unsupported SPDX license expression: {spdx_expression!r}")
            joined = ", ".join(ruby_string(part) for part in and_parts)
            return f"license all_of: [{joined}]"
        return f"license {ruby_string(parts[0])}"
    if any(" AND " in part for part in parts):
        raise ValueError(f"unsupported mixed SPDX license expression: {spdx_expression!r}")
    joined = ", ".join(ruby_string(part) for part in parts)
    return f"license any_of: [{joined}]"


def parse_checksums(path):
    entries = {}
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw_line.strip():
            continue
        match = CHECKSUM_LINE.fullmatch(raw_line)
        if not match:
            raise ValueError(f"{path.name}:{line_no}: malformed SHA256SUMS entry: {raw_line!r}")
        digest, filename = match.groups()
        if filename in entries:
            raise ValueError(f"{path.name}:{line_no}: duplicate checksum entry for {filename!r}")
        entries[filename] = digest
    if not entries:
        raise ValueError(f"{path.name}: checksum manifest is empty")
    return entries


def render_formula(release_version, checksums, repository=DEFAULT_REPO):
    ver = parse_version(release_version)
    repo = validate_repo(repository)
    description, license_expr = load_package_metadata()
    license_line = format_homebrew_license(license_expr)

    by_platform = {}
    missing = []
    for os_name, arch, target in HOMEBREW_TARGETS:
        asset = release.archive_name(ver, target)
        digest = checksums.get(asset)
        if digest is None:
            missing.append(asset)
            continue
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"invalid SHA-256 digest for {asset!r}: {digest!r}")
        url = f"https://github.com/{repo}/releases/download/v{ver}/{asset}"
        by_platform[(os_name, arch)] = (url, digest)

    if missing:
        raise ValueError(f"missing required Homebrew checksums: {', '.join(missing)}")

    lines = [
        "class Azuifer < Formula",
        f"  desc {ruby_string(description)}",
        f"  homepage {ruby_string(f'https://github.com/{repo}')}",
        f"  version {ruby_string(ver)}",
        f"  {license_line}",
        "",
    ]

    for os_name in ("macos", "linux"):
        lines.append(f"  on_{os_name} do")
        for arch in ("arm", "intel"):
            url, digest = by_platform[(os_name, arch)]
            lines.append(f"    on_{arch} do")
            lines.append(f"      url {ruby_string(url)}")
            lines.append(f"      sha256 {ruby_string(digest)}")
            lines.append("    end")
        lines.append("  end")
        lines.append("")

    lines.extend(
        [
            "  def install",
            '    bin.install "azuifer"',
            "  end",
            "",
            "  test do",
            '    assert_match "azuifer #{version}", shell_output("#{bin}/azuifer --version")',
            "  end",
            "end",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Render the deterministic Homebrew formula for an Azuifer release."
    )
    parser.add_argument(
        "--version",
        help="Release version or tag (e.g. v0.1.0 or 0.1.0); defaults to Cargo.toml.",
    )
    parser.add_argument(
        "--checksums",
        type=Path,
        required=True,
        help="Path to the release SHA256SUMS manifest.",
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPO,
        help=f"GitHub owner/repo hosting the release assets (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional output path for azuifer.rb; prints to stdout when omitted.",
    )
    args = parser.parse_args(argv)
    try:
        release_version = parse_version(args.version)
        checksums = parse_checksums(args.checksums)
        formula = render_formula(release_version, checksums, args.repo)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(formula, encoding="utf-8", newline="\n")
        else:
            print(formula, end="")
    except (OSError, ValueError) as error:
        parser.exit(1, f"homebrew: {error}\n")


if __name__ == "__main__":
    main()
