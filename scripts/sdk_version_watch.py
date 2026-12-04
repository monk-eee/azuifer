# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Weekly GA SDK/CLI API-version drift watch helper (ADR-0079).

Subcommands:

* ``probe``: starts strict-mode Azuifer behind a lightweight stdlib loopback HTTP
  reverse proxy across all five services, runs a client command against the proxy
  ports, captures every ``x-ms-version`` request header + upstream HTTP status /
  ``x-ms-error-code`` (plus ``GET /_admin/requests`` rejections), and writes a
  JSON observation file.
* ``analyze``: compares one or more observation JSON files against
  ``crates/azuifer-core/specs/versions.json`` and emits a deterministic JSON summary and Markdown
  report flagging any ``x-ms-version`` above ``strict_max``, unpublished version,
  or strict version rejection.
* ``sync-issue``: opens or updates one deduplicated ``[api-version-drift]`` GitHub
  issue via ``gh`` when drift is present, avoiding duplicate issues or noisy
  unchanged-fingerprint comments.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VERSIONS_FILE = ROOT / "crates" / "azuifer-core" / "specs" / "versions.json"
SERVICES = ("blob", "dfs", "queue", "table", "file")
DEFAULT_PROXY_PORTS = {
    "blob": 10000,
    "queue": 10001,
    "table": 10002,
    "dfs": 10003,
    "file": 10004,
}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VERSION_REJECT_CODES = frozenset({"InvalidHeaderValue", "UnsupportedRestVersion"})
ISSUE_TITLE_PREFIX = "[api-version-drift]"
FINGERPRINT_MARKER_RE = re.compile(r"<!--\s*api-version-drift-fingerprint:\s*([0-9a-f]+)\s*-->")


def _parse_proxy_ports(raw: str | None) -> dict[str, int]:
    ports = dict(DEFAULT_PROXY_PORTS)
    if not raw:
        return ports
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        service, sep, port_str = entry.partition("=")
        service = service.strip().lower()
        if not sep or service not in SERVICES:
            raise ValueError(f"invalid --proxy-ports entry {entry!r}")
        ports[service] = int(port_str.strip())
    return ports


def _extract_table_error_code(body: bytes) -> str | None:
    if not body:
        return None
    try:
        payload = json.loads(body.decode("utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return None
    if isinstance(payload, dict):
        odata = payload.get("odata.error")
        if isinstance(odata, dict) and isinstance(odata.get("code"), str):
            return odata["code"]
    return None


class RecordingProxy:
    """Minimal loopback HTTP/1.1 reverse proxy that records ``x-ms-version`` headers."""

    def __init__(
        self,
        service: str,
        listen_port: int,
        upstream_url: str,
        sink: list[dict[str, Any]],
        lock: threading.Lock,
    ) -> None:
        parsed = urllib.parse.urlsplit(upstream_url)
        self.service = service
        self.upstream_host = parsed.hostname or "127.0.0.1"
        self.upstream_port = parsed.port or 80
        self.sink = sink
        self.lock = lock
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _forward(self) -> None:
                content_length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(content_length) if content_length > 0 else b""
                sent_version = self.headers.get("x-ms-version", "").strip()
                forward_headers: dict[str, str] = {}
                for key, value in self.headers.items():
                    if key.lower() in {"connection", "keep-alive", "proxy-connection", "transfer-encoding"}:
                        continue
                    forward_headers[key] = value
                forward_headers["Connection"] = "close"

                conn = http.client.HTTPConnection(proxy.upstream_host, proxy.upstream_port, timeout=30)
                try:
                    conn.request(self.command, self.path, body=body, headers=forward_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    resp_headers = resp.getheaders()
                    status = resp.status
                    reason = resp.reason
                finally:
                    conn.close()

                error_code = None
                for key, value in resp_headers:
                    if key.lower() == "x-ms-error-code":
                        error_code = value
                        break
                if error_code is None and proxy.service == "table" and status >= 400:
                    error_code = _extract_table_error_code(resp_body)

                with proxy.lock:
                    proxy.sink.append(
                        {
                            "service": proxy.service,
                            "method": self.command,
                            "path": self.path.split("?", 1)[0],
                            "sent_version": sent_version,
                            "status": status,
                            "error_code": error_code,
                        }
                    )

                self.send_response(status, reason)
                has_length = False
                for key, value in resp_headers:
                    low = key.lower()
                    if low in {"transfer-encoding", "connection", "keep-alive"}:
                        continue
                    if low == "content-length":
                        has_length = True
                    self.send_header(key, value)
                if not has_length and self.command != "HEAD":
                    self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp_body)

            do_GET = _forward
            do_HEAD = _forward
            do_PUT = _forward
            do_POST = _forward
            do_PATCH = _forward
            do_DELETE = _forward
            do_OPTIONS = _forward

        self.server = ThreadingHTTPServer(("127.0.0.1", listen_port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _start_azuifer(binary: str, services: tuple[str, ...]) -> tuple[subprocess.Popen[str], dict[str, str]]:
    cmd = [
        binary,
        "serve",
        "--in-memory",
        "--port",
        "0",
        "--admin-port",
        "0",
        "--queue-port",
        "0",
        "--table-port",
        "0",
        "--dfs-port",
        "0",
        "--file-port",
        "0",
        "--services",
        ",".join(services),
        "--hns-accounts",
        "devstoreaccount1",
        "--versioning-accounts",
        "devstoreaccount1",
        "--request-log-size",
        "1000",
        "--shutdown-on-stdin-eof",
    ]
    env = {k: v for k, v in os.environ.items() if not k.startswith("AZUIFER_")}
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        text=True,
    )
    urls: dict[str, str] = {}
    assert proc.stdout is not None
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("azuifer exited during startup")
        key, sep, value = line.strip().partition("_url=")
        if sep:
            urls[key] = value
            if key == "admin":
                break
    if "admin" not in urls:
        proc.kill()
        raise RuntimeError("timed out waiting for azuifer admin_url")
    return proc, urls


def _fetch_admin_requests(admin_url: str) -> list[dict[str, Any]]:
    url = f"{admin_url.rstrip('/')}/_admin/requests?limit=1000"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, OSError):
        return []
    requests_list = payload.get("requests")
    return requests_list if isinstance(requests_list, list) else []


def run_probe(args: argparse.Namespace) -> int:
    proxy_ports = _parse_proxy_ports(args.proxy_ports)
    services = tuple(s.strip().lower() for s in args.services.split(",") if s.strip())
    for service in services:
        if service not in SERVICES:
            raise ValueError(f"unknown service {service!r}")

    proc, upstream_urls = _start_azuifer(args.binary, services)
    captured: list[dict[str, Any]] = []
    lock = threading.Lock()
    proxies: list[RecordingProxy] = []
    try:
        proxy_urls: dict[str, str] = {}
        for service in services:
            proxy = RecordingProxy(service, proxy_ports[service], upstream_urls[service], captured, lock)
            proxy.start()
            proxies.append(proxy)
            proxy_urls[service] = f"http://127.0.0.1:{proxy.port}"

        probe_env = dict(os.environ)
        for service, url in proxy_urls.items():
            probe_env[f"AZUIFER_WATCH_{service.upper()}_URL"] = url
            probe_env[f"AZUIFER_WATCH_{service.upper()}_UPSTREAM_URL"] = upstream_urls[service]
        probe_env["AZUIFER_WATCH_ADMIN_URL"] = upstream_urls["admin"]

        command = list(args.command)
        if command and command[0] == "--":
            command = command[1:]
        if not command:
            raise ValueError("probe requires a client command after `--`")

        completed = subprocess.run(command, env=probe_env, check=False)
        admin_requests = _fetch_admin_requests(upstream_urls["admin"])
    finally:
        for proxy in proxies:
            proxy.stop()
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()

    observations = [
        {
            "client": args.client,
            "package_version": args.package_version,
            "service": row["service"],
            "sent_version": row["sent_version"],
            "status": row["status"],
            "error_code": row["error_code"],
            "method": row["method"],
            "path": row["path"],
        }
        for row in captured
        if row["sent_version"]
    ]
    admin_version_rejections = [
        {
            "service": row.get("service"),
            "status": row.get("status"),
            "error_code": row.get("error_code"),
            "operation": row.get("operation"),
            "path": row.get("path"),
        }
        for row in admin_requests
        if row.get("status") == 400 and row.get("error_code") in VERSION_REJECT_CODES
    ]

    output_payload = {
        "client": args.client,
        "package_version": args.package_version,
        "exit_code": completed.returncode,
        "expected_services": list(services),
        "observations": observations,
        "admin_version_rejections": admin_version_rejections,
    }
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(output_payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"probed {args.client} ({args.package_version}): exit={completed.returncode}, "
        f"captured={len(observations)} requests with x-ms-version, "
        f"admin_rejections={len(admin_version_rejections)}"
    )
    return 0


def analyze_observations(
    versions_policy: dict[str, Any],
    observation_files: list[dict[str, Any]],
) -> dict[str, Any]:
    published = set(versions_policy.get("published", []))
    services_policy = versions_policy.get("services", {})

    rows: list[dict[str, Any]] = []
    drift_findings: list[dict[str, Any]] = []
    probe_warnings: list[dict[str, Any]] = []
    seen_drift_keys: set[tuple[str, str, str, str]] = set()
    seen_summary_keys: set[tuple[str, str, str, str]] = set()

    for bundle in observation_files:
        client = str(bundle.get("client", "unknown"))
        pkg_version = str(bundle.get("package_version", "unknown"))
        exit_code = int(bundle.get("exit_code", 0))
        obs_list = bundle.get("observations", [])
        observed_services: set[str] = set()

        for raw in obs_list:
            service = str(raw.get("service", "")).lower()
            sent = str(raw.get("sent_version", "")).strip()
            status = int(raw.get("status", 0))
            error_code = raw.get("error_code")
            if service not in services_policy or not sent:
                continue
            observed_services.add(service)
            strict_max = str(services_policy[service]["strict_max"])
            baseline = str(services_policy[service]["baseline"])
            valid_date = bool(DATE_RE.match(sent))
            above_strict_max = valid_date and sent > strict_max
            unpublished = valid_date and sent not in published
            version_rejected = (
                status == 400
                and (error_code in VERSION_REJECT_CODES)
                and (above_strict_max or unpublished or not valid_date)
            )
            reasons: list[str] = []
            if above_strict_max:
                reasons.append(f"sent_version {sent} > strict_max {strict_max}")
            if unpublished:
                reasons.append(f"sent_version {sent} is not in crates/azuifer-core/specs/versions.json published list")
            if not valid_date:
                reasons.append(f"malformed x-ms-version {sent!r}")
            if version_rejected:
                reasons.append(f"strict mode rejected request with HTTP {status} ({error_code})")

            summary_key = (client, pkg_version, service, sent)
            if summary_key not in seen_summary_keys:
                seen_summary_keys.add(summary_key)
                rows.append(
                    {
                        "client": client,
                        "package_version": pkg_version,
                        "service": service,
                        "sent_version": sent,
                        "baseline": baseline,
                        "strict_max": strict_max,
                        "status": status,
                        "error_code": error_code,
                        "drifted": bool(reasons),
                        "reasons": reasons,
                    }
                )
            elif reasons:
                for row in rows:
                    if (row["client"], row["package_version"], row["service"], row["sent_version"]) == summary_key:
                        row["drifted"] = True
                        for reason in reasons:
                            if reason not in row["reasons"]:
                                row["reasons"].append(reason)
                        if status == 400 and error_code in VERSION_REJECT_CODES:
                            row["status"] = status
                            row["error_code"] = error_code

            if reasons:
                drift_key = (client, service, sent, error_code or "")
                if drift_key not in seen_drift_keys:
                    seen_drift_keys.add(drift_key)
                    drift_findings.append(
                        {
                            "client": client,
                            "package_version": pkg_version,
                            "service": service,
                            "sent_version": sent,
                            "strict_max": strict_max,
                            "status": status,
                            "error_code": error_code,
                            "reasons": reasons,
                        }
                    )

        if exit_code != 0 and not any(f["client"] == client for f in drift_findings):
            probe_warnings.append(
                {
                    "client": client,
                    "package_version": pkg_version,
                    "exit_code": exit_code,
                    "detail": "probe command exited non-zero without recording an x-ms-version above strict_max",
                }
            )
        expected_services = [str(s).lower() for s in bundle.get("expected_services", [])]
        missing = sorted(set(expected_services) - observed_services)
        if missing:
            probe_warnings.append(
                {
                    "client": client,
                    "package_version": pkg_version,
                    "exit_code": exit_code,
                    "detail": f"no x-ms-version observed for expected service(s): {', '.join(missing)}",
                }
            )

    rows.sort(key=lambda r: (r["service"], r["client"], r["sent_version"]))
    drift_findings.sort(key=lambda f: (f["service"], f["sent_version"], f["client"]))

    fingerprint_pairs = sorted({(f["service"], f["sent_version"]) for f in drift_findings})
    fingerprint = hashlib.sha256(
        json.dumps(fingerprint_pairs, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]

    drifted_services: dict[str, list[str]] = defaultdict(list)
    for service, sent in fingerprint_pairs:
        drifted_services[service].append(sent)

    return {
        "has_drift": bool(drift_findings),
        "fingerprint": fingerprint,
        "drifted_services": dict(sorted(drifted_services.items())),
        "drift_findings": drift_findings,
        "probe_warnings": probe_warnings,
        "observations": rows,
        "policy_strict_max": {
            service: str(info["strict_max"]) for service, info in sorted(services_policy.items())
        },
    }


def render_markdown_report(analysis: dict[str, Any], run_url: str | None = None) -> str:
    lines: list[str] = [
        f"<!-- api-version-drift-fingerprint: {analysis['fingerprint']} -->",
        "# Azure Storage SDK/CLI API-Version Drift Watch",
        "",
    ]
    if run_url:
        lines.append(f"- Workflow run: {run_url}")
    status_text = (
        f"DRIFT DETECTED ({len(analysis['drift_findings'])} finding(s))"
        if analysis["has_drift"]
        else "No API-version drift detected (all observed GA clients fit `crates/azuifer-core/specs/versions.json`)"
    )
    lines.append(f"- Result: **{status_text}**")
    lines.append("")

    if analysis["has_drift"]:
        lines.extend(
            [
                "## Drift findings",
                "",
                "| Service | Client | Package version | Sent `x-ms-version` | Current `strict_max` | HTTP status | Error code |",
                "| --- | --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for item in analysis["drift_findings"]:
            err = item["error_code"] or "—"
            lines.append(
                f"| `{item['service']}` | {item['client']} | `{item['package_version']}` | "
                f"**`{item['sent_version']}`** | `{item['strict_max']}` | {item['status']} | `{err}` |"
            )
        lines.extend(
            [
                "",
                "## Next steps",
                "",
                "Follow [docs/compatibility/raising-api-version-ceilings.md](docs/compatibility/raising-api-version-ceilings.md) ([ADR-0079](docs/adr.d/0079-api-version-drift-watch-and-ceiling-bumps.md)):",
                "1. Review the Azure Storage REST API delta between current `strict_max` and the new GA version(s).",
                "2. Record targeted live-Azure cassettes only for operations whose wire contract changed.",
                "3. Update `crates/azuifer-core/specs/versions.json` (`published` + affected `strict_max`) and gate only real wire-semantic changes with `azuifer_core::versions::feature_enabled(...)`.",
                "4. Pass the full 5-SDK/CLI/AzCopy CI gate and cut a patch release.",
                "",
            ]
        )

    lines.extend(
        [
            "## Observed latest GA client versions",
            "",
            "| Service | Current `strict_max` | Client | Package version | Observed `x-ms-version` | Status |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for row in analysis["observations"]:
        marker = "DRIFT" if row["drifted"] else "ok"
        lines.append(
            f"| `{row['service']}` | `{row['strict_max']}` | {row['client']} | "
            f"`{row['package_version']}` | `{row['sent_version']}` | {marker} ({row['status']}) |"
        )
    if not analysis["observations"]:
        lines.append("| — | — | — | — | — | no observations recorded |")
    lines.append("")

    if analysis["probe_warnings"]:
        lines.extend(["## Probe warnings (non-drift)", ""])
        for warn in analysis["probe_warnings"]:
            lines.append(
                f"- **{warn['client']}** (`{warn['package_version']}`, exit {warn['exit_code']}): {warn['detail']}"
            )
        lines.append("")

    return "\n".join(lines)


def build_issue_title(analysis: dict[str, Any]) -> str:
    parts = [
        f"{service}->{max(versions)}"
        for service, versions in sorted(analysis["drifted_services"].items())
    ]
    summary = ", ".join(parts) if parts else "new client version detected"
    return f"{ISSUE_TITLE_PREFIX} {summary}"


def extract_fingerprint(issue_body: str | None) -> str | None:
    if not issue_body:
        return None
    match = FINGERPRINT_MARKER_RE.search(issue_body)
    return match.group(1) if match else None


def _run_gh(args: list[str], stdin_text: str | None = None) -> str:
    result = subprocess.run(
        ["gh", *args],
        input=stdin_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args)} failed (exit {result.returncode}): {result.stderr.strip()}")
    return result.stdout


def sync_drift_issue(
    analysis: dict[str, Any],
    markdown_body: str,
    repo: str | None = None,
    dry_run: bool = False,
    gh_runner=_run_gh,
) -> dict[str, Any]:
    if not analysis.get("has_drift"):
        return {"action": "noop", "reason": "no drift detected"}

    title = build_issue_title(analysis)
    repo_flags = ["--repo", repo] if repo else []
    raw = gh_runner(
        [
            "issue",
            "list",
            *repo_flags,
            "--state",
            "open",
            "--search",
            f'"{ISSUE_TITLE_PREFIX}" in:title',
            "--json",
            "number,title,body",
            "--limit",
            "20",
        ],
        None,
    )
    existing_issues = json.loads(raw) if raw.strip() else []
    matching = [
        item
        for item in existing_issues
        if isinstance(item, dict) and str(item.get("title", "")).startswith(ISSUE_TITLE_PREFIX)
    ]

    if not matching:
        if dry_run:
            return {"action": "would_create", "title": title}
        created = gh_runner(
            ["issue", "create", *repo_flags, "--title", title, "--body-file", "-"],
            markdown_body,
        ).strip()
        return {"action": "created", "title": title, "url": created}

    target = sorted(matching, key=lambda item: int(item["number"]))[0]
    number = str(target["number"])
    prior_fp = extract_fingerprint(target.get("body"))
    new_fp = analysis["fingerprint"]
    fingerprint_changed = prior_fp != new_fp

    if dry_run:
        return {
            "action": "would_update",
            "number": int(number),
            "title": title,
            "fingerprint_changed": fingerprint_changed,
        }

    gh_runner(
        ["issue", "edit", number, *repo_flags, "--title", title, "--body-file", "-"],
        markdown_body,
    )
    if fingerprint_changed:
        comment = (
            f"Updated drift findings (`fingerprint={new_fp}`): "
            + ", ".join(
                f"`{service}` -> `{', '.join(versions)}`"
                for service, versions in sorted(analysis["drifted_services"].items())
            )
            + "."
        )
        gh_runner(["issue", "comment", number, *repo_flags, "--body", comment], None)

    return {
        "action": "updated",
        "number": int(number),
        "title": title,
        "fingerprint_changed": fingerprint_changed,
    }


def run_analyze(args: argparse.Namespace) -> int:
    versions_policy = json.loads(Path(args.versions).read_text(encoding="utf-8"))
    bundles: list[dict[str, Any]] = []
    for path_str in args.observations:
        path = Path(path_str)
        if path.is_dir():
            for child in sorted(path.rglob("*.json")):
                bundles.append(json.loads(child.read_text(encoding="utf-8")))
        else:
            bundles.append(json.loads(path.read_text(encoding="utf-8")))

    analysis = analyze_observations(versions_policy, bundles)
    report = render_markdown_report(analysis, run_url=args.run_url)

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(analysis, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        out = Path(args.markdown_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    if args.fail_on_drift and analysis["has_drift"]:
        return 2
    return 0


def run_sync_issue(args: argparse.Namespace) -> int:
    analysis = json.loads(Path(args.analysis).read_text(encoding="utf-8"))
    markdown = Path(args.markdown).read_text(encoding="utf-8")
    outcome = sync_drift_issue(analysis, markdown, repo=args.repo, dry_run=args.dry_run)
    print(json.dumps(outcome))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SDK/CLI API-version drift watch helper (ADR-0079)")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    probe = sub.add_parser("probe", help="Run a client command behind a header-recording loopback proxy")
    probe.add_argument("--binary", required=True, help="Path to the azuifer binary")
    probe.add_argument("--client", required=True, help="Client label (e.g. python-sdk, dotnet-sdk)")
    probe.add_argument("--package-version", required=True, help="Installed GA client package version summary")
    probe.add_argument("--services", default=",".join(SERVICES), help="Comma-separated services to expose")
    probe.add_argument(
        "--proxy-ports",
        default=None,
        help="Optional service=port overrides (defaults: blob=10000,queue=10001,table=10002,dfs=10003,file=10004)",
    )
    probe.add_argument("--output", required=True, help="Path to write JSON observation bundle")
    probe.add_argument("command", nargs=argparse.REMAINDER, help="Client command after `--`")
    probe.set_defaults(func=run_probe)

    analyze = sub.add_parser("analyze", help="Compare observation JSON bundles against crates/azuifer-core/specs/versions.json")
    analyze.add_argument("--versions", default=str(DEFAULT_VERSIONS_FILE), help="Path to crates/azuifer-core/specs/versions.json")
    analyze.add_argument("--observations", nargs="+", required=True, help="Observation JSON files or directories")
    analyze.add_argument("--json-out", default=None, help="Path to write JSON analysis summary")
    analyze.add_argument("--markdown-out", default=None, help="Path to write Markdown report")
    analyze.add_argument("--run-url", default=None, help="Optional GitHub Actions run URL")
    analyze.add_argument("--fail-on-drift", action="store_true", help="Exit 2 when drift is detected")
    analyze.set_defaults(func=run_analyze)

    sync = sub.add_parser("sync-issue", help="Create or update one deduplicated [api-version-drift] GitHub issue")
    sync.add_argument("--analysis", required=True, help="Path to JSON analysis summary from `analyze`")
    sync.add_argument("--markdown", required=True, help="Path to Markdown report from `analyze`")
    sync.add_argument("--repo", default=None, help="Optional owner/repo override")
    sync.add_argument("--dry-run", action="store_true", help="Report intended GitHub action without writing")
    sync.set_defaults(func=run_sync_issue)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
