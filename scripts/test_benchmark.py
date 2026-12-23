# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Deterministic benchmark/report checks and an opt-in real-binary smoke test."""

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import benchmark, benchmark_commit_tail, benchmark_parallel, benchmark_workloads as workload
else:
    import benchmark
    import benchmark_commit_tail
    import benchmark_parallel
    import benchmark_workloads as workload

SCRIPT = Path(__file__).with_name("benchmark.py").resolve()
COMMIT = "a" * 40


def run_cli(*args):
    return subprocess.run([sys.executable, "-B", SCRIPT, *args], capture_output=True,
                          encoding="utf-8", timeout=90)


def report():
    operations = {
        op: benchmark.summarize(
            [1_000_000] * (16 if op in workload.PARALLEL_OPERATIONS else 2),
            2 * 1024 * 1024 if op.endswith("_stream")
            else len(workload.BLOCK) if op in workload.PARALLEL_OPERATIONS else 0,
            elapsed_ns=2_000_000,
        )
        for op in benchmark.OPERATIONS
    }
    return {
        "schema_version": 4,
        "commit_sha": COMMIT,
        "azuifer_version": "0.2.0",
        "binary_sha256": "b" * 64,
        "platform": {
            "system": "Linux", "release": "test", "version": "test", "arch": "x86_64",
            "processor": "test", "logical_cpus": 4, "python": "3.13.0", "rss_source": "ru_maxrss_kib",
        },
        "parameters": {
            "api_version": "2023-11-03", "server_threads": 2, "warmup_iterations": 1,
            "measured_iterations": 2, "stream_iterations": 2, "stream_bytes": 2 * 1024 * 1024,
            "parallel_workers": 8, "parallel_block_bytes": len(workload.BLOCK),
            "memory_limit_mib": 64, "peak_rss_limits_kib": {"persistent": 12_500, "in_memory": 30_000},
        },
        "modes": {
            "persistent": {"peak_rss_kib": 10_000, "operations": operations},
            "in_memory": {"peak_rss_kib": 20_000, "operations": copy.deepcopy(operations)},
        },
    }


class BenchmarkTests(unittest.TestCase):
    def test_retirement_probe_distinguishes_live_and_leftover_extents(self):
        with tempfile.TemporaryDirectory() as tmp:
            content = Path(tmp)
            for name in ("extent-worker", "extent-block", "extent-old", "incoming-private"):
                (content / name).touch()
            self.assertEqual(benchmark_commit_tail.retired_extents(content, 1), 1)
            (content / "extent-old").unlink()
            self.assertEqual(benchmark_commit_tail.retired_extents(content, 1), 0)
            (content / "extent-block").unlink()
            with self.assertRaisesRegex(ValueError, "missing live extents"):
                benchmark_commit_tail.retired_extents(content, 1)

    def test_commit_attribution_follows_http_order_not_independent_stage_percentiles(self):
        events = []

        def emit(stage, ms):
            events.append(json.dumps(dict(target="azuifer_blob::commit_tail",
                                          fields=dict(stage=stage, elapsed_ns=ms * 1_000_000))))

        def sync():
            emit("upload_rename", 1)
            emit("upload_sync", 2)

        sync()  # worker setup
        for i in range(101):  # warmup then 100 measured; slowest HTTP requests are first and last
            sync()
            emit("writer_wait", 7)
            emit("stage_commit", 4)
            emit("writer_wait", 0)
            emit("list_metadata", 1)
            emit("list_commit", 30 if i == 1 else 2)
            emit("list_unlink", 60 if i == 100 else 3)
        http = [ms * 1_000_000 for ms in [50] + [10] * 98 + [70]]
        stages = benchmark_commit_tail.stages(events, http, 1, 1)
        self.assertEqual(stages["list_commit"]["http_tail_mean_ms"], 16)
        self.assertEqual(stages["list_unlink"]["http_tail_mean_ms"], 31.5)
        self.assertEqual(stages["http_tail"], dict(samples=2, mean_ms=60, residual_mean_ms=11.5))
        with self.assertRaisesRegex(ValueError, "list_unlink: expected"):
            benchmark_commit_tail.stages(events[:-1], http, 1, 1)

    def test_summary_uses_total_time_and_nearest_rank_for_small_and_large_samples(self):
        samples_ns = [n * 1_000_000 for n in range(100, 0, -1)]
        result = benchmark.summarize(samples_ns, 2 * 1024 * 1024)
        self.assertEqual(result["latency_ms"], {"p50": 50.0, "p95": 95.0, "p99": 99.0})
        self.assertAlmostEqual(result["ops_per_second"], 100 / 5.05)
        self.assertAlmostEqual(result["mib_per_second"], 200 / 5.05)
        result = benchmark.summarize([2_000_000, 1_000_000])
        self.assertEqual(result["latency_ms"], {"p50": 1.0, "p95": 2.0, "p99": 2.0})
        self.assertIsNone(result["mib_per_second"])

    def test_parallel_throughput_uses_wave_time_without_changing_request_percentiles(self):
        samples = [1_000_000_000] * 8
        result = benchmark.summarize(samples, workload.MIB, elapsed_ns=1_250_000_000)
        self.assertEqual(result["elapsed_ns"], 1_250_000_000)
        self.assertEqual(result["ops_per_second"], 6.4)
        self.assertEqual(result["mib_per_second"], 6.4)
        self.assertEqual(result["latency_ms"], {"p50": 1000, "p95": 1000, "p99": 1000})
        for elapsed in (0, -1, True):
            with self.subTest(elapsed=elapsed), self.assertRaisesRegex(ValueError, "elapsed time"):
                benchmark.summarize(samples, elapsed_ns=elapsed)

    def test_eight_client_comparison_reports_a_size_that_is_slower_than_the_tolerance(self):
        old, new = {("put", 64): 100, ("get", 64): 100}, {("put", 64): 90, ("get", 64): 40}
        rows = benchmark_parallel.compare([(old, new), (old, {**new, ("put", 64): 84})], 15)
        self.assertEqual([(row[0], row[-1]) for row in rows], [("put", False), ("get", True)])

    def test_schema_rejects_bad_versions_missing_operations_and_invalid_data(self):
        benchmark.validate(json.loads(json.dumps(report(), allow_nan=False)))
        for name, modify, error in (
            ("version", lambda r: r.update(schema_version=True), "schema_version"),
            ("mode", lambda r: r["modes"].pop("persistent"), "both benchmark modes"),
            ("RSS", lambda r: r["modes"]["in_memory"].update(peak_rss_kib=0), "peak RSS"),
            ("operation", lambda r: r["modes"]["persistent"]["operations"].pop("dfs.create"),
             "incomplete operations"),
            ("throughput", lambda r: r["modes"]["persistent"]["operations"]["table.batch"].update(
                ops_per_second=float("nan")), "invalid sample count or throughput"),
            ("percentile", lambda r: r["modes"]["persistent"]["operations"]["table.batch"]["latency_ms"].update(
                p99=0.1), "invalid percentiles"),
        ):
            with self.subTest(name=name):
                invalid = report()
                modify(invalid)
                with self.assertRaisesRegex(ValueError, error):
                    benchmark.validate(invalid)

    def test_previous_reports_are_not_comparable_to_parallel_runs(self):
        for version in (1, 2, 3):
            old = report()
            old["schema_version"] = version
            for mode in old["modes"].values():
                mode["operations"].pop("admin.checkpoint_restore")
                if version == 1:
                    for name in ("blob.query_sql", "admin.reset_reseed"):
                        mode["operations"].pop(name)
            with self.subTest(version=version):
                with self.assertRaisesRegex(ValueError, "baseline: expected benchmark schema_version 4"):
                    benchmark.compare(old, report(), 10, 15, 15)

    def test_parallel_wave_propagates_worker_failure_without_publishing_partial_measurements(self):
        parent = mock.Mock(measuring=True, samples={op: [] for op in workload.PARALLEL_OPERATIONS})
        workers = [mock.Mock() for _ in range(2)]
        with mock.patch.object(workload, "Workloads", side_effect=workers):
            parallel = workload.ParallelWorkloads(parent, {}, b"", 2)

        def action(index, client):
            if index == 0:
                raise ValueError("worker refused request")

        try:
            with self.assertRaisesRegex(ValueError, "worker refused request"):
                parallel.wave(("blob.put_block_parallel",), action)
            self.assertEqual(parent.samples["blob.put_block_parallel"], [])
            self.assertEqual(parallel.wall_ns["blob.put_block_parallel"], 0)
        finally:
            parallel.close()

    def test_large_parallel_payload_is_sent_and_recorded_without_changing_the_default(self):
        parent = mock.Mock(measuring=False)
        with mock.patch.object(workload, "Workloads", return_value=mock.Mock()):
            parallel = workload.ParallelWorkloads(parent, {}, b"", 2, 8 * workload.MIB)
        try:
            for index in range(2):
                payload = parallel.payload(index, 3)
                self.assertEqual(len(payload), 8 * workload.MIB)
                self.assertEqual(payload[:2], bytes((3, index)))
                self.assertEqual(payload[2:], (workload.BLOCK * 128)[2:])
                sent = parent.call.call_args_list[2 + index]
                self.assertEqual(len(sent.kwargs["body"]), 8 * workload.MIB)
        finally:
            parallel.close()
        args = mock.Mock(quick=True, warmup=None, iterations=None, stream_iterations=None,
                         stream_mib=None, max_in_memory_rss_mib=None, max_persistent_rss_mib=128,
                         parallel_workers=8)
        for size in (0, 8193):
            args.parallel_block_kib = size
            with self.assertRaisesRegex(ValueError, "parallel block size"):
                benchmark.settings(args)
        args.parallel_block_kib = 8192
        parameters = benchmark.settings(args)
        self.assertEqual(parameters["parallel_block_bytes"], 8 * workload.MIB)
        self.assertGreaterEqual(parameters["memory_limit_mib"], 4 * 8 * 8)
        self.assertEqual(report()["parameters"]["parallel_block_bytes"], len(workload.BLOCK))

    def test_new_workloads_are_part_of_every_report(self):
        for name in ("blob.query_sql", "admin.reset_reseed", "admin.checkpoint_restore"):
            self.assertIn(name, benchmark.OPERATIONS)
            missing = report()
            missing["modes"]["in_memory"]["operations"].pop(name)
            with self.assertRaisesRegex(ValueError, "incomplete operations"):
                benchmark.validate(missing)

    def test_query_result_decoder_reads_the_avro_container_and_refuses_errors(self):
        def long(value):
            n, out = (value << 1) ^ (value >> 63), b""
            while n >= 0x80:
                out, n = out + bytes([(n & 0x7F) | 0x80]), n >> 7
            return out + bytes([n])

        def chunk(value):
            return long(len(value)) + value

        sync = b"s" * 16
        head = b"Obj\x01" + long(1) + chunk(b"avro.schema") + chunk(b"[]") + long(0) + sync

        def block(kind, *fields):
            record = long(kind) + b"".join(fields)
            return long(1) + chunk(record) + sync

        stream = head + block(0, chunk(b"a,b\n")) + block(2, long(5), long(9)) + block(0, chunk(b"c,d\n")) + block(3, long(9))
        self.assertEqual(workload.query_result(stream), (b"a,b\nc,d\n", 9))
        with self.assertRaisesRegex(ValueError, "error record"):
            workload.query_result(head + block(1, b"\x00", chunk(b"n"), chunk(b"d"), long(0)))
        with self.assertRaisesRegex(ValueError, "not an Avro"):
            workload.query_result(b"nope")

    def test_cli_fails_a_regression_and_honors_each_tolerance(self):
        baseline = report()
        current = copy.deepcopy(baseline)
        current["commit_sha"] = "c" * 40
        data = current["modes"]["persistent"]
        data["operations"]["blob.put_stream"].update(
            ops_per_second=800, mib_per_second=1600, elapsed_ns=2_500_000)
        data["operations"]["table.batch"]["latency_ms"]["p99"] = 1.25
        data["peak_rss_kib"] = 12_000
        with tempfile.TemporaryDirectory() as directory:
            a, b = [Path(directory) / f"{name}.json" for name in ("baseline", "current")]
            a.write_text(json.dumps(baseline), encoding="utf-8")
            b.write_text(json.dumps(current), encoding="utf-8")
            result = run_cli("--compare", a, b)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("| Mode | Operation | ops/s | MiB/s | p50 ms | p95 ms | p99 ms |", result.stdout)
            self.assertIn("REGRESSION: ops/s, MiB/s", result.stdout)
            self.assertIn("REGRESSION: p99", result.stdout)
            self.assertIn("REGRESSION: RSS", result.stdout)
            result = run_cli("--compare", a, b, "--throughput-tolerance-pct", "20",
                             "--latency-tolerance-pct", "25", "--rss-tolerance-pct", "20")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("REGRESSION", result.stdout)

    def test_compare_rejects_incomparable_reports_and_enforces_absolute_peak_limit(self):
        baseline = report()
        current = copy.deepcopy(baseline)
        current["platform"]["arch"] = "arm64"
        with self.assertRaisesRegex(ValueError, "different platform"):
            benchmark.compare(baseline, current, 10, 15, 15)
        current = copy.deepcopy(baseline)
        current["parameters"]["stream_bytes"] *= 2
        for mode in current["modes"].values():
            for op in workload.STREAM_OPERATIONS:
                mode["operations"][op]["mib_per_second"] *= 2
        with self.assertRaisesRegex(ValueError, "different parameters"):
            benchmark.compare(baseline, current, 10, 15, 15)
        current = copy.deepcopy(baseline)
        current["parameters"]["parallel_workers"] = 4
        for mode in current["modes"].values():
            for op in workload.PARALLEL_OPERATIONS:
                mode["operations"][op] = benchmark.summarize(
                    [1_000_000] * 8, len(workload.BLOCK), elapsed_ns=2_000_000)
        with self.assertRaisesRegex(ValueError, "different parameters"):
            benchmark.compare(baseline, current, 10, 15, 15)
        with self.assertRaisesRegex(ValueError, "current: expected benchmark schema_version"):
            benchmark.compare(baseline, {}, 10, 15, 15)
        current = copy.deepcopy(baseline)
        current["modes"]["persistent"]["peak_rss_kib"] = 13_000
        table, failed = benchmark.compare(baseline, current, 100, 100, 100)
        self.assertTrue(failed)
        self.assertIn("REGRESSION: absolute RSS limit", table)


@unittest.skipUnless(os.environ.get("AZUIFER_BENCHMARK_BINARY"), "set AZUIFER_BENCHMARK_BINARY for real smoke")
class BenchmarkSmokeTest(unittest.TestCase):
    def test_quick_runs_all_workloads_in_both_storage_modes(self):
        binary = Path(os.environ["AZUIFER_BENCHMARK_BINARY"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "report.json"
            result = run_cli("--quick", "--binary", binary, "--commit", COMMIT,
                             "--output", output, "--data-root", root)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(list(root.iterdir()), [output], "temporary emulator data must be removed")
        benchmark.validate(report)
        self.assertEqual(report["commit_sha"], COMMIT)
        with binary.open("rb") as file:
            self.assertEqual(report["binary_sha256"], hashlib.file_digest(file, "sha256").hexdigest())
        self.assertEqual(report["parameters"]["stream_bytes"], 2 * 1024 * 1024)
        self.assertEqual(report["parameters"]["warmup_iterations"], 1)
        for mode, data in report["modes"].items():
            self.assertGreater(data["peak_rss_kib"], 0, mode)
            self.assertLessEqual(data["peak_rss_kib"], report["parameters"]["peak_rss_limits_kib"][mode], mode)
            operations = data["operations"]
            self.assertEqual(len(operations), 26)
            self.assertEqual({name.split(".")[0] for name in operations},
                             {"admin", "blob", "dfs", "file", "queue", "table"})
            for name in ("blob.query_sql", "admin.reset_reseed", "admin.checkpoint_restore"):
                self.assertEqual(operations[name]["samples"], 2)
            self.assertEqual(operations["table.batch"]["samples"], 2)
            for name in workload.PARALLEL_OPERATIONS:
                self.assertEqual(operations[name]["samples"], 16)
                self.assertGreater(operations[name]["mib_per_second"], 0)
            for name in ("blob.put_stream", "blob.get_stream"):
                self.assertEqual(operations[name]["samples"], 1)
                self.assertGreater(operations[name]["mib_per_second"], 0)
        self.assertGreaterEqual(
            report["modes"]["in_memory"]["peak_rss_kib"], report["parameters"]["stream_bytes"] // 1024,
            "an in-memory run must account for at least one resident payload",
        )

    def test_eight_clients_complete_and_verify_every_size(self):
        binary = str(Path(os.environ["AZUIFER_BENCHMARK_BINARY"]).resolve())
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT.with_name("benchmark_parallel.py")), "--baseline", binary,
                 "--candidate", binary, "--rounds", "1", "--uploads", "2", "--tolerance-pct", "100"],
                capture_output=True, text=True, timeout=300, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.listdir(directory), [], "temporary emulator data must be removed")
        self.assertEqual(result.stdout.count("KiB"), 16, result.stdout)

    @unittest.skipIf(sys.platform == "darwin", "the transfer benchmark reads process counters macOS lacks")
    def test_large_transfers_complete_and_verify_at_a_small_scale(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "transfers.json"
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT.with_name("benchmark_transfers.py")), "--scale", "256",
                 "--binary", os.environ["AZUIFER_BENCHMARK_BINARY"], "--data-root", str(root),
                 "--output", str(output)],
                capture_output=True, text=True, timeout=600)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(list(root.iterdir()), [output], "temporary emulator data must be removed")
        self.assertEqual(len(report["results"]), 5)
        for item in report["results"]:
            for name in ("upload_mib_s", "download_mib_s", "direct_write_mib_s", "peak_mib"):
                self.assertGreater(item[name], 0, item["workload"])


if __name__ == "__main__":
    unittest.main()
