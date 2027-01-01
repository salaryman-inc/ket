import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from report import (  # noqa: E402
    COMMANDS,
    MINIMUM_LATENCY_SAMPLES,
    STATES,
    aggregate_trace,
    parse_trace_lines,
    render,
    summarize_latency,
    summarize_max,
    validate_bundle,
)


def make_trial(wall_ms=50.0, init_ms=35.0, work_ms=15.0, cli_loads=1, daemon_loads=0, surv_d=0, surv_w=0):
    return {
        "wall_ms": wall_ms,
        "phases_ms": {
            "startup_ms": 2.0,
            "discovery_ms": 3.0,
            "workspace_load_ms": 30.0,
            "lock_wait_ms": 0.5,
            "graph_hydration_ms": 12.0,
            "signing_ms": 1.0,
            "verification_ms": 8.0,
            "persistence_ms": 2.5,
            "workspace_init_ms": init_ms,
            "command_work_ms": work_ms,
        },
        "memory": {
            "total_peak_mib": 24.5,
            "cli_peak_mib": 24.5,
            "daemon_peak_mib": 0.0,
            "workers_peak_mib": 0.0,
        },
        "counters": {
            "cli_workspace_loads": cli_loads,
            "daemon_workspace_loads": daemon_loads,
            "total_workspace_loads": cli_loads + daemon_loads,
            "graph_hydrations": 1,
            "daemon_discovers": 1,
            "daemon_spawns": 0,
            "daemon_wakes": 0,
            "lock_acquisitions": 2,
            "lock_contentions": 0,
            "worker_spawns": 0,
            "sign_ops": 1,
            "verify_ops": 1,
            "persist_ops": 1,
            "surviving_daemons": surv_d,
            "surviving_workers": surv_w,
        },
    }


class StartupBaselineTests(unittest.TestCase):
    def test_sampling_conventions_match_377(self):
        self.assertEqual(MINIMUM_LATENCY_SAMPLES, 100)
        med, p95, status = summarize_latency([10.0] * 99)
        self.assertEqual(med, 10.0)
        self.assertIsNone(p95)
        self.assertEqual(status, "insufficient")

        # Nearest-rank p95 on 100 samples: ceil(0.95 * 100) = 95th element (0-indexed 94).
        med, p95, status = summarize_latency([1.0] * 95 + [9.0] * 5, reference_latency=False)
        self.assertEqual((med, p95, status), (1.0, 1.0, "observational"))

        med, p95, status = summarize_latency([1.0] * 94 + [9.0] * 6, reference_latency=True)
        self.assertEqual((med, p95, status), (1.0, 9.0, "reference"))

        self.assertEqual(summarize_max([12.0, 48.5, 22.0]), 48.5)

    def test_invalid_samples_rejected(self):
        for bad in (-1.0, float("nan"), float("inf"), True, "5"):
            with self.assertRaises(ValueError):
                summarize_latency([bad])

    def test_trace_aggregation_separates_init_and_command_work(self):
        # Simulates `land` hitting a dormant daemon on both pre-change (`daemon.ensure`)
        # and standalone-default (`daemon.active_owner`) paths.
        for owner_phase in ("daemon.ensure", "daemon.active_owner"):
            lines = "\n".join([
                json.dumps({"pid": 100, "phase": "cli.startup", "start_ms": 0.0, "end_ms": 2.0, "dur_ms": 2.0, "detail": "cmd=land"}),
                json.dumps({"pid": 100, "phase": "cli.discovery", "start_ms": 2.0, "end_ms": 3.0, "dur_ms": 1.0, "detail": "cmd=land"}),
                json.dumps({"pid": 100, "phase": "daemon.discover", "start_ms": 3.1, "end_ms": 3.5, "dur_ms": 0.4, "detail": "found=true"}),
                json.dumps({"pid": 100, "phase": owner_phase, "start_ms": 3.0, "end_ms": 4.0, "dur_ms": 1.0, "detail": ""}),
                json.dumps({"pid": 100, "phase": "workspace.lock_wait", "start_ms": 4.1, "end_ms": 4.6, "dur_ms": 0.5, "detail": "contended=1 file=lock"}),
                json.dumps({"pid": 100, "phase": "workspace.hydrate_graph", "start_ms": 5.0, "end_ms": 10.0, "dur_ms": 5.0, "detail": "label=genesis"}),
                json.dumps({"pid": 100, "phase": "workspace.load", "start_ms": 4.0, "end_ms": 14.0, "dur_ms": 10.0, "detail": "mode=full"}),
                json.dumps({"pid": 100, "phase": "crypto.sign", "start_ms": 15.0, "end_ms": 17.0, "dur_ms": 2.0, "detail": "actor=bench"}),
                json.dumps({"pid": 200, "phase": "workspace.hydrate_graph", "start_ms": 101.0, "end_ms": 106.0, "dur_ms": 5.0, "detail": "label=genesis"}),
                json.dumps({"pid": 200, "phase": "workspace.load", "start_ms": 100.0, "end_ms": 112.0, "dur_ms": 12.0, "detail": "mode=full"}),
                json.dumps({"pid": 200, "phase": "daemon.wake", "start_ms": 100.0, "end_ms": 113.0, "dur_ms": 13.0, "detail": "ok=true"}),
                json.dumps({"pid": 200, "phase": "verify.run", "start_ms": 113.0, "end_ms": 118.0, "dur_ms": 5.0, "detail": "mode=cached"}),
                json.dumps({"pid": 200, "phase": "workspace.persist", "start_ms": 118.0, "end_ms": 120.0, "dur_ms": 2.0, "detail": "part=metadata"}),
                json.dumps({"pid": 100, "phase": "daemon.rpc", "start_ms": 17.0, "end_ms": 40.0, "dur_ms": 23.0, "detail": "op=land"}),
                json.dumps({"pid": 100, "phase": "cli.command_work", "start_ms": 14.0, "end_ms": 42.0, "dur_ms": 28.0, "detail": "cmd=land"}),
            ])
            records = parse_trace_lines(lines)
            agg = aggregate_trace(records, cli_pid=100)
            p = agg["phases_ms"]
            c = agg["counters"]
            self.assertEqual(p["startup_ms"], 2.0)
            self.assertEqual(p["discovery_ms"], 2.0)
            self.assertEqual(p["cli_workspace_load_ms"], 10.0)
            self.assertEqual(p["daemon_workspace_load_ms"], 12.0)
            self.assertEqual(p["daemon_wake_ms"], 13.0)
            self.assertEqual(p["workspace_init_ms"], 27.0)
            self.assertEqual(p["command_work_ms"], 15.0)
            self.assertEqual(c["cli_workspace_loads"], 1)
            self.assertEqual(c["daemon_workspace_loads"], 1)
            self.assertEqual(c["total_workspace_loads"], 2)
            self.assertEqual(c["graph_hydrations"], 2)
            self.assertEqual(c["daemon_wakes"], 1)
            self.assertEqual(c["lock_contentions"], 1)
            self.assertEqual(c["sign_ops"], 1)
            self.assertEqual(c["verify_ops"], 1)
            self.assertEqual(c["persist_ops"], 1)

    def test_watch_once_nested_workspace_load_separated(self):
        lines = "\n".join([
            json.dumps({"pid": 10, "phase": "cli.startup", "start_ms": 0.0, "end_ms": 1.0, "dur_ms": 1.0, "detail": "cmd=watch_once"}),
            json.dumps({"pid": 10, "phase": "cli.discovery", "start_ms": 1.0, "end_ms": 2.0, "dur_ms": 1.0, "detail": "cmd=watch_once"}),
            json.dumps({"pid": 10, "phase": "daemon.active_owner", "start_ms": 2.0, "end_ms": 5.0, "dur_ms": 3.0, "detail": ""}),
            json.dumps({"pid": 10, "phase": "workspace.load", "start_ms": 6.0, "end_ms": 16.0, "dur_ms": 10.0, "detail": "mode=full"}),
            json.dumps({"pid": 10, "phase": "cli.command_work", "start_ms": 5.0, "end_ms": 18.0, "dur_ms": 13.0, "detail": "cmd=watch_once"}),
        ])
        agg = aggregate_trace(parse_trace_lines(lines), cli_pid=10)
        self.assertEqual(agg["phases_ms"]["workspace_init_ms"], 15.0)
        self.assertEqual(agg["phases_ms"]["command_work_ms"], 3.0)

    def test_render_report_and_missing_coverage(self):
        bundle = {
            "version": 1,
            "minimum_latency_samples": 100,
            "reference_latency": False,
            "environment": {"git_commit": "c57dd8f", "platform": "Linux", "cpu": "Test", "ram_gib": 64, "compiler": "rustc 1.101.0"},
            "fixtures": {
                "small": {
                    "metadata": {"files": 8, "nodes": 16},
                    "results": {
                        "status": {"absent": {"trials": [make_trial()]}},
                    },
                }
            },
            "gaps": ["Sample smoke run only (N < 100)."],
        }
        validate_bundle(bundle)
        md = render(bundle)
        self.assertIn("Pre-change baseline only", md)
        self.assertIn("| `status` | absent | 1 | 50 | — | 35 | 15 | 24.5 |", md)
        self.assertIn("insufficient", md)
        self.assertIn("small/check/absent", md)

    def test_lens_projection_and_materialization_spans_aggregate_and_render(self):
        lines = "\n".join([
            json.dumps({"pid": 10, "phase": "cli.startup", "start_ms": 0.0, "end_ms": 1.0, "dur_ms": 1.0, "detail": ""}),
            json.dumps({"pid": 10, "phase": "cli.discovery", "start_ms": 1.0, "end_ms": 2.0, "dur_ms": 1.0, "detail": "cmd=sync mode=local"}),
            json.dumps({"pid": 10, "phase": "lens.project", "start_ms": 3.0, "end_ms": 23.0, "dur_ms": 20.0, "detail": "part=adapter lang=rs"}),
            json.dumps({"pid": 10, "phase": "lens.project", "start_ms": 23.0, "end_ms": 28.0, "dur_ms": 5.0, "detail": "part=declarations lang=rs modules=400"}),
            json.dumps({"pid": 10, "phase": "lens.materialize", "start_ms": 28.0, "end_ms": 32.0, "dur_ms": 4.0, "detail": "part=reconcile_files paths=400"}),
            json.dumps({"pid": 10, "phase": "lens.materialize", "start_ms": 32.0, "end_ms": 38.0, "dur_ms": 6.0, "detail": "part=cache_sources"}),
            json.dumps({"pid": 10, "phase": "lens.materialize", "start_ms": 38.0, "end_ms": 40.0, "dur_ms": 2.0, "detail": "part=manifest"}),
            json.dumps({"pid": 10, "phase": "cli.command_work", "start_ms": 2.0, "end_ms": 41.0, "dur_ms": 39.0, "detail": "cmd=sync mode=local"}),
        ])
        agg = aggregate_trace(parse_trace_lines(lines), cli_pid=10)
        self.assertEqual(agg["phases_ms"]["lens_projection_ms"], 25.0)
        self.assertEqual(agg["phases_ms"]["lens_materialization_ms"], 12.0)
        self.assertEqual(agg["counters"]["lens_project_ops"], 2)
        self.assertEqual(agg["counters"]["lens_materialize_ops"], 3)

        trial_with_lens = make_trial()
        trial_with_lens["phases_ms"]["lens_projection_ms"] = 25.0
        trial_with_lens["phases_ms"]["lens_materialization_ms"] = 12.0
        trial_without_lens = make_trial()
        bundle = {
            "version": 1,
            "minimum_latency_samples": 100,
            "reference_latency": False,
            "environment": {"git_commit": "abc1234", "platform": "Linux", "cpu": "Test", "ram_gib": 64, "compiler": "rustc 1.101.0"},
            "fixtures": {
                "rs0": {
                    "metadata": {"files": 400},
                    "results": {
                        "status": {"absent": {"trials": [trial_without_lens]}},
                        "sync": {"absent": {"trials": [trial_with_lens]}},
                    },
                }
            },
            "gaps": [],
        }
        validate_bundle(bundle)
        md = render(bundle)
        self.assertIn("| Persist | Lens Proj | Lens Mat |", md)
        self.assertIn("| `sync` | absent | 2 | 3 | 30 | 0.5 | 12 | 1 | 8 | 2.5 | 25 | 12 |", md)
        self.assertIn("| `status` | absent | 2 | 3 | 30 | 0.5 | 12 | 1 | 8 | 2.5 | — | — |", md)

    def test_committed_pre_change_baseline_matches_report(self):
        baseline_json = HERE / "pre-change-c57dd8f.json"
        baseline_md = HERE / "PRE-CHANGE-c57dd8f.md"
        bundle = json.loads(baseline_json.read_text())
        validate_bundle(bundle)
        self.assertEqual(render(bundle) + "\n", baseline_md.read_text())

    def test_committed_standalone_snapshot_matches_report(self):
        bundle = json.loads((HERE / "standalone-4683ade.json").read_text())
        validate_bundle(bundle)
        self.assertEqual(render(bundle) + "\n", (HERE / "STANDALONE-4683ade.md").read_text())

    def test_committed_baseline_matches_report(self):
        baseline_json = HERE / "baseline.json"
        baseline_md = HERE / "BASELINE.md"
        if not baseline_json.exists():
            self.skipTest("baseline.json not yet generated")
        bundle = json.loads(baseline_json.read_text())
        validate_bundle(bundle)
        self.assertEqual(render(bundle) + "\n", baseline_md.read_text())


if __name__ == "__main__":
    unittest.main()
