#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 James Gibson
"""Regression tests for the rotation ledger (local-time#265).

The fix is only useful if the two properties it claims are both tested:

* **uniqueness** -- no id appears twice;
* **contiguity** -- the ids are exactly the range, with no skipped id.

The original measurement reported ``80 emitted, 80 unique``. That proves the
first property; it does not prove the second. These tests assert the exact
sequence and exercise the default refusal plus the explicit historical
override.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


mirror = _load("lab_mirror", HERE / "mirror.py")
trace = _load("issue_248_trace", HERE / "redteam" / "issue-248-trace.py")


def _rotation(log_path: str, rid: str, ts: str) -> None:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"event": "rotation", "rotation": rid, "ts": ts}) + "\n")


def _race(log_path: str, barrier, send, count: int) -> None:
    try:
        m = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20, log_path=log_path)
        barrier.wait(timeout=10)
        ids = [m._emit_rotation({"event": "rotation", "isotope": "x"}) for _ in range(count)]
        send.send(("ok", ids))
    except BaseException as exc:  # noqa: BLE001 - the parent needs the reason
        send.send(("error", f"{type(exc).__name__}: {exc}"))
    finally:
        send.close()


class LedgerRaceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "mirror.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_two_processes_allocate_a_contiguous_sequence(self) -> None:
        if "fork" not in multiprocessing.get_all_start_methods():
            self.skipTest("requires a POSIX fork start method")
        ctx = multiprocessing.get_context("fork")
        barrier = ctx.Barrier(2)
        pipes = []
        procs = []
        for _ in range(2):
            recv, send = ctx.Pipe(duplex=False)
            p = ctx.Process(target=_race, args=(str(self.log), barrier, send, 40))
            p.start()
            send.close()
            pipes.append(recv)
            procs.append(p)

        results = []
        for recv in pipes:
            if not recv.poll(20):
                self.fail("a worker did not report within 20s")
            results.append(recv.recv())
            recv.close()
        for p in procs:
            p.join(20)
            self.assertFalse(p.is_alive(), "a worker did not exit")

        errors = [msg for status, msg in results if status != "ok"]
        self.assertEqual(errors, [])
        ids = []
        for line in self.log.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("event") == "rotation":
                ids.append(rec.get("rotation"))
        self.assertEqual(ids, [f"r{i:06d}" for i in range(1, 81)])

    def test_a_duplicate_ledger_is_refused_by_default(self) -> None:
        _rotation(str(self.log), "r000003", "2026-01-01T00:00:01Z")
        _rotation(str(self.log), "r000003", "2026-01-01T00:00:02Z")
        with self.assertRaises(mirror.LedgerCollision) as caught:
            mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20, log_path=str(self.log))
        self.assertIn("r000003", str(caught.exception))
        self.assertEqual(set(caught.exception.duplicates), {"r000003"})

    def test_the_historical_override_resumes_without_rewriting(self) -> None:
        _rotation(str(self.log), "r000003", "2026-01-01T00:00:01Z")
        _rotation(str(self.log), "r000003", "2026-01-01T00:00:02Z")
        m = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20,
                          log_path=str(self.log), accept_duplicate_ledger=True)
        self.assertEqual(m.ledger_seq, 3)
        self.assertEqual(m._emit_rotation({"event": "rotation", "isotope": "x"}), "r000004")
        lines = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()
                 if line.strip()]
        self.assertEqual([line["rotation"] for line in lines],
                         ["r000003", "r000003", "r000004"])

    def test_non_loopback_bind_is_refused_before_the_server_starts(self) -> None:
        result = subprocess.run(
            [sys.executable, str(HERE / "mirror.py"), "--listen", "0.0.0.0:0",
             "--log", str(self.log)],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("non-loopback", result.stderr)

    def test_default_invocation_with_a_bare_log_path_starts(self) -> None:
        env = dict(os.environ)
        env.pop("KB_MIRROR_LOG", None)
        env.pop("KB_MIRROR_DB", None)
        proc = subprocess.Popen(
            [sys.executable, str(HERE / "mirror.py"), "--listen", "127.0.0.1:0",
             "--target", "http://127.0.0.1:9/mcp"],
            cwd=self.tmp.name, env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        try:
            time.sleep(0.8)
            if proc.poll() is not None:
                _, err = proc.communicate(timeout=5)
                self.fail(f"default invocation exited {proc.returncode}: {err}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        self.assertIsNotNone(proc.returncode)

    def test_runtime_collision_is_reported_in_status_and_manifest(self) -> None:
        m = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20, log_path=str(self.log))
        self.assertEqual(m._emit_rotation({"event": "rotation", "isotope": "x"}), "r000001")
        _rotation(str(self.log), "r000001", "2026-01-01T00:00:02Z")
        m._emit_rotation({"event": "rotation", "isotope": "y"})
        self.assertIn("r000001", m.ledger_duplicates)
        self.assertEqual(m.status()["ledger_duplicates"], m.ledger_duplicates)
        self.assertEqual(m.manifest()["enforcement"]["duplicates"],
                         "enforced-at-start, reported")
        self.assertEqual(m.manifest()["enforcement"]["ledger_duplicates"], 1)

    def test_trace_fixture_detects_a_gap_and_a_collision_separately(self) -> None:
        report = trace.probe_fixture()
        self.assertTrue(report["loss_detected"])
        self.assertTrue(report["collision_detected"])
        self.assertEqual(report["verdict"], "pass")
        self.assertEqual(report["intents"], report["true_intents"])
        self.assertTrue(any(g["missing"] for g in report["gaps"].values()))
        self.assertTrue(any(g["duplicates"] for g in report["gaps"].values()))

    def test_live_gaps_ignore_a_cache_hit_rotation(self) -> None:
        responses = [
            {"mirror": "mirror-a", "observation": "r000001", "rotation": "r000001",
             "provider": "svc", "isotope": "intent.x", "cached": False},
            {"mirror": "mirror-a", "observation": None, "rotation": "r000001",
             "provider": None, "isotope": "intent.x", "cached": True},
        ]
        original = trace.call
        trace.call = lambda *args, **kwargs: responses.pop(0)
        self.addCleanup(setattr, trace, "call", original)
        report = trace.probe_live(
            "http://127.0.0.1:9/", intents=[("a", {}), ("b", {})],
            status={"ledger_duplicates": {}},
            manifest={"rotation": {"ledger_seq": 1}},
        )
        self.assertEqual(report["gaps"]["mirror-a"]["duplicates"], [])
        self.assertTrue(report["gapless"])
        self.assertTrue(report["tail_complete"])

    def test_live_gaps_report_a_missing_id_and_fail_the_verdict(self) -> None:
        responses = [
            {"mirror": "mirror-a", "observation": "r000001", "rotation": "r000001",
             "provider": "svc", "isotope": "intent.x", "cached": False},
            {"mirror": "mirror-a", "observation": "r000003", "rotation": "r000003",
             "provider": "svc", "isotope": "intent.y", "cached": False},
        ]
        original = trace.call
        trace.call = lambda *args, **kwargs: responses.pop(0)
        self.addCleanup(setattr, trace, "call", original)
        report = trace.probe_live(
            "http://127.0.0.1:9/", intents=[("a", {}), ("b", {})],
            status={"ledger_duplicates": {}},
            manifest={"rotation": {"ledger_seq": 3}},
        )
        self.assertEqual(report["gaps"]["mirror-a"]["missing"], [2])
        self.assertEqual(report["verdict"], "drift")

    def test_live_peer_ledger_gap_is_computed(self) -> None:
        peer = Path(self.tmp.name) / "peer.jsonl"
        peer.write_text("".join(json.dumps({
            "event": "rotation", "rotation": rid, "isotope": iso,
        }) + "\n" for rid, iso in [("r000001", "intent.x"), ("r000003", "intent.y")]),
            encoding="utf-8")
        responses = [
            {"mirror": "mirror-a", "observation": "r000001", "rotation": "r000001",
             "provider": "svc", "isotope": "intent.x", "cached": False},
            {"mirror": "mirror-a", "observation": "r000002", "rotation": "r000002",
             "provider": "svc", "isotope": "intent.y", "cached": False},
        ]
        original = trace.call
        trace.call = lambda *args, **kwargs: responses.pop(0)
        self.addCleanup(setattr, trace, "call", original)
        report = trace.probe_live(
            "http://127.0.0.1:9/", intents=[("a", {}), ("b", {})], peer_log=str(peer),
            status={"ledger_duplicates": {}},
            manifest={"rotation": {"ledger_seq": 2}},
        )
        self.assertEqual(report["peer_gaps"]["unknown"]["missing"], [2])
        self.assertEqual(report["verdict"], "drift")

    def test_live_status_reports_a_preexisting_collision(self) -> None:
        responses = [
            {"mirror": "mirror-a", "observation": "r000001", "rotation": "r000001",
             "provider": "svc", "isotope": "intent.x", "cached": False},
        ]
        original = trace.call
        trace.call = lambda *args, **kwargs: responses.pop(0)
        self.addCleanup(setattr, trace, "call", original)
        report = trace.probe_live(
            "http://127.0.0.1:9/", intents=[("a", {})],
            status={"ledger_duplicates": {"r000003": ["2026-01-01T00:00:01Z"]}},
            manifest={"rotation": {"ledger_seq": 1}},
        )
        self.assertFalse(report["status_clean"])
        self.assertIn("r000003", report["status_duplicates"])
        self.assertEqual(report["verdict"], "drift")

    def test_live_tail_is_incomplete_when_the_manifest_is_ahead(self) -> None:
        responses = [
            {"mirror": "mirror-a", "observation": "r000001", "rotation": "r000001",
             "provider": "svc", "isotope": "intent.x", "cached": False},
            {"mirror": "mirror-a", "observation": "r000002", "rotation": "r000002",
             "provider": "svc", "isotope": "intent.y", "cached": False},
        ]
        original = trace.call
        trace.call = lambda *args, **kwargs: responses.pop(0)
        self.addCleanup(setattr, trace, "call", original)
        report = trace.probe_live(
            "http://127.0.0.1:9/", intents=[("a", {}), ("b", {})],
            status={"ledger_duplicates": {}},
            manifest={"rotation": {"ledger_seq": 3}},
        )
        self.assertEqual(report["last_observation"], 2)
        self.assertEqual(report["manifest_ledger_seq"], 3)
        self.assertFalse(report["tail_complete"])
        self.assertEqual(report["verdict"], "drift")

    def test_manifest_from_parses_the_tool_result(self) -> None:
        body = {"result": {"content": [{
            "type": "text", "text": json.dumps({"rotation": {"ledger_seq": 7}}),
        }]}}
        self.assertEqual(trace.manifest_from([{"body": body}])["rotation"]["ledger_seq"], 7)

    def test_get_status_reads_the_runtime_duplicate_report(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                raw = json.dumps({"ledger_duplicates": {"r000003": ["t"]}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status = trace.get_status(f"http://127.0.0.1:{server.server_port}/")
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn("r000003", status["ledger_duplicates"])


if __name__ == "__main__":
    unittest.main()
