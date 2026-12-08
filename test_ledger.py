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

import importlib.util
import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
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

    def test_trace_fixture_detects_a_gap_and_a_collision_separately(self) -> None:
        report = trace.probe_fixture()
        self.assertTrue(report["loss_detected"])
        self.assertTrue(report["collision_detected"])
        self.assertEqual(report["verdict"], "pass")
        self.assertTrue(any(g["missing"] for g in report["gaps"].values()))
        self.assertTrue(any(g["duplicates"] for g in report["gaps"].values()))


if __name__ == "__main__":
    unittest.main()
