#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 James Gibson
"""Tests for the lab mirror's shim live-reload.

    python3 -m unittest test_mirror.py -v

The shim is the corrections block the mirror prepends to `instructions` at
`initialize`. It used to be read once at boot, so an edit needed a restart of
`dev.kb.mirror`; `read_shim()` and `Mirror._load_shim()` re-read it on mtime.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

spec = importlib.util.spec_from_file_location("lab_mirror", HERE / "mirror.py")
mirror = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mirror
assert spec.loader is not None
spec.loader.exec_module(mirror)


class ReadShimTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "corrections.md"
        self.path.write_text("first\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_no_path_means_no_shim(self) -> None:
        self.assertEqual(mirror.read_shim(None, "keep", (1, 2)), ("", None, False))

    def test_first_read_is_a_change(self) -> None:
        text, stamp, changed = mirror.read_shim(str(self.path), "", None)
        self.assertEqual(text, "first")
        self.assertTrue(changed)
        self.assertIsNotNone(stamp)

    def test_unchanged_file_is_not_re_read(self) -> None:
        _, stamp, _ = mirror.read_shim(str(self.path), "", None)
        text, again, changed = mirror.read_shim(str(self.path), "first", stamp)
        self.assertEqual((text, again, changed), ("first", stamp, False))

    def test_an_edit_is_picked_up(self) -> None:
        _, stamp, _ = mirror.read_shim(str(self.path), "", None)
        # A later mtime is what an editor produces; force one on filesystems
        # with coarse timestamps.
        self.path.write_text("second, longer\n", encoding="utf-8")
        os.utime(self.path, (time.time() + 2, time.time() + 2))
        text, new_stamp, changed = mirror.read_shim(str(self.path), "first", stamp)
        self.assertEqual(text, "second, longer")
        self.assertTrue(changed)
        self.assertNotEqual(new_stamp, stamp)

    def test_a_deleted_file_keeps_the_last_copy(self) -> None:
        _, stamp, _ = mirror.read_shim(str(self.path), "", None)
        self.path.unlink()
        text, again, changed = mirror.read_shim(str(self.path), "first", stamp)
        self.assertEqual((text, changed), ("first", False))

    def test_a_missing_file_at_startup_keeps_previous(self) -> None:
        text, stamp, changed = mirror.read_shim("/nonexistent/shim.md", "keep", (1, 2))
        self.assertEqual((text, stamp, changed), ("keep", (1, 2), False))


class MirrorShimTest(unittest.TestCase):
    """The served `instructions` change without reconstructing the mirror."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.shim_path = self.root / "corrections.md"
        self.shim_path.write_text("CORRECTION ONE\n", encoding="utf-8")
        # A dead upstream: this test never talks to Synapse.
        self.mirror = mirror.Mirror(
            target="http://127.0.0.1:9/mcp",
            queue_ms=50,
            log_path=str(self.root / "mirror.jsonl"),
            shim_path=str(self.shim_path),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _instructions(self, msg_id: int = 1) -> str:
        return self.mirror.local_initialize(msg_id)["result"]["instructions"]

    def test_shim_is_prepended_to_the_instructions(self) -> None:
        text = self._instructions()
        self.assertTrue(text.startswith("CORRECTION ONE"))
        self.assertIn("lab-mirror: upstream not yet reached.", text)

    def test_an_edit_is_served_without_a_restart(self) -> None:
        self.assertNotIn("CORRECTION TWO", self._instructions(1))
        self.shim_path.write_text("CORRECTION TWO\n", encoding="utf-8")
        os.utime(self.shim_path, (time.time() + 2, time.time() + 2))
        text = self._instructions(2)
        self.assertTrue(text.startswith("CORRECTION TWO"))
        self.assertNotIn("CORRECTION ONE", text)
        self.assertEqual(self.mirror.stats["shim_reloads"], 1)

    def test_an_untouched_shim_is_not_re_read(self) -> None:
        self._instructions(1)
        self._instructions(2)
        self.assertEqual(self.mirror.stats["shim_reloads"], 0)

    def test_deleting_the_shim_keeps_serving_the_corrections(self) -> None:
        self._instructions(1)
        self.shim_path.unlink()
        self.assertTrue(self._instructions(2).startswith("CORRECTION ONE"))
        self.assertEqual(self.mirror.stats["shim_reloads"], 0)


class SurfaceTest(unittest.TestCase):
    """Dot-namespaced tool names, fixed arguments, and enforced hiding."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "surface.json"
        self.write({
            "kb.search.regex": {
                "tool": "synapse_search_codebase",
                "defaults": {"action": "regex", "repo_id": "kb", "limit": 20},
                "description": "regex",
                "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}},
                                "required": ["query"]},
            },
            "kb.index.status": {
                "tool": "synapse_indexer_control",
                "defaults": {"action": "status", "repo_id": "kb"},
                "description": "status",
            },
        })

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, data) -> None:
        self.path.write_text(json.dumps(data), encoding="utf-8")
        os.utime(self.path, (time.time() + 2, time.time() + 2))

    def test_names_are_dotted_and_schemas_are_tight(self) -> None:
        surface = mirror.Surface(str(self.path))
        tools = {t["name"]: t for t in surface.tools()}
        self.assertEqual(set(tools), {"kb.search.regex", "kb.index.status"})
        self.assertEqual(set(tools["kb.search.regex"]["inputSchema"]["properties"]), {"query"})

    def test_defaults_are_merged_under_the_caller(self) -> None:
        surface = mirror.Surface(str(self.path))
        tool, args = surface.resolve("kb.search.regex", {"query": "x"})
        self.assertEqual(tool, "synapse_search_codebase")
        self.assertEqual(args, {"action": "regex", "repo_id": "kb", "limit": 20, "query": "x"})
        _, overridden = surface.resolve("kb.search.regex", {"repo_id": "other"})
        self.assertEqual(overridden["repo_id"], "other")

    def test_an_unknown_name_is_not_on_the_surface(self) -> None:
        surface = mirror.Surface(str(self.path))
        self.assertIsNone(surface.resolve("synapse_modify_files", {}))

    def test_the_surface_is_live(self) -> None:
        surface = mirror.Surface(str(self.path))
        self.assertEqual(surface.version, 1)
        self.write({"kb.search.regex": {"tool": "synapse_search_codebase"}})
        self.assertEqual([t["name"] for t in surface.tools()], ["kb.search.regex"])
        self.assertEqual(surface.version, 2)

    def test_a_bad_edit_keeps_the_last_good_surface(self) -> None:
        surface = mirror.Surface(str(self.path))
        self.path.write_text("{", encoding="utf-8")  # truncated mid-write
        os.utime(self.path, (time.time() + 2, time.time() + 2))
        self.assertEqual(len(surface.tools()), 2)
        self.assertEqual(surface.version, 1)

    def test_an_empty_surface_is_refused_at_boot(self) -> None:
        empty = Path(self.tmp.name) / "empty.json"
        empty.write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            mirror.Surface(str(empty))

    def test_the_separator_decides_what_the_client_sees(self) -> None:
        surface = mirror.Surface(str(self.path), separator="_")
        self.assertIn("kb_search_regex", [t["name"] for t in surface.tools()])
        tool, _ = surface.resolve("kb_search_regex", {"query": "x"})
        self.assertEqual(tool, "synapse_search_codebase")


class MirrorSurfaceTest(unittest.TestCase):
    """The served tool list and the refused calls, through Mirror.handle()."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.surface_path = root / "surface.json"
        self.surface_path.write_text(json.dumps({
            "kb.search.regex": {
                "tool": "synapse_search_codebase",
                "defaults": {"action": "regex", "repo_id": "kb"},
                "description": "regex",
                "isotope": "search.regex",
            }
        }), encoding="utf-8")
        self.mirror = mirror.Mirror(
            target="http://127.0.0.1:9/mcp", queue_ms=50,
            log_path=str(root / "mirror.jsonl"), surface_path=str(self.surface_path),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_init_advertises_list_changed(self) -> None:
        _, obj, _ = self.mirror.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertTrue(obj["result"]["capabilities"]["tools"]["listChanged"])

    def test_tools_list_is_only_the_surface(self) -> None:
        status, obj, headers = self.mirror.handle(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(status, 200)
        self.assertEqual([t["name"] for t in obj["result"]["tools"]], ["kb.search.regex"])
        self.assertTrue(headers["x-mirror"].startswith("surface-"))

    def test_a_hidden_tool_is_refused_by_name(self) -> None:
        _, obj, headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "synapse_modify_files", "arguments": {}},
        })
        self.assertEqual(obj["error"]["code"], -32601)
        self.assertEqual(headers["x-mirror"], "not-on-surface")
        self.assertEqual(self.mirror.stats["refused"], 1)

    def test_the_isotope_names_the_intent(self) -> None:
        _, _, headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "kb.search.regex", "arguments": {"query": "x"}},
        })
        # No upstream here, so the call is queued — the intent still rides it.
        self.assertEqual(headers["x-mirror-isotope"], "search.regex")

    def test_attribution_rides_the_response_and_the_rotation(self) -> None:
        attribution = {
            "x-attribution-id": "42i-attribution-test",
            "x-agent-session": "ses_test",
            "x-agent-message": "msg_test",
            "x-agent": "test/model",
            "x-task": "prove-the-join",
            "x-host": "edge-1",
            "x-host-role": "edge",
            "x-user": "james",
            "x-access": "ssh",
            "x-privilege": "root",
            "x-forwarded-for": "203.0.113.9",
        }
        _, _, headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "kb.search.regex", "arguments": {"query": "x"}},
        }, request_headers=attribution, remote_addr="192.0.2.10")
        self.assertEqual(headers["x-attribution-id"], "42i-attribution-test")
        self.assertEqual(headers["x-agent-message"], "msg_test")
        self.assertEqual(headers["x-host"], "edge-1")

        rid = self.mirror._emit_rotation({"event": "rotation", "tool": "kb.search.regex",
                                          "isotope": "search.regex"})
        self.assertIsNotNone(rid)
        line = [json.loads(row) for row in
                (Path(self.tmp.name) / "mirror.jsonl").read_text().splitlines()
                if row.strip()][-1]
        self.assertEqual(line["attribution_id"], "42i-attribution-test")
        self.assertEqual(line["agent_session"], "ses_test")
        self.assertEqual(line["agent_message"], "msg_test")
        self.assertEqual(line["agent"], "test/model")
        self.assertEqual(line["host"], "edge-1")
        self.assertEqual(line["host_role"], "edge")
        self.assertEqual(line["user"], "james")
        self.assertEqual(line["access"], "ssh")
        self.assertEqual(line["privilege"], "root")
        self.assertEqual(line["observed_peer"], "192.0.2.10")
        self.assertEqual(line["forwarded_for"], "203.0.113.9")
        self.assertEqual(line["rpc_id"], "5")
        self.assertTrue(line["args_digest"].startswith("sha256:"))

    def test_no_surface_means_no_list_changed(self) -> None:
        plain = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=50,
                              log_path=str(Path(self.tmp.name) / "plain.jsonl"))
        _, obj, _ = plain.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertFalse(obj["result"]["capabilities"]["tools"]["listChanged"])


class ActionClassificationTest(unittest.TestCase):
    """A tool name is too coarse for the cache: `query` reads, `save_summary` writes."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.surface_path = root / "surface.json"
        self.surface_path.write_text(json.dumps({
            "kb.cache.query": {
                "tool": "synapse_knowledge_cache",
                "defaults": {"action": "query", "limit": 10},
                "pinned": ["action"],
                "isotope": "cache.query",
            },
            "kb.cache.seed": {
                "tool": "synapse_knowledge_cache",
                "defaults": {"action": "save_summary"},
                "pinned": ["action"],
                "isotope": "cache.seed",
            },
            "kb.repos.list": {
                "tool": "synapse_manage_repos",
                "defaults": {"action": "list"},
                "pinned": ["action"],
            },
        }), encoding="utf-8")
        self.mirror = mirror.Mirror(
            target="http://127.0.0.1:9/mcp", queue_ms=50,
            log_path=str(root / "mirror.jsonl"), surface_path=str(self.surface_path),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_query_reads_and_the_writes_mutate(self) -> None:
        self.assertFalse(mirror.is_mutation("synapse_knowledge_cache", {"action": "query"}))
        for action in ("learn", "save_summary"):
            self.assertTrue(mirror.is_mutation("synapse_knowledge_cache", {"action": action}))

    def test_an_unknown_cache_action_fails_closed(self) -> None:
        self.assertTrue(mirror.is_mutation("synapse_knowledge_cache", {"action": "purge"}))
        self.assertTrue(mirror.is_mutation("synapse_knowledge_cache", {}))

    def test_repo_and_indexer_route_by_action(self) -> None:
        self.assertFalse(mirror.is_mutation("synapse_manage_repos", {"action": "list"}))
        self.assertTrue(mirror.is_mutation("synapse_manage_repos", {"action": "register"}))
        self.assertFalse(mirror.is_mutation("synapse_indexer_control", {"action": "status"}))
        self.assertTrue(mirror.is_mutation("synapse_indexer_control", {"action": "trigger"}))

    def test_the_manifest_buckets_by_action_not_tool(self) -> None:
        classes = self.mirror.manifest()["classes"]
        self.assertIn("kb.cache.query", classes["reads"])
        self.assertIn("kb.cache.seed", classes["mutations"])
        self.assertIn("kb.repos.list", classes["reads"])

    def test_a_pinned_action_cannot_be_overridden(self) -> None:
        provider = self.mirror.surface.providers("kb.cache.query")[0]
        args = self.mirror._attempt_args(provider, {"query": "x", "action": "save_summary"})
        self.assertEqual(args["action"], "query")
        self.assertEqual(args["query"], "x")

    def test_a_query_is_queued_at_rung_two_and_a_seed_is_refused(self) -> None:
        self.mirror.rot.distance = 48  # rung 2: mutations are refused, reads are held
        _, _, q_headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": {"name": "kb.cache.query", "arguments": {"query": "seed"}},
        })
        self.assertEqual(q_headers["x-mirror"], "queued")
        _, obj, s_headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {"name": "kb.cache.seed", "arguments": {"chunk_id": "c", "summary": "s"}},
        })
        self.assertEqual(s_headers["x-mirror"], "refused-mutation")
        self.assertEqual(obj["error"]["code"], -32001)

    def test_a_seed_cannot_escape_by_claiming_the_query_action(self) -> None:
        self.mirror.rot.distance = 48
        _, _, headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {"name": "kb.cache.seed",
                       "arguments": {"action": "query", "chunk_id": "c", "summary": "s"}},
        })
        self.assertEqual(headers["x-mirror"], "refused-mutation")


class LedgerTest(unittest.TestCase):
    """lezz.go#72: the keeper owns the id, and a gap must be a finding."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_a_rotation_is_only_counted_when_its_line_lands(self) -> None:
        unwritable = self.root / "logdir"
        unwritable.mkdir()  # a directory cannot be appended to
        m = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20,
                          log_path=str(unwritable))
        self.assertIsNone(m._emit_rotation({"event": "rotation", "isotope": "x"}))
        self.assertEqual(m.rot.rotations, 0)
        self.assertEqual(m.rotation_id, "r000000")
        self.assertEqual(m.stats["unrecorded"], 1)

    def test_the_sequence_survives_a_restart(self) -> None:
        log = self.root / "mirror.jsonl"
        log.write_text(json.dumps({"event": "rotation", "rotation": "r000007"}) + "\n",
                       encoding="utf-8")
        m = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20, log_path=str(log))
        self.assertEqual(m.ledger_seq, 7)
        self.assertEqual(m.rotation_id, "r000007")
        self.assertEqual(m._emit_rotation({"event": "rotation", "isotope": "x"}), "r000008")

    def test_ids_are_contiguous_and_written_once_each(self) -> None:
        log = self.root / "mirror.jsonl"
        m = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20, log_path=str(log))
        ids = [m._emit_rotation({"event": "rotation", "isotope": "x"}) for _ in range(3)]
        self.assertEqual(ids, ["r000001", "r000002", "r000003"])
        self.assertEqual(m.rotation_id, "r000003")
        self.assertEqual(m.ledger_seq, 3)
        lines = [json.loads(l) for l in log.read_text().splitlines() if l.strip()]
        self.assertEqual([l["rotation"] for l in lines], ids)
        self.assertEqual(m.stats.get("unrecorded", 0), 0)


class LocalManifestTest(unittest.TestCase):
    """The handshake the pennies surface calls `barista.manifest`."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.surface = root / "surface.json"
        self.surface.write_text(json.dumps({
            "kb.mirror.manifest": {"local": "manifest", "isotope": "mirror.manifest",
                                   "description": "handshake"},
            "kb.read": {"tool": "synapse_search_codebase", "isotope": "search.regex"},
            "kb.write": {"tool": "synapse_modify_files", "isotope": "files.write"},
        }), encoding="utf-8")
        self.mirror = mirror.Mirror(target="http://127.0.0.1:9/mcp", queue_ms=20,
                                    log_path=str(root / "m.jsonl"),
                                    surface_path=str(self.surface))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _manifest(self) -> tuple[dict, dict]:
        _, obj, headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "kb.mirror.manifest", "arguments": {}}})
        return json.loads(obj["result"]["content"][0]["text"]), headers

    def test_it_is_free_and_names_the_rotation(self) -> None:
        doc, _ = self._manifest()
        self.assertTrue(doc["rotation"]["id"].startswith("r"))
        self.assertEqual(self.mirror.rot.rotations, 0)  # a handshake is not a rotation

    def test_it_separates_enforced_from_declared(self) -> None:
        doc, _ = self._manifest()
        self.assertEqual(doc["enforcement"]["off_surface"], "enforced")
        self.assertIn("declared", doc["enforcement"]["prices"])

    def test_it_classifies_the_tools(self) -> None:
        doc, _ = self._manifest()
        self.assertIn("kb.read", doc["classes"]["reads"])
        self.assertIn("kb.write", doc["classes"]["mutations"])

    def test_the_header_carries_the_rotation(self) -> None:
        _, headers = self._manifest()
        self.assertTrue(headers["x-mirror-rotation"].startswith("r"))

    def test_a_local_entry_is_never_forwarded(self) -> None:
        self.assertEqual(self.mirror.surface.providers("kb.mirror.manifest"), [])


class ProviderTest(unittest.TestCase):
    """One intent, several services: the first that answers wins."""

    class _Provider(http.server.BaseHTTPRequestHandler):
        last_headers: dict[str, str] = {}

        def log_message(self, *a) -> None:
            return

        def do_POST(self) -> None:
            type(self).last_headers = dict(self.headers)
            n = int(self.headers.get("Content-Length") or 0)
            msg = json.loads(self.rfile.read(n) or b"{}")
            body = {"jsonrpc": "2.0", "id": msg.get("id"),
                    "result": {"content": [{"type": "text", "text": "provider-two"}],
                               "arguments": (msg.get("params") or {}).get("arguments")}}
            out = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._Provider)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.second = f"http://127.0.0.1:{self.server.server_address[1]}/mcp"
        self.surface_path = self.root / "surface.json"
        self.surface_path.write_text(json.dumps({
            "kb.search.regex": {
                "isotope": "search.regex",
                "providers": [
                    {"tool": "synapse_search_codebase", "target": "http://127.0.0.1:9/mcp",
                     "defaults": {"action": "regex"}},
                    {"tool": "resolver_search", "target": self.second,
                     "defaults": {"kind": "regex"}},
                ],
                "description": "regex",
            }
        }), encoding="utf-8")
        self.mirror = mirror.Mirror(
            target="http://127.0.0.1:9/mcp", queue_ms=20,
            log_path=str(self.root / "mirror.jsonl"), surface_path=str(self.surface_path),
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_providers_are_ordered(self) -> None:
        providers = self.mirror.surface.providers("kb.search.regex")
        self.assertEqual([p["tool"] for p in providers],
                         ["synapse_search_codebase", "resolver_search"])

    def test_a_dead_provider_falls_through_to_the_next(self) -> None:
        status, obj, headers = self.mirror.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "kb.search.regex", "arguments": {"query": "x"}},
        })
        self.assertEqual(status, 200)
        self.assertEqual(obj["result"]["content"][0]["text"], "provider-two")
        # arguments are per provider: defaults merged under the caller's
        self.assertEqual(obj["result"]["arguments"], {"kind": "regex", "query": "x"})
        self.assertEqual(headers["x-mirror-provider"], self.second)

    def test_attribution_is_forwarded_to_the_provider(self) -> None:
        self.mirror.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "kb.search.regex", "arguments": {"query": "x"}},
        }, request_headers={"x-attribution-id": "42i-provider-join",
                            "x-agent-message": "msg_provider"})
        self.assertEqual(self._Provider.last_headers.get("x-attribution-id"),
                         "42i-provider-join")
        self.assertEqual(self._Provider.last_headers.get("x-agent-message"),
                         "msg_provider")

    def test_the_intent_keeps_one_name_in_the_list(self) -> None:
        _, obj, _ = self.mirror.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual([t["name"] for t in obj["result"]["tools"]], ["kb.search.regex"])

    def test_a_legacy_single_tool_entry_is_one_provider(self) -> None:
        legacy = Path(self.tmp.name) / "legacy.json"
        legacy.write_text(json.dumps({"kb.x": {"tool": "t", "defaults": {"a": 1}}}))
        surface = mirror.Surface(str(legacy))
        self.assertEqual(surface.providers("kb.x"),
                         [{"tool": "t", "defaults": {"a": 1}, "target": None,
                           "pinned": []}])


if __name__ == "__main__":
    unittest.main()
