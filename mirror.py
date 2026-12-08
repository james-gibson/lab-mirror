#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 James Gibson
"""lab-mirror — the MCP session belongs to the front, not to Synapse.

The proxy in mcp_proxy.py forwards transparently, so when Synapse restarts the client
sees the crash. This one terminates the session instead:

    client  <--session-->  mirror (adhd's front)  <--its own session-->  synapse

Consequences, and each one is deliberate:

* **The handshake is ours.** `initialize` is answered locally, with our own session id.
  The client's session stays valid across any number of upstream restarts.
* **The mirror holds unanswered traffic.** A read that arrives while upstream is down is
  queued, not failed, up to `--queue-ms`. A mutation is never queued: a timeout is not a
  cancellation, and replaying a write double-applies it.
* **Late answers warm the cache.** If the client gives up waiting, the queued call keeps
  running; its result is stored under the request hash, so the client's retry is a cache
  hit rather than a second execution.
* **42i rotation decides what to do.** Distance accumulates on departures (failed
  handshake, timeout, 5xx) and is reset by a successful rotation — handshake plus one
  verified response. The rung chooses the policy. The scheme is the engine/server-manager
  one (`0→rung0, 8→1, 12→1, 48→2, 80→3`), because the quantity being judged is a
  server's health; MATH.md forbids carrying a rung between schemes.

Reads: every `tools/call` whose tool is not in MUTATING is cacheable. A coarse tool
may route by `action` instead (see ACTION_READS), because `query` and `save_summary`
are the same tool and only one of them writes.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import pathlib
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

READ_ONLY = {
    "synapse_search_codebase",
    "synapse_get_context",
    "synapse_inspect_files",
    "synapse_explore_graph",
    "synapse_codebase_insights",
    "synapse_capability_manifest",
    "synapse_change_review",
    "synapse_debug_trace",
    "synapse_test_quality",
    "synapse_manage_repos",  # list is a read; the other actions are writes (ACTION_READS)
}
MUTATING = {
    "synapse_modify_files",
    "synapse_knowledge_cache",
    "synapse_indexer_control",
    "ask_synapse",
}

# A tool name is too coarse for the knowledge cache: `query` returns results and
# writes nothing, while `save_summary` and `learn` write, and all three are the
# same tool. These are the only actions that are reads. Anything else on one of
# these tools is a write, including an action name this build has never seen, so
# a new upstream action fails closed instead of being replayed.
ACTION_READS = {
    "synapse_knowledge_cache": {"query"},
    "synapse_manage_repos": {"list"},
    "synapse_indexer_control": {"health", "status"},
}


def is_mutation(tool: str, args: dict | None) -> bool:
    """Whether one forwarding attempt mutates the store."""
    actions = ACTION_READS.get(tool)
    if actions is None:
        return tool in MUTATING
    return (args or {}).get("action") not in actions
SERVER_NAME = "lab-mirror"
STREAM_SECONDS = 300  # how long one GET /mcp stream is held open before the client reconnects

# Attribution is optional, caller-stamped, and never trusted as identity. The
# names are shared with ADHD's traffic log so one rotation can be read beside the
# agent action that caused it. `x-agent-message` is the exact join the README
# promises; the rest say which task and agent the message belongs to.
ATTRIBUTION_HEADERS = (
    ("x-attribution-id", "attribution_id"),
    ("x-agent-session", "agent_session"),
    ("x-agent-message", "agent_message"),
    ("x-agent", "agent"),
    ("x-task", "task"),
    ("x-isotope-id", "isotope_claim"),
    # Access context: which host/user/transport the action claims. The observed
    # peer is recorded separately from the socket and is the only trusted address.
    ("x-host", "host"),
    ("x-host-role", "host_role"),
    ("x-user", "user"),
    ("x-access", "access"),
    ("x-privilege", "privilege"),
)


def header_value(headers, name: str) -> str:
    """One header from an HTTPMessage or a plain dict, case-insensitively."""
    if headers is None:
        return ""
    value = headers.get(name) if hasattr(headers, "get") else None
    if value:
        return str(value).strip()
    low = name.lower()
    for key, item in headers.items():
        if str(key).lower() == low:
            return str(item).strip()
    return ""


def args_digest(args: object) -> str:
    """A stable digest of the caller's arguments, never the arguments themselves."""
    try:
        raw = json.dumps(args or {}, sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        raw = repr(args)
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


class Rotation:
    """42i distance as the server-manager scheme reads it (see MATH.md)."""

    INCREMENTS = {"handshake": 8, "timeout": 8, "upstream5xx": 8, "connect": 8}

    def __init__(self) -> None:
        self.distance = 0
        self.lock = threading.Lock()
        self.rotations = 0

    def depart(self, kind: str) -> None:
        with self.lock:
            self.distance = min(80, self.distance + self.INCREMENTS.get(kind, 8))

    def rotate(self) -> None:
        """A successful cycle closes: handshake plus a verified response returns phase.

        This is *health* telemetry — handshakes and catalog reloads count too, so it
        is deliberately not the ledger's id sequence. Sharing one number for both is
        how you manufacture a gap (a rotation with no record). The ledger id lives
        on the Mirror and advances only when a line lands.
        """
        with self.lock:
            self.distance = 0
            self.rotations += 1

    @property
    def rung(self) -> int:
        d = self.distance
        return 0 if d < 8 else 1 if d < 48 else 2 if d < 80 else 3

    @property
    def state(self) -> str:
        return ["HEALTHY", "MINOR", "DEGRADED", "COMPROMISED"][self.rung]


def read_shim(path: str | None, previous: str,
              stamp: tuple[int, int] | None) -> tuple[str, tuple[int, int] | None, bool]:
    """Read the shim if it changed, else return what we already have.

    Returns ``(text, stamp, changed)``. ``stamp`` is ``(mtime_ns, size)``: cheap
    to compare and enough to notice an edit. A missing or unreadable file keeps
    ``previous`` — the corrections must not vanish because someone truncated the
    file mid-write.
    """
    if not path:
        return "", None, False
    try:
        st = os.stat(path)
    except OSError:
        return previous, stamp, False
    current = (st.st_mtime_ns, st.st_size)
    if current == stamp:
        return previous, stamp, False
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return previous, stamp, False
    return text, current, True


def read_surface(path: str | None, previous: dict,
                 stamp: tuple[int, int] | None) -> tuple[dict, tuple[int, int] | None, bool]:
    """Read a tool-surface file if it changed, else return what we already have.

    Same contract as `read_shim`: `(entries, stamp, changed)`, and an unreadable or
    malformed file keeps `previous` so a half-written surface cannot blank the
    tools a session can see.
    """
    if not path:
        return {}, None, False
    try:
        st = os.stat(path)
    except OSError:
        return previous, stamp, False
    current = (st.st_mtime_ns, st.st_size)
    if current == stamp:
        return previous, stamp, False
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return previous, stamp, False
    if not isinstance(data, dict):
        return previous, stamp, False
    return data, current, True


def _valid_entry(spec: object) -> bool:
    """An entry names one tool, a non-empty list of providers, or a local handler."""
    if not isinstance(spec, dict):
        return False
    if "tool" in spec or "local" in spec:
        return True
    providers = spec.get("providers")
    return isinstance(providers, list) and any(
        isinstance(p, dict) and "tool" in p for p in providers)


class Surface:
    """The tool list a session is shown, instead of the upstream's full catalog.

    Each entry is a dotted public name mapped onto **one or more** providers, so an
    intent can be answered by whichever service is able to. Fixed arguments live in
    the entry, so the model is shown `kb.search.regex` with a `query` and not
    fourteen schemas it has to reason about. Names not on the surface are refused
    rather than forwarded, so hiding is enforcement and not decoration. The file is
    re-read on mtime: the surface is a live object, not a boot setting.
    """

    def __init__(self, path: str, separator: str = ".") -> None:
        self.path = path
        self.separator = separator
        self.lock = threading.Lock()
        self.version = 1
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data:
            raise ValueError(f"{path}: a surface must be a non-empty object")
        for name, spec in data.items():
            if not _valid_entry(spec):
                raise ValueError(f"{path}: {name!r} needs a 'tool' or a 'providers' list")
        st = os.stat(path)
        self.entries: dict = data
        self.stamp: tuple[int, int] | None = (st.st_mtime_ns, st.st_size)

    def reload(self) -> dict:
        with self.lock:
            entries, stamp, changed = read_surface(self.path, self.entries, self.stamp)
            if changed:
                if not all(_valid_entry(spec) for spec in entries.values()):
                    return self.entries  # keep the last good surface
                self.entries, self.stamp = entries, stamp
                self.version += 1
            return self.entries

    def tools(self) -> list[dict]:
        """The `tools/list` entries: dotted name, description, tight schema.

        The file always uses dots; `separator` decides what the client sees, so a
        stricter client can be given `kb_search_regex` from the same surface.
        """
        return [
            {
                "name": name.replace(".", self.separator),
                "description": spec.get("description", ""),
                "inputSchema": spec.get("inputSchema", {"type": "object", "properties": {}}),
            }
            for name, spec in self.reload().items()
        ]

    def spec(self, name: str) -> dict | None:
        """The raw declaration for a public name."""
        return self.reload().get(name.replace(self.separator, "."))

    def providers(self, name: str) -> list[dict]:
        """Every provider for a public name, in the order they should be tried.

        One intent, several services: the mirror asks each in turn and takes the
        first that answers. A single-provider entry is just the short form.
        """
        spec = self.reload().get(name.replace(self.separator, "."))
        if spec is None:
            return []
        if spec.get("local"):
            return []  # answered in-process, no service involved
        listed = spec.get("providers")
        if not listed:
            return [{"tool": spec["tool"], "defaults": spec.get("defaults") or {},
                     "target": spec.get("target"),
                     "pinned": spec.get("pinned") or []}]
        return [{"tool": p["tool"], "defaults": p.get("defaults") or {},
                 "target": p.get("target"),
                 "pinned": p.get("pinned") or spec.get("pinned") or []}
                for p in listed if isinstance(p, dict) and p.get("tool")]

    def isotope(self, name: str) -> str:
        """The canonical intent id for a public name, or '' when it declares none.

        The id belongs to the surface, not to the provider: it must be identical
        whichever service answers, which is what makes `x-mirror-provider`
        meaningful. Assignment follows the vault's isotope canon; the mirror only
        echoes it and never hashes on the hot path.
        """
        spec = self.reload().get(name.replace(self.separator, "."))
        if not spec:
            return ""
        return str(spec.get("isotope") or "")

    def resolve(self, name: str, args: dict | None) -> tuple[str, dict] | None:
        """First provider for a name: (upstream tool, defaults merged under caller args)."""
        providers = self.providers(name)
        if not providers:
            return None
        first = providers[0]
        merged = dict(first["defaults"])
        merged.update(args or {})
        return first["tool"], merged


class LedgerCollision(RuntimeError):
    """The rotation ledger already contains a duplicated id.

    A collision is one of three things and none of them is normal: the same
    observation logged twice (a benign retry), two observations given one id (one
    lost silently), or an id re-issued after a skipped write. Refusing to add more
    lines keeps the ambiguity from growing; renumbering is forbidden because the
    ids are already referenced by headers that were served.
    """

    def __init__(self, duplicates: dict[str, list[str]]) -> None:
        self.duplicates = duplicates
        detail = ", ".join(
            f"{rid} x{len(stamps)} ({', '.join(stamps)})" for rid, stamps in sorted(duplicates.items())
        )
        super().__init__(f"duplicate rotation ids in the ledger: {detail}")


class Mirror:
    def __init__(self, target: str, queue_ms: int, log_path: str, shim_path: str | None = None,
                 db_path: str | None = None, spawn: str | None = None,
                 repo: str | None = None, surface_path: str | None = None,
                 surface_separator: str = ".", accept_duplicate_ledger: bool = False) -> None:
        u = urllib.parse.urlparse(target)
        self.host, self.port, self.path = u.hostname, u.port or 80, u.path or "/mcp"
        self.queue_ms = queue_ms
        self.log_path = log_path
        # Which mirror served this observation. The headers name the provider and
        # the rotation, but not the observer, so a collector had to invent one
        # from the endpoint — fine for one mirror, wrong for two. Derived from
        # the log path (unique per instance) unless overridden, because the
        # target is the upstream, not this process.
        self.mirror_id = os.environ.get("KB_MIRROR_ID") or (
            "mirror-" + hashlib.sha256(os.path.abspath(log_path).encode()).hexdigest()[:8])
        self.rot = Rotation()
        self.lock = threading.Lock()
        self.ledger_lock = threading.Lock()
        # Per-request attribution for this thread. The worker thread emits its own
        # events without it, so a replayed/expired line never inherits a caller.
        self.attr = threading.local()
        # The keeper's id sequence: contiguous, and advanced only by a written line.
        self.ledger_seq = 0
        self.rotation_id = "r000000"
        # Byte offset already scanned, so the cross-process allocation sync reads
        # only lines another process appended since this one last looked.
        self._ledger_pos = 0
        self.ledger_seen: dict[str, list[str]] = {}
        self.ledger_duplicates: dict[str, list[str]] = {}
        self._resume_ledger()
        if self.ledger_duplicates and not accept_duplicate_ledger:
            raise LedgerCollision(self.ledger_duplicates)
        self.session_id = uuid.uuid4().hex
        self.upstream_sid: str | None = None
        self.catalog: list[dict] | None = None
        self.instructions: str = ""
        self.shim: str = ""
        self.shim_path = shim_path
        self.shim_stamp: tuple[int, int] | None = None
        self.shim_lock = threading.Lock()
        self.surface = Surface(surface_path, surface_separator) if surface_path else None
        self.db = db_path
        self.repo = repo
        self.spawn_cmd = spawn
        self.last_spawn = 0.0
        if shim_path:
            self.shim = pathlib.Path(shim_path).read_text(encoding="utf-8").strip()
            st = os.stat(shim_path)
            self.shim_stamp = (st.st_mtime_ns, st.st_size)
        self.cache: dict[str, dict] = {}
        self.queue: list[dict] = []
        self.stats = {"served": 0, "queued": 0, "cache_hits": 0, "refused": 0, "replayed": 0,
                      "shim_reloads": 0}
        # The unit of account: one verified answer to one intent is a rotation.
        # Counting them per isotope is what turns the log into a cost ledger.
        self.isotopes: dict[str, dict[str, int]] = {}
        self.worker = threading.Thread(target=self._drain, daemon=True)
        self.worker.start()
        # The mirror is the supervisor when --spawn is set, so it must reconcile:
        # a single boot attempt that loses the race with the spawned process would
        # otherwise leave it MINOR forever.
        threading.Thread(target=self._reconcile, daemon=True).start()

    # -- upstream -------------------------------------------------------
    def _upstream_at(self, target: str | None, method: str, params: dict | None,
                     timeout: float = 20.0) -> dict:
        """Send one call to the mirror's upstream, or to a provider's own endpoint.

        A foreign target gets no session id: `self.upstream_sid` belongs to the main
        upstream, and presenting it elsewhere would be a lie about who is speaking.
        """
        host, port, path, sid = self.host, self.port, self.path, self.upstream_sid
        if target:
            u = urllib.parse.urlparse(target)
            host, port, path, sid = u.hostname, u.port or 80, u.path or "/mcp", None
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream",
                   **self._attribution_headers()}
        if sid:
            headers["mcp-session-id"] = sid
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode()
            got_sid = resp.getheader("mcp-session-id")
            if got_sid and not target:
                self.upstream_sid = got_sid
            if resp.status >= 500:
                raise RuntimeError(f"upstream {resp.status}")
            if raw.lstrip().startswith(("event:", "data:")):
                raw = "".join(l[5:].strip() for l in raw.splitlines() if l.startswith("data:"))
            return json.loads(raw)
        finally:
            conn.close()

    def _upstream(self, method: str, params: dict | None, timeout: float = 20.0) -> dict:
        return self._upstream_at(None, method, params, timeout)

    def _call_any(self, attempts: list[tuple[dict, dict]],
                  timeout: float = 20.0) -> tuple[dict | None, dict | None, str | None]:
        """Ask each provider in turn; the first that answers wins.

        "Able to respond" is decided by the call, not by configuration: a refused
        connection, a 5xx, or a JSON-RPC error moves to the next provider. The error
        returned when nothing answers names the last one, so a failure is diagnosable.
        """
        error: str | None = None
        for provider, args in attempts:
            try:
                out = self._upstream_at(provider.get("target"), "tools/call",
                                        {"name": provider["tool"], "arguments": args}, timeout)
            except Exception as exc:  # noqa: BLE001
                error = f"{provider['tool']}: {exc}"
                continue
            if out.get("error") is not None:
                msg = (out["error"] or {}).get("message", "error")
                error = f"{provider['tool']}: {msg}"
                continue
            return out, provider, None
        return None, None, error

    @staticmethod
    def _provider_header(provider: dict | None) -> dict:
        if not provider:
            return {}
        return {"x-mirror-provider": provider.get("target") or provider["tool"]}

    def _local(self, public: str, spec: dict, msg_id, headers: dict) -> tuple[int, dict, dict]:
        """A tool the mirror answers itself — the handshake, not a proxied call.

        Free, and not a rotation: it is how a caller learns the *current* rotation
        id before it spends anything, which is what `barista.manifest` does for
        the pennies surface.
        """
        handler = spec.get("local")
        if handler != "manifest":
            return 200, {"jsonrpc": "2.0", "id": msg_id, "error": {
                "code": -32602,
                "message": f"{SERVER_NAME}: no local handler {handler!r}",
            }}, headers
        body = {"content": [{"type": "text", "text": json.dumps(self.manifest(), sort_keys=True)}],
                "resultType": "json"}
        return 200, {"jsonrpc": "2.0", "id": msg_id, "result": body}, \
            {**headers, **self._intent_headers(public)}

    def manifest(self) -> dict:
        """What this front *is*, and which parts of it are enforced.

        The `enforcement` map is deliberate (lab-safety's rule): a field that is
        only written down says `declared`, so nobody mistakes a price list for a
        gate. `off_surface` and `list_changed` are enforced at request time;
        `duplicates` is enforced at start and reported at runtime; `prices` is
        declared only.
        """
        reads: list[str] = []
        mutations: list[str] = []
        if self.surface is not None:
            for name in self.surface.reload():
                # Bucket by what the intent *does*, not by which tool it names:
                # `kb.cache.query` names a mutating tool and is still a read.
                providers = self.surface.providers(name)
                write = any(is_mutation(p["tool"], p.get("defaults") or {})
                            for p in providers)
                (mutations if write else reads).append(
                    name.replace(".", self.surface.separator))
        return {
            "server": SERVER_NAME,
            "version": "0.1",
            "surface": None if self.surface is None else {
                "path": self.surface.path,
                "tools": len(self.surface.entries),
                "version": self.surface.version,
            },
            "rotation": {
                "id": self.rotation_id,
                "rotations": self.rot.rotations,
                "ledger_seq": self.ledger_seq,
                "rung": self.rot.rung,
                "state": self.rot.state,
                "distance": self.rot.distance,
            },
            "enforcement": {
                "off_surface": "enforced",
                "list_changed": "enforced",
                "duplicates": "enforced-at-start, reported",
                "ledger_duplicates": len(self.ledger_duplicates),
                "prices": "declared: none set",
            },
            "classes": {"reads": sorted(reads), "mutations": sorted(mutations)},
            "isotopes": self.isotopes,
        }

    def _count(self, isotope: str, field: str) -> None:
        if not isotope:
            return
        with self.lock:
            row = self.isotopes.setdefault(isotope, {})
            row[field] = row.get(field, 0) + 1

    def _isotope_of(self, public: str) -> str:
        return self.surface.isotope(public) if self.surface is not None else ""

    def _set_attribution(self, headers, remote_addr: str = "") -> None:
        found = {}
        for name, key in ATTRIBUTION_HEADERS:
            value = header_value(headers, name)
            if value:
                found[key] = value
        client_session = header_value(headers, "mcp-session-id")
        if client_session:
            found["client_session"] = client_session
        forwarded = header_value(headers, "x-forwarded-for")
        if forwarded:
            # A caller writes this header; record it, never trust it as a peer.
            found["forwarded_for"] = forwarded
        if remote_addr:
            found["observed_peer"] = remote_addr
        self.attr.value = found

    def _current_attribution(self) -> dict[str, str]:
        return dict(getattr(self.attr, "value", {}) or {})

    def _remember_call(self, msg_id, public: str, args: object) -> None:
        """Add the request identity to the thread's attribution context."""
        current = self._current_attribution()
        current.update({"rpc_id": str(msg_id), "public_tool": public,
                        "args_digest": args_digest(args)})
        self.attr.value = current

    def _attribution_headers(self) -> dict[str, str]:
        current = self._current_attribution()
        return {name: current[key] for name, key in ATTRIBUTION_HEADERS
                if current.get(key)}

    def _intent_headers(self, public: str, provider: dict | None = None,
                        observation: str | None = None) -> dict:
        """Who answered, which intent they answered, and which observation it was.

        `x-mirror-isotope` + `x-mirror-provider` are the dedup proof: the same
        isotope from two providers is one intent. `x-mirror-id` names the
        observer, so a collector does not have to assume one endpoint is one
        mirror. `x-mirror-observation` is the ledger id this answer got — present
        exactly when the line landed, because `_emit_rotation` allocates the id
        and writes the line before the answer is composed. A cache hit carries no
        observation id: it is a duplicate of the rotation that populated the
        cache, not a new billed event.
        """
        out = dict(self._provider_header(provider))
        out["x-mirror-id"] = self.mirror_id
        # Read at answer time, not at request time: a served call advances the id
        # and the response should name the rotation it just completed.
        out["x-mirror-rotation"] = self.rotation_id
        if observation:
            out["x-mirror-observation"] = observation
        if self.surface is not None:
            isotope = self.surface.isotope(public)
            if isotope:
                out["x-mirror-isotope"] = isotope
        return out

    def _maybe_spawn(self) -> None:
        """Start the upstream ourselves if nobody else has.

        One owner is the point: an app-launched orphan holding the port is what made
        72,548 launchd children fail. With --spawn, the mirror is that owner and the
        app/launchd launch is redundant — so the spawn is debounced, and skipped when
        something is already listening.
        """
        if not self.spawn_cmd:
            return
        now = time.time()
        if now - self.last_spawn < 10:
            return
        import socket as _s

        probe = _s.socket()
        probe.settimeout(0.3)
        try:
            if probe.connect_ex((self.host, self.port)) == 0:
                return
        finally:
            probe.close()
        self.last_spawn = now
        subprocess.Popen(self.spawn_cmd, shell=True, start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._log({"event": "spawned_upstream", "cmd": self.spawn_cmd})

    def ensure_upstream(self, timeout: float = 20.0) -> None:
        try:
            out = self._upstream(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": SERVER_NAME, "version": "0.1"},
                },
                timeout=timeout,
            )
            result = out.get("result") or {}
            self.instructions = result.get("instructions", "")
            self.rot.rotate()
        except Exception:  # noqa: BLE001
            self.rot.depart("handshake")
            self._maybe_spawn()
            raise

    def reload_catalog(self) -> None:
        try:
            out = self._upstream("tools/list", {})
            tools = (out.get("result") or {}).get("tools")
            if tools:
                self.catalog = tools
                self.rot.rotate()
        except Exception:  # noqa: BLE001
            self.rot.depart("handshake")

    # -- the shim --------------------------------------------------------
    def _load_shim(self) -> str:
        """Return the corrections, re-reading the file when it changes on disk.

        The shim is served as the `instructions` of `initialize`, so before this
        an edit needed a restart of `dev.kb.mirror`. It is now re-read on mtime,
        which means a correction can be written and the next session picks it up.
        A missing or unreadable file keeps the last good copy rather than
        silently dropping the corrections.
        """
        with self.shim_lock:
            text, stamp, changed = read_shim(self.shim_path, self.shim, self.shim_stamp)
            if changed:
                self.shim, self.shim_stamp = text, stamp
                self.stats["shim_reloads"] += 1
                self._log({"kind": "shim_reload", "bytes": len(text)})
            return self.shim

    # -- the surface ------------------------------------------------------
    def surface_version(self) -> int:
        """Re-check the surface file and return its version (0 when there is none).

        `notifications/tools/list_changed` is emitted when this changes, so the
        check has to happen somewhere a stream can poll it.
        """
        if self.surface is None:
            return 0
        self.surface.reload()
        return self.surface.version

    # -- local answers ---------------------------------------------------
    def local_initialize(self, msg_id) -> dict:
        base = self.instructions or "lab-mirror: upstream not yet reached."
        shim = self._load_shim()
        if shim:
            base = shim + "\n\n---\n\n" + base
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2026-07-28",
                "capabilities": {"tools": {"listChanged": self.surface is not None}},
                "serverInfo": {"name": SERVER_NAME, "version": "0.1", "title": "Lab mirror"},
                "instructions": base,
            },
        }

    def _key(self, name: str, args: dict) -> str:
        return hashlib.sha256(json.dumps([name, args], sort_keys=True).encode()).hexdigest()

    def _scan_ledger(self, offset: int,
                     known: dict[str, list[str]] | None = None) -> tuple[int, dict[str, list[str]], int]:
        """Rotation ids from `offset` to EOF: highest, duplicates, and the new offset.

        `known` is the id history already seen; passing it makes a new line that
        reuses an old id visible as a duplicate instead of comparing the new
        chunk only against itself. The mirror keeps one such map for the life of
        the process: duplicate recomputation is O(history) per emission, which is
        fine at lab scale but is not a 100k-rotations-per-second design.

        Only records whose `event` is `rotation` are ledger lines. A cache hit can
        carry the rotation id of the call that filled it, so keying on the field
        alone would report every hit as a collision.

        Returns the duplicates as `{id: [timestamp, …]}`, which is what makes a
        collision nameable after the fact — the id alone cannot say which instance
        wrote which line (local-time#265).

        A torn or invalid line is skipped here so a restart can still resume; the
        trace reports the missing id as a gap. Do not silently repair the line:
        the skipped id is the finding.
        """
        highest = 0
        seen: dict[str, list[str]] = {} if known is None else known
        try:
            with open(self.log_path, "rb") as fh:
                fh.seek(offset)
                for raw in fh:
                    try:
                        rec = json.loads(raw.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    if rec.get("event") != "rotation":
                        continue
                    rid = rec.get("rotation") or ""
                    if len(rid) > 1 and rid[0] == "r" and rid[1:].isdigit():
                        highest = max(highest, int(rid[1:]))
                        seen.setdefault(rid, []).append(rec.get("ts") or "?")
                pos = fh.tell()
        except OSError:
            duplicates = {rid: stamps for rid, stamps in seen.items() if len(stamps) > 1}
            return highest, duplicates, offset
        duplicates = {rid: stamps for rid, stamps in seen.items() if len(stamps) > 1}
        return highest, duplicates, pos

    def _resume_ledger(self) -> None:
        """Continue the id sequence from the log, and name any existing collision.

        A keeper that restarts must not re-issue `r000001`: that would give two
        records the same id and make the sequence a history of processes rather than
        of rotations. The log is the ledger, so the highest id in it is the cursor.

        The cursor alone is not enough: it hides a duplicate, and a collector then
        cannot tell a retry from a collision or from an id skipped by a failed write.
        The scan records duplicates so `LedgerCollision` can refuse the start
        (local-time#265).
        """
        self.ledger_seen = {}
        highest, duplicates, pos = self._scan_ledger(0, self.ledger_seen)
        self._ledger_pos = pos
        self.ledger_duplicates = duplicates
        if highest:
            self.ledger_seq = highest
            self.rotation_id = f"r{highest:06d}"

    @contextlib.contextmanager
    def _ledger_flock(self):
        """An exclusive advisory lock across processes for allocate-and-write.

        `ledger_lock` serialises threads in one process; two processes appending to
        one log serialise here. Without it both read the same highest id and both
        append `seq+1` — the collision local-time#248/#265 measured.
        """
        lock_path = self.log_path + ".lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _sync_ledger(self) -> None:
        """Advance the cursor over lines another process wrote, under the flock.

        A truncated or rotated log resets the byte cursor but never the id
        sequence: the next segment starts at the next id, not at r000001. The
        trace only checks between the first and last id it sees, so run it against
        the old segment too; the boundary is not inferable from the new file.
        """
        try:
            size = os.path.getsize(self.log_path)
        except OSError:
            return
        if size < self._ledger_pos:          # the log was rotated or truncated
            self._ledger_pos = 0
        if size == self._ledger_pos:
            return
        highest, duplicates, pos = self._scan_ledger(self._ledger_pos, self.ledger_seen)
        self._ledger_pos = pos
        if highest > self.ledger_seq:
            self.ledger_seq = highest
            self.rotation_id = f"r{highest:06d}"
        self.ledger_duplicates = duplicates

    def _log(self, rec: dict) -> None:
        """Best-effort append for events that are not ledger records."""
        self._emit(rec)

    def _emit(self, rec: dict) -> bool:
        """Append one JSON line. False if it could not be written.

        Nothing may raise here: a log that cannot be written must not break a
        served call. But a *rotation* is only counted when its line lands — see
        `_emit_rotation` — so a failed write cannot manufacture an unbilled
        rotation either (lezz.go#72: a gap must be a finding, not an ambiguity).
        """
        rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        # Attribution is caller-stamped and optional. When present it is copied
        # beside the observation, never over it: the keeper's rotation id remains
        # the ledger id, and a missing stamp is reported as missing, not invented.
        for key, value in self._current_attribution().items():
            rec.setdefault(key, value)
        # The ledger carries the observer, not just the observation: a collector
        # correlating two mirrors of one intent must not have to guess which file
        # it is reading (local-time#262).
        rec.setdefault("mirror", self.mirror_id)
        rec["distance"] = self.rot.distance
        rec["state"] = self.rot.state
        try:
            with self.lock, open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            return True
        except OSError:
            return False

    def _emit_rotation(self, rec: dict) -> str | None:
        """Allocate the next rotation id, write the line, advance only if it landed.

        The keeper owns the id, and the id is contiguous by construction: calling
        it `r000042` means the record exists. The client's own counter (le.roy's
        `--tick`) is correlation, not proof — the tool cannot see a gap it was
        never shown.

        The allocation is serialised twice, because there are two kinds of
        concurrency and only one of them is in this process: `ledger_lock` for the
        threads here, `_ledger_flock` for a second process appending to the same
        log (a restart that overlaps its predecessor, or a mirror pointed at an
        existing `--log`). Inside the flock the cursor first catches up on lines the
        other process wrote, so `seq+1` is computed from the file, not from a stale
        copy of it (local-time#265).
        """
        with self._ledger_flock(), self.ledger_lock:
            self._sync_ledger()
            next_id = f"r{self.ledger_seq + 1:06d}"
            entry = {**rec, "rotation": next_id}
            if not self._emit(entry):
                with self.lock:
                    self.stats["unrecorded"] = self.stats.get("unrecorded", 0) + 1
                return None
            # Keep the in-memory id history current with our own line; otherwise
            # a later duplicate of this id would be compared only with the new
            # chunk and reported as clean.
            self.ledger_seen.setdefault(next_id, []).append(entry.get("ts") or "?")
            self.ledger_seq += 1
            self.rotation_id = next_id
            self._ledger_pos = os.path.getsize(self.log_path)
            self.rot.rotate()
            return next_id

    def _port_open(self) -> bool:
        import socket as _s

        probe = _s.socket()
        probe.settimeout(0.3)
        try:
            return probe.connect_ex((self.host, self.port)) == 0
        finally:
            probe.close()

    def _reconcile(self) -> None:
        while True:
            time.sleep(2.0)
            # Reachability is checked every tick: a catalog and a HEALTHY rung describe
            # the last successful call, not whether the port still has an owner.
            if not self._port_open():
                self.rot.depart("connect")
                self._maybe_spawn()
                continue
            if self.catalog is None or self.rot.rung > 0:
                try:
                    if not self.upstream_sid:
                        self.ensure_upstream(timeout=3.0)
                    # A verified call is what closes the rotation; without it the mirror
                    # would sit at MINOR long after the upstream recovered.
                    if self.catalog is None or self.rot.rung > 0:
                        self.reload_catalog()
                except Exception:  # noqa: BLE001
                    pass

    # -- the queue -------------------------------------------------------
    def enqueue(self, item: dict) -> None:
        with self.lock:
            self.queue.append(item)
            self.stats["queued"] += 1

    def _drain(self) -> None:
        while True:
            item = None
            with self.lock:
                if self.queue:
                    item = self.queue[0]
            if item is None:
                time.sleep(0.25)
                continue
            try:
                if not self.upstream_sid:
                    self.ensure_upstream()
                attempts = item.get("attempts") or [
                    ({"tool": item["name"], "defaults": {}, "target": None}, item["args"])]
                out, provider, _error = self._call_any(attempts)
                result = None if out is None else out.get("result")
                if result is not None:
                    with self.lock:
                        # The client never received this one: keep it marked unserved so
                        # its retry is a hit, once.
                        self.cache[item["key"]] = {"result": result, "unserved": True}
                        self.stats["replayed"] += 1
                    self.rot.rotate()
                    self.reload_catalog()
                    self._log({"event": "replayed", "tool": item["name"], "key": item["key"][:12]})
                    with self.lock:
                        self.queue.remove(item)
                    continue
            except Exception:  # noqa: BLE001
                self.rot.depart("connect")
            if time.time() > item["deadline"]:
                with self.lock:
                    self.queue.remove(item)
                self._log({"event": "expired", "tool": item["name"], "key": item["key"][:12]})
            else:
                time.sleep(0.5)

    # -- request handling ------------------------------------------------
    def _attempt_args(self, provider: dict, given: dict) -> dict:
        """Merge the caller's arguments under the intent's fixed ones.

        A name in `pinned` cannot be overridden. Without that, `kb.cache.query`
        could be turned into `save_summary` by passing an action — a write through
        a read-only surface, at a healthy rung, which is the one thing the intent
        list is supposed to prevent.
        """
        args = {**provider.get("defaults", {}), **(given if isinstance(given, dict) else {})}
        defaults = provider.get("defaults") or {}
        for name in provider.get("pinned") or ():
            if name in defaults:
                args[name] = defaults[name]
        # A scoped front carries its scope in the endpoint, not in the prompt.
        if self.repo and not args.get("repo_id"):
            args = {**args, "repo_id": self.repo}
        return args

    def handle(self, msg: dict, request_headers=None,
               remote_addr: str = "") -> tuple[int, dict | None, dict]:
        """Returns (http_status, json_response, extra_headers)."""
        self._set_attribution(request_headers, remote_addr)
        method = msg.get("method")
        msg_id = msg.get("id")
        headers: dict[str, str] = {"mcp-session-id": self.session_id,
                                   "x-mirror-rotation": self.rotation_id,
                                   **self._attribution_headers()}

        if method == "initialize":
            # Answer locally, but spend a short moment trying to carry the real
            # instructions: a client initializes once, so a placeholder here is the only
            # guidance that client will ever see.
            try:
                if not self.upstream_sid:
                    self.ensure_upstream(timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
            threading.Thread(target=self._boot, daemon=True).start()
            return 200, self.local_initialize(msg_id), headers
        if method in {"notifications/initialized", "notifications/cancelled"}:
            return 202, None, headers
        if method == "ping":
            return 200, {"jsonrpc": "2.0", "id": msg_id, "result": {}}, headers

        if method == "tools/list":
            if self.surface is not None:
                version = self.surface_version()
                return 200, {"jsonrpc": "2.0", "id": msg_id,
                             "result": {"tools": self.surface.tools()}}, \
                    {**headers, "x-mirror": f"surface-{version}"}
            if self.catalog is None:
                self.reload_catalog()
            if self.catalog is None:
                return 200, {"jsonrpc": "2.0", "id": msg_id,
                             "result": {"tools": []},
                             }, {**headers, "x-mirror": "degraded-no-catalog"}
            return 200, {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self.catalog}}, headers

        if method == "tools/call":
            params = msg.get("params") or {}
            public = params.get("name", "")
            given = params.get("arguments") or {}
            self._remember_call(msg_id, public, given)

            if self.surface is not None:
                spec = self.surface.spec(public)
                if spec is not None and spec.get("local"):
                    return self._local(public, spec, msg_id, headers)
                providers = self.surface.providers(public)
                if not providers:
                    self.stats["refused"] += 1
                    return 200, {"jsonrpc": "2.0", "id": msg_id, "error": {
                        "code": -32601,
                        "message": f"{SERVER_NAME}: {public!r} is not on this surface",
                    }}, {**headers, "x-mirror": "not-on-surface"}
            else:
                providers = [{"tool": public, "defaults": {}, "target": None}]

            attempts: list[tuple[dict, dict]] = [
                (provider, self._attempt_args(provider, given)) for provider in providers]

            name, args = attempts[0][0]["tool"], attempts[0][1]
            mutating = any(is_mutation(p["tool"], a) for p, a in attempts)
            # Cache by intent, not by provider: the contract is that either service
            # gives the same answer for the same name and arguments.
            key = self._key(public, [a for _, a in attempts])

            if mutating:
                if self.rot.rung >= 2:
                    self.stats["refused"] += 1
                    self._log({"event": "refusal", "tool": public,
                               "isotope": self._isotope_of(public),
                               "rotation": self.rotation_id,
                               "reason": "mutation-refused"})
                    return 200, {"jsonrpc": "2.0", "id": msg_id, "error": {
                        "code": -32001,
                        "message": f"{SERVER_NAME}: upstream {self.rot.state}; mutation {public} refused, not queued",
                    }}, {**headers, "x-mirror": "refused-mutation"}
                out, provider, error = self._call_any(attempts)
                if out is None:
                    self.rot.depart("connect")
                    return 200, {"jsonrpc": "2.0", "id": msg_id, "error": {
                        "code": -32002,
                        "message": f"{SERVER_NAME}: mutation {public} not replayed ({error})",
                    }}, {**headers, **self._intent_headers(public)}
                self._log({"event": "mutation", "tool": public,
                           "provider": provider["tool"],
                           "isotope": self.surface.isotope(public) if self.surface else ""})
                isotope = self._isotope_of(public)
                rid = self._emit_rotation({"event": "rotation", "tool": public,
                                           "kind": "mutation", "isotope": isotope,
                                           "provider": provider["tool"]})
                self._count(isotope, "rotations")
                unrecorded = {} if rid else {"x-mirror-unrecorded": "1"}
                return 200, {"jsonrpc": "2.0", "id": msg_id, "result": out.get("result")}, \
                    {**headers, **self._intent_headers(public, provider, observation=rid),
                     **unrecorded}

            with self.lock:
                entry = self.cache.get(key)
                hit = entry is not None and (entry["unserved"] or self.rot.rung >= 2)
                if hit:
                    entry["unserved"] = False
                    result = entry["result"]
            if hit:
                self.stats["cache_hits"] += 1
                isotope = self._isotope_of(public)
                self._count(isotope, "reused")
                self._log({"event": "cache_hit", "tool": public, "key": key[:12],
                           "isotope": isotope})
                return 200, {"jsonrpc": "2.0", "id": msg_id, "result": result}, \
                    {**headers, **self._intent_headers(public), "x-mirror": "cache"}

            if self.rot.rung < 3:
                out, provider, error = self._call_any(attempts)
                result = None if out is None else out.get("result")
                if result is not None:
                    with self.lock:
                        self.cache[key] = {"result": result, "unserved": False}
                        self.stats["served"] += 1
                    isotope = self._isotope_of(public)
                    rid = self._emit_rotation({"event": "rotation", "tool": public,
                                               "key": key[:12], "isotope": isotope,
                                               "provider": provider["tool"]})
                    self._count(isotope, "rotations")
                    unrecorded = {} if rid else {"x-mirror-unrecorded": "1"}
                    return 200, {"jsonrpc": "2.0", "id": msg_id, "result": result}, \
                        {**headers, **self._intent_headers(public, provider, observation=rid),
                         **unrecorded}
                if error:
                    self._count(self._isotope_of(public), "failed")
                    self.rot.depart("connect")

            fb = self._fallback(name, args)
            if fb is not None:
                with self.lock:
                    self.cache[key] = {"result": fb, "unserved": False}
                self._log({"event": "fallback", "tool": public, "source": "sqlite"})
                return 200, {"jsonrpc": "2.0", "id": msg_id, "result": fb}, \
                    {**headers, **self._intent_headers(public), "x-mirror": "sqlite-fallback"}

            # hold it, and let the worker warm the cache for the client's retry
            self._count(self._isotope_of(public), "held")
            self.enqueue({"key": key, "name": name, "args": args, "attempts": attempts,
                          "deadline": time.time() + self.queue_ms / 1000})
            retry = max(1, self.queue_ms // 1000)
            return 200, {"jsonrpc": "2.0", "id": msg_id, "error": {
                "code": -32000,
                "message": f"{SERVER_NAME}: upstream {self.rot.state}; {public} held, retry in ~{retry}s",
                "data": {"queued": True, "retry_after_s": retry, "key": key[:12]},
            }}, {**headers, **self._intent_headers(public), "x-mirror": "queued"}

        return 200, {"jsonrpc": "2.0", "id": msg_id, "error": {
            "code": -32601, "message": f"{SERVER_NAME}: method {method} not handled"}}, headers

    def _boot(self) -> None:
        try:
            self.ensure_upstream()
            self.reload_catalog()
        except Exception:  # noqa: BLE001
            pass

    # -- store fallback ---------------------------------------------------
    def _fallback(self, name: str, args: dict) -> dict | None:
        """Answer a read from the chunk store when the server is not answering.

        This is continuity, not correctness: the store is the same store the server
        reads, so it inherits every gap measured in ../NEEDLE.md — frontmatter is not
        in it, and JSON values are chunked without keys. What it buys is that the
        client gets addresses during a restart instead of a queue. Every result says
        so, and every result carries file + line so it can be verified.
        """
        if not self.db:
            return None
        try:
            con = sqlite3.connect(f"file:{self.db}?mode=ro", uri=True)
        except sqlite3.Error:
            return None
        try:
            if name == "synapse_search_codebase":
                repo = args.get("repo_id")
                q = args.get("query") or ""
                limit = int(args.get("limit") or 5)
                cols = "chunk_id, file_path, symbol, start_line, end_line, substr(raw_source,1,400)"
                if args.get("action") == "symbol":
                    rows = con.execute(
                        f"select {cols} from chunks where repo_id=? and symbol=? limit ?",
                        (repo, q, limit)).fetchall()
                else:
                    rows = con.execute(
                        f"select {cols} from chunks where repo_id=? and raw_source like ? limit ?",
                        (repo, f"%{q}%", limit)).fetchall()
                return {
                    "results": [
                        {"cid": r[0], "fp": r[1], "sym": r[2], "sl": r[3], "el": r[4], "sum": r[5]}
                        for r in rows
                    ],
                    "_mirror": {"source": "sqlite", "complete": False,
                                "note": "store fallback: addresses are the store's, and the store's gaps are the store's"},
                }
            if name == "synapse_inspect_files":
                action = args.get("action")
                if action == "read_chunk":
                    row = con.execute(
                        "select fp, sl, el, raw_source, sym from (select file_path fp, start_line sl, end_line el, raw_source, symbol sym from chunks where chunk_id=?)",
                        (args.get("chunk_id"),)).fetchone()
                    if not row:
                        return None
                    return {"chunk_id": args.get("chunk_id"), "file_path": row[0],
                            "start_line": row[1], "end_line": row[2], "symbol": row[4],
                            "raw_source": row[3],
                            "_mirror": {"source": "sqlite", "complete": False}}
                if action == "read_files" and args.get("path"):
                    rows = con.execute(
                        "select file_path, start_line, end_line, raw_source from chunks where file_path=? order by start_line",
                        (args["path"],)).fetchall()
                    if not rows:
                        return None
                    return {"files": [{"file_path": r[0], "start_line": r[1], "end_line": r[2],
                                       "raw_source": r[3]} for r in rows],
                            "_mirror": {"source": "sqlite", "complete": False}}
        except sqlite3.Error:
            return None
        finally:
            con.close()
        return None

    def status(self) -> dict:
        return {
            "server": SERVER_NAME,
            "session": self.session_id,
            "upstream_session": self.upstream_sid,
            "upstream": f"http://{self.host}:{self.port}{self.path}",
            "distance": self.rot.distance,
            "rung": self.rot.rung,
            "state": self.rot.state,
            "rotations": self.rot.rotations,
            "ledger_duplicates": self.ledger_duplicates,
            "catalog": 0 if self.catalog is None else len(self.catalog),
            "cache_entries": len(self.cache),
            "scoped_repo": self.repo,
            "surface": None if self.surface is None else {
                "path": self.surface.path,
                "tools": len(self.surface.entries),
                "version": self.surface.version,
            },
            "isotopes": self.isotopes,
            "queue_depth": len(self.queue),
            **self.stats,
            "log": self.log_path,
        }


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-mirror/0.1"
    protocol_version = "HTTP/1.1"
    mirror: Mirror

    def log_message(self, *a) -> None:
        return

    def _send(self, code: int, obj: dict | None, headers: dict) -> None:
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/status":
            return self._send(200, self.mirror.status(), {})
        if path == "/healthz":
            return self._send(200, {"ok": True}, {})
        if path == "/readyz":
            ready = self.mirror.rot.rung < 3
            return self._send(200 if ready else 503, {"ready": ready}, {})
        if path == "/mcp" and "text/event-stream" in (self.headers.get("Accept") or ""):
            return self._stream()
        return self._send(404, {"error": "not found"}, {})

    def _stream(self) -> None:
        """The server-to-client channel: the only place a list_changed can arrive.

        The mirror owns the session, so it owns this stream too. It polls the
        surface version (the file is re-read on mtime) and emits
        `notifications/tools/list_changed` when it moves; between changes it sends
        a comment so a proxy does not time the connection out.
        """
        m = self.mirror
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Mcp-Session-Id", m.session_id)
        self.end_headers()
        try:
            self.wfile.write(b": lab-mirror stream\n\n")
            self.wfile.flush()
            seen = m.surface_version()
            deadline = time.time() + STREAM_SECONDS
            while time.time() < deadline:
                time.sleep(1.0)
                version = m.surface_version()
                if version != seen:
                    seen = version
                    event = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
                    self.wfile.write(b"event: message\ndata: " + json.dumps(event).encode() + b"\n\n")
                    self.wfile.flush()
                else:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        try:
            msg = json.loads(self.rfile.read(length) or b"{}")
        except Exception:  # noqa: BLE001
            return self._send(400, {"error": "bad json"}, {})
        code, obj, headers = self.mirror.handle(msg, self.headers, self.client_address[0])
        self._send(code, obj, headers)


def prepare_log_path(path: str) -> None:
    """Create the log's parent directory only when it has one.

    A bare filename (the documented default) has an empty dirname, and
    ``os.makedirs("")`` raises ``FileNotFoundError`` regardless of
    ``exist_ok``. Keeping the empty case out of ``makedirs`` is what makes
    ``python3 mirror.py`` start.
    """
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:8587")
    ap.add_argument("--target", default="http://127.0.0.1:8585/mcp")
    ap.add_argument("--queue-ms", type=int, default=120_000)
    ap.add_argument("--log", default=os.environ.get("KB_MIRROR_LOG", "kb-mirror.jsonl"))
    ap.add_argument("--shim", help="markdown prepended to the instructions it serves")
    ap.add_argument("--spawn", help="command the mirror runs when the upstream is not listening")
    ap.add_argument("--repo", help="scope: inject this repo_id when a call omits one")
    ap.add_argument("--surface", help="JSON surface: dotted tool names -> upstream tool + fixed args")
    ap.add_argument("--surface-separator", default=".",
                    help="separator preserved in the surface's public names (default '.', which \
MCP allows for namespacing)")
    ap.add_argument("--db", default=os.environ.get("KB_MIRROR_DB"),
                    help="optional chunk store to read when the upstream is not answering")
    ap.add_argument("--accept-duplicate-ledger", action="store_true",
                    help="start even though the log already contains a duplicated rotation id; "
                         "the ids are a finding, not something to renumber (local-time#265)")
    args = ap.parse_args()

    host, _, port = args.listen.rpartition(":")
    if host not in {"127.0.0.1", "::1", "localhost"}:
        print("refusing a non-loopback bind: the mirror has no inbound auth", file=os.sys.stderr)
        return 2
    prepare_log_path(args.log)

    try:
        m = Mirror(args.target, args.queue_ms, args.log, args.shim, args.db, args.spawn,
                   args.repo, args.surface, args.surface_separator,
                   accept_duplicate_ledger=args.accept_duplicate_ledger)
    except LedgerCollision as exc:
        print(f"refusing to start: {exc}", file=os.sys.stderr)
        print("archive the log (do not renumber it), or pass --accept-duplicate-ledger "
              "to continue from the highest id", file=os.sys.stderr)
        return 2
    Handler.mirror = m
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    srv.daemon_threads = True
    print(f"lab-mirror {host}:{port} -> {args.target}  session-owned  queue={args.queue_ms}ms", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
