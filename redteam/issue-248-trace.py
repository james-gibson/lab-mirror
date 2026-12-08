#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 James Gibson
#
# issue-248-trace.py — the cross-node trace probe for local-time#248 (#262).
#
# The problem it makes measurable: with observation mirrors, one intent is seen
# more than once. Count observations and an attack inflates by the number of
# mirrors; count per node and a distributed attack vanishes, because each node
# sees a low rate. Both errors favour the adversary, and both are chosen by the
# counting rule rather than by the attack.
#
# What it records, per observation:
#
#     { mirror, ledger, rotation, provider, isotope, tick }
#
# where `rotation` is the mirror's x-mirror-rotation, `provider` its
# x-mirror-provider, `isotope` its x-mirror-isotope, and `mirror` is derived
# from the endpoint — because the mirror does not name itself in the headers,
# which is the gap this issue closes.
#
# Two halves, in the ticket's order: a seeded fixture proves the arithmetic of
# dedup (M observations -> N intents), and a live run shows the real tuple and
# its gaplessness. The fixture is not evidence about traffic; it is evidence
# that the counter is right.
#
# Determinism: mulberry32(42), no wall clock in the fixture. The live run uses
# the network and is labelled as such.
#
# Usage
#   ./issue-248-trace.py                      # fixture + live (127.0.0.1:8587)
#   ./issue-248-trace.py --offline            # fixture only
#   ./issue-248-trace.py --json out.json
#
import argparse
import collections
import http.client
import json
import sys
import os
import urllib.parse

SEED = 42
LIVE_INTENTS = [
    ("kb.index.status", {}),                              # billed: a rotation lands
    ("kb.mirror.manifest", {}),                           # unbilled: the free handshake
    ("kb.search.regex", {"query": "noise floor", "limit": 2}),   # billed
    ("kb.search.regex", {"query": "noise floor", "limit": 2}),   # cache hit
]


# ── the counting rule ───────────────────────────────────────────────────────

def observe(obs):
    """Collapse observations into intents.

    The dedup key is the isotope, per the mirror's own contract: two providers
    returning the same isotope gave the same intent. The mirror is part of the
    observation identity, not the intent identity.
    """
    intents = {}
    for o in obs:
        intents.setdefault(o["isotope"], []).append(o)
    per_node = {}
    for o in obs:
        per_node.setdefault(o["mirror"], set()).add(o["isotope"])
    fanout = {iso: len({o["provider"] for o in group}) for iso, group in intents.items()}
    return {
        "observations": len(obs),
        "intents": len(intents),
        "per_node_unique": {m: len(v) for m, v in per_node.items()},
        "per_node_max": max((len(v) for v in per_node.values()), default=0),
        "fanout_width": fanout,
        "max_fanout": max(fanout.values(), default=0),
        "duplicate_ratio": round(len(obs) / len(intents), 3) if intents else None,
    }


def gaps(obs):
    """A gapless ledger per mirror is what makes a missing line a finding.

    The mirror is explicit that the rotation counter is NOT the ledger id —
    sharing one is how you manufacture a gap that looks like quiet.

    A **gap** and a **duplicate** are different findings and must not be collapsed.
    A gap is an id that was skipped (a lost line). A duplicate is one id on two
    lines: a retry, or two observations given one id (one lost silently), or an id
    re-issued after a failed write (local-time#248/#265). Deduplicating before the
    arithmetic — which this used to do with `sorted(set(ids))` — reported a
    collision as "no gap", which is exactly the ambiguity the ledger exists to
    remove.

    Only `observation` is a ledger id. A cache hit carries a rotation id but no
    observation id; falling back to `rotation` would report every cache hit as a
    duplicate, which is the false positive this function exists to prevent.
    """
    out = {}
    for o in obs:
        rid = o.get("observation") or ""
        if not rid.startswith("r") or not rid[1:].isdigit():
            continue
        out.setdefault(o["mirror"], []).append(int(rid[1:]))
    report = {}
    for m, ids in out.items():
        counted = collections.Counter(ids)
        distinct = sorted(counted)
        expected = list(range(distinct[0], distinct[-1] + 1))
        missing = [n for n in expected if n not in counted]
        duplicates = [{"id": n, "count": c} for n, c in sorted(counted.items()) if c > 1]
        report[m] = {"first": distinct[0], "last": distinct[-1],
                     "observed": len(ids), "distinct": len(distinct),
                     "missing": missing, "duplicates": duplicates}
    return report


# ── the seeded fixture ──────────────────────────────────────────────────────

def mulberry32(seed):
    state = seed & 0xFFFFFFFF

    def nxt():
        nonlocal state
        state = (state + 0x6D2B79F5) & 0xFFFFFFFF
        t = state
        t = ((t ^ (t >> 15)) * (t | 1)) & 0xFFFFFFFF
        t ^= (t + (((t ^ (t >> 7)) * (t | 61)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        return ((t ^ (t >> 14)) & 0xFFFFFFFF) / 4294967296.0

    return nxt


def probe_fixture(seed=SEED):
    """12 intents, 3 mirrors, duplicates, a 3-way fan-out, and one dropped line.

    The distributed burst is the hard case: three providers see the same isotope
    in one tick, while each mirror individually sees one call.
    """
    rng = mulberry32(seed)
    mirrors = ["m-a", "m-b", "m-c"]
    obs = []
    rotations = {m: 100 for m in mirrors}
    ledger = {m: 1 for m in mirrors}
    for i in range(12):
        iso = "intent.%02d" % i
        # the burst: intent 07 fans out to all three in one tick
        observers = mirrors if i == 7 else [mirrors[int(rng() * 3)]]
        if i != 7 and rng() < 0.35:                      # honest failover: a second mirror
            observers.append(mirrors[(mirrors.index(observers[0]) + 1) % 3])
        for m in sorted(set(observers)):
            rotations[m] += 1
            rid = "r%06d" % rotations[m]
            obs.append({"mirror": m, "ledger": ledger[m], "rotation": rid,
                        "observation": rid,
                        "provider": "svc-%s" % m, "isotope": iso, "tick": 1000 + i // 2})
            ledger[m] += 1

    # Drop one observation of an intent that still has another observation, so
    # the id gap is visible without also deleting the intent from the observed
    # count. A sole observation would make "intents == 12" fail for the honest
    # fixture, which is not the dedup bug this test is for.
    dropped_index = next(i for i, o in enumerate(obs)
                         if sum(1 for other in obs if other["isotope"] == o["isotope"]) > 1)
    dropped = obs.pop(dropped_index)                     # a line that never landed
    ledger[dropped["mirror"]] += 1                       # ...so its id is skipped

    # A second failure mode, distinct from the drop: two observations given one id.
    # The mirror refuses to renumber (the id was already served), so the report has
    # to surface the collision rather than dedupe it away (local-time#265).
    twin = dict(obs[0])
    twin["tick"] += 1
    obs.append(twin)

    counted = observe(obs)
    g = gaps(obs)
    loss_detected = any(x["missing"] for x in g.values())
    collision_detected = any(x["duplicates"] for x in g.values())
    return {
        "probe": "fixture",
        "seed": seed,
        "claim": ("dedup on the isotope recovers the intent count; a dropped line is a visible "
                  "gap and a reused id is a visible collision, reported as two findings; "
                  "per-node counting misses a fan-out the global count sees"),
        "true_intents": 12,
        "dropped_record": dropped,
        **counted,
        "loss_detected": loss_detected,
        "collision_detected": collision_detected,
        "gaps": g,
        "verdict": "pass" if (loss_detected and collision_detected
                              and counted["intents"] == 12
                              and counted["max_fanout"] >= 3
                              and counted["per_node_max"] < 12
                              and counted["observations"] > counted["intents"]) else "violation",
    }


# ── the live run ────────────────────────────────────────────────────────────

def call(endpoint, name, args):
    u = urllib.parse.urlparse(endpoint)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args or {}}}
    try:
        conn.request("POST", u.path or "/", json.dumps(body),
                     {"Content-Type": "application/json",
                      "Accept": "application/json, text/event-stream"})
        resp = conn.getresponse()
        raw = resp.read()
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {}
        h = {k.lower(): v for k, v in resp.getheaders()}
        return {
            # the mirror names itself when it can; the endpoint is the fallback
            "mirror": h.get("x-mirror-id") or ("%s:%s" % (u.hostname, u.port)),
            "rotation": h.get("x-mirror-rotation"),
            "observation": h.get("x-mirror-observation"),
            "provider": h.get("x-mirror-provider"),
            "isotope": h.get("x-mirror-isotope"),
            "cached": h.get("x-mirror") == "cache",
            "status": resp.status,
            "body": body,
        }
    except Exception as e:  # noqa: BLE001
        return {"mirror": "%s:%s" % (u.hostname, u.port), "error": str(e)}
    finally:
        conn.close()


def get_status(endpoint):
    """Read the mirror's live status, including its runtime duplicate report.

    A duplicate that already exists is not visible in the observations this run
    produced; the process knows it and `/status` is how the probe asks.
    """
    u = urllib.parse.urlparse(endpoint)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15)
    try:
        conn.request("GET", "/status", headers={"Accept": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
        return json.loads(raw) if raw else {}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    finally:
        conn.close()


def manifest_from(obs):
    """Pull the mirror manifest out of the free `kb.mirror.manifest` response."""
    for o in obs:
        result = (o.get("body") or {}).get("result") or {}
        for item in result.get("content") or []:
            if item.get("type") != "text":
                continue
            try:
                parsed = json.loads(item.get("text") or "")
            except (TypeError, ValueError):
                continue
            if isinstance(parsed, dict) and isinstance(parsed.get("rotation"), dict):
                return parsed
    return None


def peer_observations(path, isotopes):
    """The same intents as seen by another mirror, joined on the isotope.

    This is the chain case: one client call, two ledgers. The isotope is the join
    key because the name rotates and the address is shared; the mirror id tells
    the two observations apart.
    """
    if not path or not os.path.exists(path):
        return {}
    seen = {}
    with open(path) as f:
        for line in f:
            try:
                rec = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            iso = rec.get("isotope")
            if rec.get("event") == "rotation" and iso in isotopes:
                seen[iso] = {"mirror": rec.get("mirror"), "rotation": rec.get("rotation"),
                             "provider": rec.get("provider"), "ts": rec.get("ts")}
    return seen


def ledger_rows(path):
    """Every rotation line in a mirror ledger, as a gap-check observation.

    A ledger line stores its id under `rotation`; `gaps()` reads `observation`
    only, because a cache hit carries a rotation but no observation and must not
    become a collision. Map the peer ledger's `rotation` explicitly here rather
    than teaching `gaps()` the fallback.
    """
    if not path or not os.path.exists(path):
        return []
    rows = []
    with open(path) as f:
        for line in f:
            try:
                rec = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            if rec.get("event") != "rotation":
                continue
            rid = rec.get("rotation")
            if rid:
                rows.append({"mirror": rec.get("mirror") or "unknown", "observation": rid})
    return rows


def probe_live(endpoint, intents=LIVE_INTENTS, peer_log=None, status=None, manifest=None):
    obs = [o for o in (call(endpoint, n, a) for n, a in intents) if not o.get("error")]
    if not obs:
        return {"probe": "live", "endpoint": endpoint, "observations": 0,
                "verdict": "unmeasured", "detail": "no mirror answered"}
    counted = observe(obs)
    peer = peer_observations(peer_log, {o.get("isotope") for o in obs if o.get("isotope")})
    chained = bool(peer) and all(iso in peer for iso in
                                 {o.get("isotope") for o in obs if o.get("isotope")})
    g = gaps(obs)
    peer_g = gaps(ledger_rows(peer_log))
    gapless = (all(not x["missing"] and not x["duplicates"] for x in g.values())
               and all(not x["missing"] and not x["duplicates"] for x in peer_g.values()))
    if status is None:
        status = get_status(endpoint)
    if manifest is None:
        manifest = manifest_from(obs)
    status_duplicates = (status or {}).get("ledger_duplicates") or {}
    status_clean = "error" not in (status or {}) and not status_duplicates
    try:
        ledger_seq = int(((manifest or {}).get("rotation") or {}).get("ledger_seq"))
    except (TypeError, ValueError):
        ledger_seq = None
    last_observation = max((x["last"] for x in g.values() if x.get("last") is not None),
                           default=None)
    tail_complete = (ledger_seq is not None and last_observation is not None
                     and last_observation >= ledger_seq)
    return {
        "probe": "live",
        "endpoint": endpoint,
        "peer_log": peer_log,
        "peer_observations": peer,
        "double_observed": chained,
        "claim": ("the trace tuple exists on the wire; the mirror names its cursor and its "
                  "runtime duplicate report"),
        **counted,
        "observations_detail": obs,
        "mirror_id_present": all(o.get("mirror", "").startswith("mirror-") for o in obs),
        # billed = a rotation landed for it; a local handler (provider absent) is
        # unbilled, and a cache hit is a duplicate of the rotation that filled it.
        "billed": [o for o in obs if o.get("provider") and not o.get("cached")],
        "unbilled": [o for o in obs if not o.get("provider")],
        "cached": [o for o in obs if o.get("cached")],
        "observation_ids": {
            "distinct": len({o.get("observation") for o in obs if o.get("observation")}),
            "billed": len([o for o in obs if o.get("provider") and not o.get("cached")]),
            "unique": len({o.get("observation") for o in obs if o.get("observation")})
            == len([o for o in obs if o.get("provider") and not o.get("cached")]),
        },
        # Gaps are measured, not asserted: only billed observation ids enter the
        # arithmetic, so a cache hit's rotation id cannot masquerade as a duplicate.
        "gaps": g,
        "peer_gaps": peer_g,
        "gapless": gapless,
        # The process knows about a pre-existing collision even when this run's
        # observations do not contain it; /status is how the probe asks.
        "status": status,
        "status_duplicates": status_duplicates,
        "status_clean": status_clean,
        "manifest_ledger_seq": ledger_seq,
        "last_observation": last_observation,
        "tail_complete": tail_complete,
        "verdict": ("pass" if all(o.get("isotope") and o.get("provider")
                                  and o.get("observation")
                                  for o in obs if o.get("provider") and not o.get("cached"))
                    and (chained or not peer_log) and gapless
                    and status_clean and tail_complete else "drift"),
        "detail": ("every billed observation carried the mirror id, isotope, provider and an "
                   "observation id; the gaps are computed per mirror, a cache hit is not a "
                   "duplicate, /status reports any pre-existing collision, and the manifest "
                   "ledger_seq catches a truncated tail"),
    }


def main(argv):
    ap = argparse.ArgumentParser(description="cross-node trace probe (#262)")
    ap.add_argument("--endpoint", default="http://127.0.0.1:8587/")
    ap.add_argument("--peer-log", help="another mirror's ledger, to prove double observation")
    ap.add_argument("--offline", action="store_true", help="fixture only")
    ap.add_argument("--json", dest="json_path")
    args = ap.parse_args(argv)

    report = {"ticket": "local-time#248", "issue": 262, "probes": [probe_fixture()]}
    print("[%s] fixture — %d observations, %d intents, per-node max %d, fan-out %d, gaps %s, duplicates %s"
          % (report["probes"][0]["verdict"], report["probes"][0]["observations"],
             report["probes"][0]["intents"], report["probes"][0]["per_node_max"],
             report["probes"][0]["max_fanout"],
             {m: g["missing"] for m, g in report["probes"][0]["gaps"].items() if g["missing"]},
             {m: g["duplicates"] for m, g in report["probes"][0]["gaps"].items() if g["duplicates"]}))
    if not args.offline:
        live = probe_live(args.endpoint, peer_log=args.peer_log)
        report["probes"].append(live)
        print("[%s] live — %d observations, %d intents, rotations %s"
              % (live["verdict"], live.get("observations", 0), live.get("intents", 0),
                 [(o.get("rotation"), o.get("isotope")) for o in live.get("observations_detail", [])]))

    verdicts = [p["verdict"] for p in report["probes"]]
    report["summary"] = {"pass": verdicts.count("pass"), "drift": verdicts.count("drift"),
                         "violation": verdicts.count("violation"),
                         "unmeasured": verdicts.count("unmeasured")}
    text = json.dumps(report, indent=2)
    if args.json_path:
        with open(args.json_path, "w") as f:
            f.write(text + "\n")
        print("wrote", args.json_path)
    else:
        print(text)
    return 0 if report["summary"]["violation"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
