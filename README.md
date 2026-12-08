# lab-mirror

A loopback-only MCP session mirror. It terminates the client session at the
front, keeps its own session to the upstream, and records one rotation per
verified answer.

This repository is a public snapshot of two files from the lab's private `kb`
vault, published so the rotation-ledger fix in
[local-time#265](https://github.com/james-gibson/local-time/issues/265) is
readable and reproducible. It is not a claim that the whole lab is open; it is
the smallest artifact that makes the id work checkable.

## The failure

The mirror's rotation id was documented as contiguous by construction: calling a
record `r000042` meant the record existed. It was not unique across process
overlap. `_emit_rotation` held an in-process lock and seeded the cursor from the
highest id in the file, so two processes appending to one log both allocated
`seq+1` and both landed it. The trace deduplicated before the arithmetic, so a
collision was reported as "no gap".

Measured on two processes racing 40 allocations each into one log:

```
legacy: 80 emitted, 42 unique, 38 duplicate ids
modern: 80 emitted, 80 unique, 0 duplicate ids
```

The fix has four parts:

- an exclusive `flock` on `<log>.lock` around allocate-and-write;
- a file-seeded cursor that catches up on lines another process appended;
- refusal by default (`LedgerCollision`) when the existing log contains a
  duplicate id, naming the colliding ids;
- `--accept-duplicate-ledger` as an explicit historical override, which resumes
  from the highest id and never renumbers the existing lines;
- runtime collisions reported in `/status` and in the `manifest` enforcement
  map, because a mid-run collision from a mixed-version process is still a
  finding even when it cannot be refused at startup.

The trace reports `missing` and `duplicates` separately, and the live probe
computes the same gaps. A cache hit carries a rotation id but no observation id,
so it is not counted as a collision. The live probe also reads `/status` and
fails on a pre-existing `ledger_duplicates`, and compares the last observed id
against `manifest().rotation.ledger_seq` so a truncated tail is not read as
clean. A gap and a collision are different findings; neither is normal.

## Safety

**This program has no inbound authentication.** It refuses any `--listen` host
other than `127.0.0.1`, `::1`, or `localhost`, and it refuses *before* it
creates the server:

```
$ python3 mirror.py --listen 0.0.0.0:8587
refusing a non-loopback bind: the mirror has no inbound auth
$ echo $?
2
```

There is deliberately no `--force`. A public bind would be an unauthenticated
MCP endpoint, which is the offense this guard exists to make unrepresentable. If
you need remote access, put an authenticated gateway in front of it; that
gateway is not part of this repository.

`--spawn` runs a local command when the upstream is not listening. It is opt-in
and should be treated as a local supervisor setting, not a sandbox.

## Run

```sh
python3 -m unittest discover -v
python3 redteam/issue-248-trace.py --offline
```

The test suite requires a POSIX host (`fcntl`). It runs the original 43 tests
plus fourteen ledger/guard tests. The race test uses a POSIX `fork` start method and
allocates 80 ids across two processes; it asserts the exact sequence
`r000001` .. `r000080`, not merely that the ids are unique. The guard test also
starts the default invocation with a bare `--log` filename.

## Layout

```
mirror.py                       the loopback proxy and ledger allocator
test_mirror.py                  the original unit suite (43 tests)
test_ledger.py                  race, refusal, default-start, runtime, live-gap/status/tail tests
redteam/issue-248-trace.py      the cross-node counting and gap/collision probe
```

## Source

Copied from the private `kb` vault on 2026-12-08, with the same source fixes
applied in both places. The default `--log` is `kb-mirror.jsonl` in the current
directory; a parent directory is created only when the path has one. The
`--db` path is optional (`KB_MIRROR_DB`), so the public copy does not carry a
machine-specific path.

The review snapshot is pinned at `51bec88da1388c73b254a2abbedcc218a06ea9fb`;
current `main` adds the live `/status` and tail checks after that review. A CDN
serving `main` can lag, so use the commit-pinned raw URL when the exact line
matters:

`https://raw.githubusercontent.com/james-gibson/lab-mirror/51bec88da1388c73b254a2abbedcc218a06ea9fb/mirror.py`

The declaration, curve and research artifacts for local-time#248 are not in this
repository; this repo is the ledger and trace only.

## License

AGPL-3.0-only. See [LICENSE](LICENSE).

Copyright (C) 2026 James Gibson.
