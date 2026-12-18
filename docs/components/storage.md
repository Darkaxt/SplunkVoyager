# Storage compaction (`voyager/storage_compact/`)

Proof-preserving compaction of one investigation: legacy network runs, legacy entity part files and
`entities/mapper.db`. Run as `python -m voyager.storage_compact inspect <inv>` or
`python -m voyager.storage_compact compact <inv> [--automatic] [--recover-only]`, or by the workbench (Storage
page, idle tick when `auto_compact` is on).

## Module map

Dependency order, each module only imports the ones before it:

| Module | Owns |
| --- | --- |
| `common` | constants (`COMPACT_VERSION`, `FREE_RESERVE`, `MAX_KIND_EX_PER_SIG`, ...), sizes, free space, mapper `meta` get/set |
| `locking` | `_InvCompactLock` (in-process reentrant + cross-process file lock per investigation), `is_compaction_locked*`, `JobCheck` and the update-yield stop reason |
| `protect` | what must never be removed: relevance regexes, auth keep rules, anomalous hours/windows, and the two keep rules shared by pruning and its proof (`_kind_keeps`, `_auth_keep`) |
| `parity` | invariant counts, protected-proof snapshot/verify, the incident report + Credentials found digest |
| `recovery` | the undo file (`_Undo`), applying or dropping it, interrupted-round recovery, `resolve_recovery`, recovery status for the page |
| `network` | legacy network runs: derived-output validity, per-input SHA-256 coverage, the kept/compacted verdict, `compact_network_run` |
| `reclaim` | legacy entity parts → mapper.db, WAL checkpoint, returning freed pages (incremental vacuum or bounded copy-back) |
| `prune` | `compact_mapper_db`: planning and the bounded pruning rounds of `kind_ex`, orphan `sample_ev` and `auth_block` raw text |
| `inspection` | `inspect_investigation` (cached by file identity) and the sizes/flags the Storage page shows |
| `compact` | `compact_investigation` (the whole job and its recorded outcome), `last_compaction`, CLI `main` |

`__init__` re-exports every name, so `from voyager import storage_compact as sc; sc.X` keeps working. A test that
patches a function must patch it in the module that looks it up (`sc.prune._round_budget`, `sc.parity._report_parity_digest`);
patch the package only for names the workbench calls through it (`inspect_investigation`, `is_compaction_locked`,
`compact_investigation`, `_parsers_status`).

## Invariants

- Never lose a detection: the invariant counts (`parity._invariant_counts`) are identical before and after each round,
  and every example `protect` keeps is still there with the same hash before COMMIT.
- The incident report and Credentials found digest are identical after pruning, or the round is undone from the
  undo file. A failed or unknown check keeps the data.
- A round's undo file is committed before its deletes; an interrupted round is restored (or held for
  `resolve_recovery`) before anything else runs. A kept undo or a retained legacy `mapper.backup.db` blocks
  compaction until the owner resolves it; it is never overwritten.
- Network compaction removes only input files whose coverage is proven; `export/` and `slices/` are never removed.
- Pruning never copies the store: rounds are bounded by free space, not store size. An incremental store returns
  its freed pages with `PRAGMA incremental_vacuum`, no copy. An older (non-incremental) store is converted once,
  only when the disk has room for twice its live data plus `FREE_RESERVE`: `VACUUM INTO` a checked copy of the
  live data, then a journalled copy-back (`reclaim._rewrite_incremental`); without that room its freed pages stay
  in the file for reuse.
- One compactor per investigation (`_InvCompactLock`); writers see it through `is_compaction_locked`.
- A waiting update (`UPDATE_YIELD_REASON`) is honoured after one unit of new progress, never later: one newly
  committed conversion window of an export-era network run (`convert_export(after_window=...)`, the last
  window included, before the rebuild), one legacy part import, one prune round. Windows committed by an
  earlier job are resumed, not redone, and never count as a unit, so a restarted job yields after its first
  new window (#64).
- The final rebuild of a conversion (`network_stream.refresh(final=True)`) records each finished phase (analysis,
  attack store, report view, HTML report) in `.convert/refresh.json`, keyed by the store's groups and windows.
  A waiting update is honoured between phases; the next call skips the recorded phases only while every output
  is exactly as recorded (size and time), else it redoes them all. Only the final rebuild touches the record; a
  refresh between (`final=False`) never does (#68). The record is removed once the rebuild is whole. The
  analysis phase itself is not interruptible.

## Conversion cost (measured on synthetic data, 2026-12-16)

- A conversion window's time is almost all Payload Analyzer's assessor, run once per distinct
  (site, path, query) group in `NetworkSink._is_payload`; JSON parsing is a few percent, SQLite writes 1-15%.
  Cost grows with the share of groups kept as payloads (kept groups are written, and rebuilt at the end).
- The final rebuild scales with the DISTINCT kept groups in the store's `grp` table: about 1 ms and 4 KB of
  memory per kept group (55k kept: 57 s, 373 MB; 222k: 143 s, 1.05 GB), about 64% of it in the analysis phase.
  The memory is O(kept) because `payload_analyzer.build_report` holds every unit and `analysis.json` is written
  whole.
- Design 2, not built: an incremental final rebuild (units persisted per window in SQLite, only new or changed
  units analysed, attack store, view and findings built from that store) is the only way to bound that memory.
  Build it when a real run's distinct kept groups reach the millions (several GB for the rebuild); below about
  1M it stays under about 20 min and 4 GB.

## Conversion is explicit; staging is not savings (#81)

- Automatic and ordinary Compact never start or resume an export-era conversion. Only `--convert` (the
  investigation page's "Convert old network runs…", with its growth warning) does. Without it, convert_export runs
  `recover_only`: an `installing` record is rolled back (also in recovery-only passes, and on a case whose Compact
  the user stopped), a `cleaning` record finishes its proven removal, and an `installed` one waits for an explicit
  conversion to prove and finish it.
- An explicit conversion checks the free disk before each window (reserve plus twice the part) and before and after
  each phase of the final rebuild (reserve plus twice the stage's stream.db). When there isn't room, it stops with
  the stage kept and resumable. No fixed peak is promised.
- Inspection counts an export-era run's export as `conversion_input_bytes` (not reclaimable), `.convert` as
  `staging_bytes`, and `.convert-old` as `old_bytes`. None of them is in `reclaimable_bytes_est`, and an export
  run alone no longer sets `needs_compaction`.
- A user's Stop sticks: automatic passes skip a case whose newest non-recovery Compact job carries the yield
  "stopped by you", until a Compact is started by hand. Recovery still runs.
  Stop gives the worker two seconds to cooperate. The server also picks up outstanding requests after
  restart, even with automatic compaction off. Only the matching launch's storage child with the case
  lock open can be interrupted. The server never removes locks or undo files. Recovery, an ongoing
  install or a database rewrite can delay exit; Jobs shows the blocker. Update yields do not escalate.
- `network_stream.convert_scratch(nd, verify_source=True)` is the shared, read-only verdict on a pre-install stage:
  (owned files, unknown entries). It refuses when there is a record or `.convert-old`, a link, or (verify_source) a
  marker that doesn't match the intact export. `storage_compact.discard_convert_stage` deletes only owned files,
  marker last, under admission plus the compaction lock. It refuses on anything unknown. The whole-case rebuild
  calls convert_scratch and deletes through its own cursor. A stale stage is dropped the same way by a conversion,
  never with rmtree.
- Before writing anything, a conversion with no record refuses a stage holding unknown entries or links, and a
  `.convert-old` without its record, even when the marker matches. It starts a stale stage over only once that
  stage is wholly gone: a file in use stops it with the old marker kept. An export that no longer maps to its
  windows fails with the stage kept, because the stage may be the only copy of a missing window (audit of #81).
- An older entity database hands freed pages back to the disk only by a one-time rewrite that needs free space
  for twice its live data plus the reserve (a copy and its journal). That is separate from the bounded pruning
  rounds. Without the room, the space stays reusable inside the database.

## Removable-bytes counter (automatic trigger)

- `mapper_meta.removable_bytes` holds the bytes of rows that compaction would delete. It is kept at write time,
  in the window's own transaction: each new hourly example past `MAX_KIND_EX_PER_SIG` in its (run, tag, sig)
  group adds its kind_ex row, plus the event it alone stored. Sizes use pruning's own measures (`kind_ex_bytes`,
  `sample_ev_bytes`). An example whose event is relevant is always kept and never counted. Examples kept for
  anomalous hours are counted (anomalies are known only later), and compaction's reset takes them off again.
- Each pruning round, undoably, subtracts what it deleted. Once the kind_ex and orphan passes are done, it sets the
  counter to 0: what is left is protected. A new store starts at 0. A store from before the counter has no key
  (unknown) until its first compaction.
- The idle trigger reads free pages and the counter in one read transaction (no scan) and compares their sum with
  the same threshold (1% of the store, 64 to 1024 MiB). An unknown or unreadable counter is never zero: free pages
  alone must then reach the threshold. A trigger reached by removable rows alone needs only a pruning round's
  bounded room, never the rewrite room. Auth raw-text stripping is an in-place rewrite and isn't counted.
