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
  A waiting update is honoured between phases; the next call skips the recorded phases while their results are
  there, and the record is removed once the rebuild is whole. The analysis phase itself is not interruptible.
