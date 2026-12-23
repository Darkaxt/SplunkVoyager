"""
Q1: quota-aware source profiler. Inventories the sourcetypes Splunk saw in the last 24 hours, then samples each
one into an anonymised structure report in the local outbox (nothing is sent).

    python -m voyager.sources.profiler --data-dir DATA --inv-root INVESTIGATIONS --quota-mb N [--base URL ...]

Searches run one at a time through the exporter in this process (one window, the `--quota-mb` margin); their rows
stay in memory and are dropped once read (nothing is written to disk):
- `index=* | stats count by index, sourcetype` over the last 24 hours (the inventory);
- per sourcetype, `index=* sourcetype=<quoted> | head 1000 | fields _time _raw index sourcetype source host`, the
  same `| head 1000 | fieldsummary`, and (V11) the families' signature counts over the newest 100,000 events of the last 24 hours, stats only
  (`families.signature_spl`: one row of counts comes back).
Order: sourcetypes whose report the leak check blocked (Release 10.2), then those the investigations' transforms returned unparsed (window summaries in each `graph.db`, most
events first), then by inventory count. A sourcetype profiled less than `--refresh-days` ago is skipped.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

from voyager import common
from voyager import progress
from voyager import pull
from voyager.common import spl_quote
from voyager.sources import github
from voyager import families
from voyager.sources.anonymise import Blocked, ValueSet, anonymised_body
from voyager.sources.shape import Profile
from voyager.sources.store import open_sources, shape_hash

EARLIEST = "-24h"
INVENTORY_SPL = "index=* | stats count by index, sourcetype"
NAME_FIELDS = ("index", "sourcetype", "source", "host")
RELOAD_EXIT_CODE = 42
_ROOT = Path(__file__).resolve().parents[2]
_CHECKPOINT_TTL_S = 24 * 3600


def code_fingerprint(root: Path | None = None) -> str:
    """Fast digest of on-disk family/source parser code + updater state, so a long-running profiler detects updates
    at the next sourcetype boundary without requiring git."""
    base = Path(root) if root is not None else _ROOT
    h = hashlib.sha256()
    for sub in ("voyager/families", "voyager/sources"):
        d = base / sub
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.py")):
            try:
                st = p.stat()
                h.update(f"{sub}/{p.name}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
            except OSError:
                continue
    state_p = base / "data" / "update_state.json"
    try:
        st = state_p.stat()
        h.update(f"update_state:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
    except OSError:
        pass
    return h.hexdigest()


def _running_sha() -> str:
    try:
        from voyager import updater
        return str(updater.running_version().get("sha") or "")
    except Exception:
        return ""


def _sync_job_meta(parsers: dict, code_sha: str) -> None:
    """Record the actually running parser versions and code SHA in job.json (when launched under jobrun)."""
    try:
        from voyager import jobrun, voyager_settings
        from voyager.sources.beacon import version
        stage_file = voyager_settings.env(progress.ENV)
        if not stage_file:
            return
        jf = Path(stage_file).parent / "job.json"
        if not jf.is_file():
            return

        def _upd(d):
            meta = dict(d.get("meta") or {})
            meta.update(parser_versions=parsers, app_version=version(), code_sha=code_sha, supports_reload=True)
            d["meta"] = meta

        jobrun.modify(jf, _upd)
    except Exception:
        pass


def _checkpoint_path(data_dir) -> Path:
    return Path(data_dir) / "sources" / "inventory_checkpoint.json"


def _save_checkpoint(data_dir, inventory: dict, names: set, created_at: float, reloading: bool = True) -> None:
    p = _checkpoint_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    common.write_json_atomic(p, {
        "inventory": inventory,
        "names": sorted(names),
        "created_at": float(created_at),
        "reloading": bool(reloading),
    })


def _load_reload_checkpoint(data_dir, now: float | None = None):
    """Consume a fresh reload checkpoint saved right before a code-update reload; returns (inventory, names, created_at)
    or None if no active reload checkpoint exists."""
    p = _checkpoint_path(data_dir)
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or not d.get("reloading"):
        return None
    created = float(d.get("created_at") or 0)
    if (now or time.time()) - created > _CHECKPOINT_TTL_S:
        return None
    inv = d.get("inventory")
    if not isinstance(inv, dict) or not inv:
        return None
    names = {str(x) for x in (d.get("names") or []) if x}
    # Clear the reloading flag so an unrelated future run still refreshes the inventory.
    _save_checkpoint(data_dir, inv, names, created, reloading=False)
    return {str(k): int(v) for k, v in inv.items()}, names, created


def sample_spl(sourcetype) -> str:
    return f"index=* sourcetype={spl_quote(sourcetype)} | head 1000 | fields _time _raw index sourcetype source host"


def summary_spl(sourcetype) -> str:
    return f"index=* sourcetype={spl_quote(sourcetype)} | head 1000 | fieldsummary"


def parse(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--inv-root", default="", help="investigations folder (unparsed sourcetypes go first)")
    ap.add_argument("--quota-mb", type=int, default=0, help="Splunk search-disk margin, passed to the exporter")
    ap.add_argument("--refresh-days", type=float, default=7)
    ap.add_argument("--key-words", default="", help="the owner's extra generic key words (shape_key_words)")
    ap.add_argument("--families", default="", help="the owner's source families (source_families: st-x=http)")
    github.add_post_args(ap)
    ap.add_argument("--base")
    ap.add_argument("--locale")
    ap.add_argument("--app")
    ap.add_argument("--poll", type=int, default=15)
    return ap.parse_args(argv)


class ProfileSink:
    """The exporter's window sink for one profiler search (voyager.pull protocol): the rows stay in memory (each
    search is `| head 1000` or a fieldsummary, one window), never on disk."""

    def __init__(self):
        self.kept, self.window = [], []

    def done(self, n):
        return False

    def begin(self, w):
        self.window = []

    def rows(self, rows):
        for r in rows:
            if isinstance(r, dict) and isinstance(r.get("result"), dict):
                r = r["result"]
            if isinstance(r, dict):
                self.window.append(r)

    def commit(self, w, records):
        self.kept.extend(self.window)
        self.window = []

    def abort(self, w):
        self.window = []


def search(a, work: Path, spl: str, consume, log):
    """Run one search in this process; hand its rows to `consume`; keep nothing. Returns True when it finished."""
    out = work / f"s-{time.time_ns()}"
    out.mkdir(parents=True)
    sink = ProfileSink()
    try:
        try:
            rc = pull.run_pull(pull.session(a.base, a.locale), spl, out, EARLIEST, "now", sink, grow=False,
                               quota_mb=a.quota_mb, max_jobs=1, app=a.app, poll=a.poll)
        except Exception as e:
            log(f"  the search failed ({type(e).__name__}: {e})")
            return False
        if rc != 0:
            log(f"  the search failed (exporter exit {rc})")
            return False
        consume(sink.kept)
        return True
    finally:
        shutil.rmtree(out, ignore_errors=True)


def unparsed_sourcetypes(inv_root) -> dict:
    """Events per sourcetype that had unparsed events, over every investigation: the entity mapper's pulls (their
    kinds no family reads, mapper.db) and an older investigation's transform windows (graph.db)."""
    from voyager.sources import coverage
    out: dict = {}
    if not inv_root or not Path(inv_root).is_dir():
        return out
    for _, _, run, ws in coverage.all_runs(Path(inv_root)):
        for s in ws:
            if int(s.get("unparsed") or 0) <= 0:
                continue
            ps = s.get("parsed_sourcetypes") if run == "mapper" else None
            for st, n in (s.get("sourcetypes") or {}).items():
                if ps is None or int(n or 0) > int(ps.get(st) or 0):     # the mapper's: only the unread sources
                    out[st] = out.get(st, 0) + int(n or 0)
    return out


def last_inventory(data_dir) -> float:
    st = open_sources(data_dir)
    try:
        return float(st.get_meta("inventory_at") or 0)
    finally:
        st.close()


def parsers_changed(data_dir) -> bool:
    """M2: the family parsers differ from those of the last finished run (or no run recorded them)."""
    st = open_sources(data_dir)
    try:
        rec = st.get_meta("parser_versions")
    finally:
        st.close()
    try:
        return json.loads(rec) != families.versions() if rec else True
    except ValueError:
        return True


def profile_one(a, work, store, sourcetype, names, extra, log):
    prof, values, says = Profile(), ValueSet(Path(a.data_dir) / "sources"), {}
    try:
        def take_events(rows):
            for ev in rows:
                for _, v in prof.add(ev):
                    values.add(v)
                for f in NAME_FIELDS:
                    if ev.get(f):
                        names.add(str(ev[f]))

        def take_summary(rows):
            for r in rows:
                if r.get("field"):
                    says[str(r["field"])] = r

        if not search(a, work, sample_spl(sourcetype), take_events, log):
            return "failed"
        if not search(a, work, summary_spl(sourcetype), take_summary, log):
            return "failed"
        sig = []
        if not search(a, work, families.signature_spl(sourcetype), sig.extend, log):
            log("  the signature counts are left out of this report")
        ps = store.pseudonym("sourcetype", sourcetype)
        d = families.bind(prof.to_dict(), families.parse_bindings(a.families).get(ps))
        counts = families.signature_counts(sig)
        if counts:
            d["signatures"] = counts                    # V11: not part of the shape (shape_hash leaves counts out)
        try:
            body, status, reason = anonymised_body(ps, d, says, values, names, extra), "pending", ""
        except Blocked as b:
            body, status = "", "blocked"
            reason = "the leak check found a sample " + " and a ".join(b.categories) + " in the report"
        eid = store.queue(ps, "sourcetype", body, shape_hash(d), status, reason, d, "splunk")
        log(f"{ps}: {d['events']} events, {len(d['keys'])} keys -> {'unchanged' if eid is None else status}")
        return "unchanged" if eid is None else status
    finally:
        values.close()


def main(argv=None, log=print):
    from voyager import splunk_export
    splunk_export.keep_awake(True)
    try:
        return _main(argv, log)
    finally:
        splunk_export.keep_awake(False)


def _main(argv=None, log=print):
    a = parse(argv)
    extra = set(a.key_words.lower().split())
    work = Path(a.data_dir) / "sources" / "work"
    start_stamp = code_fingerprint()
    parsers = families.versions()
    code_sha = _running_sha()
    _sync_job_meta(parsers, code_sha)
    inventory: dict = {}
    names: set = set()
    inventory_at = 0.0

    def take_inventory(rows):
        for r in rows:
            st = str(r.get("sourcetype") or "")
            if st:
                inventory[st] = inventory.get(st, 0) + int(float(r.get("count") or 0))
                names.add(st)
                if r.get("index"):
                    names.add(str(r["index"]))

    resumed = _load_reload_checkpoint(a.data_dir) if a.refresh_days > 0 else None
    if resumed is not None:
        inventory, names, inventory_at = resumed
        log(f"Resumed inventory checkpoint after update ({len(inventory)} sourcetypes)")
    else:
        progress.stage("Inventory of sourcetypes")
        log("Inventory: sourcetypes of the last 24 hours")
        if not search(a, work, INVENTORY_SPL, take_inventory, log):
            return 1
        inventory_at = time.time()

    store = open_sources(a.data_dir)
    reloading = False
    try:
        store.set_meta("inventory_at", str(inventory_at))
        store.set_meta("profiler_running", json.dumps({
            "pid": os.getpid(), "parsers": parsers, "code_sha": code_sha, "started_at": time.time(),
        }))
        unparsed = unparsed_sourcetypes(a.inv_root)
        blocked = {r[0] for r in store.db.execute("SELECT pseudonym FROM outbox WHERE status='blocked'")}
        # Release 10.2: blocked reports are made again first, then sources investigations could not parse
        order = sorted(inventory, key=lambda s: (store.pseudonym("sourcetype", s) not in blocked, s not in unparsed,
                                                 -unparsed.get(s, 0), -inventory[s], s))
        recent = store.profiled_since(time.time() - a.refresh_days * 86400, parsers)
        todo = [s for s in order if store.pseudonym("sourcetype", s) not in recent]
        log(f"{len(inventory)} sourcetypes, {len(inventory) - len(todo)} profiled recently, {len(todo)} to profile")
        counts: dict = {}
        for i, st in enumerate(todo, 1):
            progress.stage("Profiling sourcetypes", i - 1, len(todo))
            log(f"[{i}/{len(todo)}] {store.pseudonym('sourcetype', st)}")
            r = profile_one(a, work, store, st, names, extra, log)
            progress.stage("Profiling sourcetypes", i, len(todo))     # done, before it is sent
            counts[r] = counts.get(r, 0) + 1
            if r == "pending":                  # each report leaves as soon as it is made, not after the whole run
                github.post_after_job(a, log)
            if i < len(todo) and code_fingerprint() != start_stamp:
                _save_checkpoint(a.data_dir, inventory, names, inventory_at, reloading=True)
                log("Code updated on disk; checkpointed progress and reloading profiler on the new version")
                reloading = True
                return RELOAD_EXIT_CODE
        store.set_meta("parser_versions", json.dumps(parsers))   # M2: this run used these parsers
        try:
            _checkpoint_path(a.data_dir).unlink(missing_ok=True)
        except OSError:
            pass
        log("outbox: " + (", ".join(f"{n} {k}" for k, n in sorted(counts.items())) or "nothing new")
            + ("." if a.post else ". Nothing was sent: see the Sources page."))
    finally:
        if not reloading:
            try:
                store.db.execute("DELETE FROM meta WHERE key='profiler_running'")
                store.db.commit()
            except Exception:
                pass
        store.close()
        shutil.rmtree(work, ignore_errors=True)
    github.post_after_job(a, log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
