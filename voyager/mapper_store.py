"""What the entity mapper keeps of each Splunk window (Stage 4.3, W3-W4): <entities>/mapper.db.

Every pull of the case (stage 1 and the raw pulls of seeds/<slug>/ and groups/<id>/) is a run named by its folder
relative to the case (`seeds/01_x/stage1`, `groups/g01_ab/raw/net__fw`). The folder keeps only the exporter's
manifest.json and, once finished, node.json; the events go through a sink in this process, window by window, and
what the pivot graph and the authentication analysis need is committed with the window (voyager.pull.WindowSink):

  stage 1      s1: event counts per index, sourcetype, hour and count column (count, s0, s1... of a group)
  raw pulls    per value of the pull (tag "" when searched alone, else its place in the group):
               pt / pt_bin / pt_var: events, exact span, 60-s bins and the searched forms seen, before dedup
               seen: sha1(t|raw) per index/sourcetype, so an event pulled for several values counts once
               ent / ent_bin: entities (pivot_graph.extract of the redacted event) with counts, span, 60-s bins
               ent_sample: up to 3 sample events per entity and value, sample_ev: those events whole (N4)
               co / co_bin / co_seen / co_sample: two values in one event (each event once per pair)
  analyzers    every installed analyzer (voyager.analyzers) sees every raw event and keeps the ones it selects:
               an_event by default, its own tables otherwise (the auth plugin: voyager/analyzers/auth/store.py).
               A failing analyzer is reported on stderr and skipped for the rest of that pull; the pull goes on.

Bins are stored at 60 s, so the graph sums them exactly to the 1, 5, 15 or 60 minutes asked at build time. A run
is dropped with its folder (stale pull, new range, value removed). Pre-4.3 pull folders (part files) are read
once through the same sinks (ingest_legacy) and never changed (U1, W8).
"""
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

from voyager import progress  # noqa: E402
from voyager import exportfiles  # noqa: E402
from voyager import pivot_graph as pg  # noqa: E402
from voyager import kinds as _kinds  # noqa: E402
from voyager import analyzers as _analyzers  # noqa: E402
from voyager.analyzers.auth import store as _auth_store  # noqa: E402
from voyager.pull import WindowSink  # noqa: E402

DB = "mapper.db"
SAMPLES = 3                 # sample events per entity (as the graph always kept)
CO_SAMPLES = 5              # per pair of values
SAMPLE_ENTS = 20000         # entities of a pull that keep samples (the graph's default --table-limit)
LEGACY_CHUNK = 50000        # events of an earlier version's pull per window as it is read (bounds the memory)
BIN = 60
ROLE_PROBE_EARLY_STOP_MISSES = 50   # consecutive unrecognised events per (run, tag) before stopping role probing early (listed in Scope)

SCHEMA = """
CREATE TABLE IF NOT EXISTS s1 (run TEXT, idx TEXT, st TEXT, t INTEGER, col TEXT, n INTEGER,
                               PRIMARY KEY (run, idx, st, t, col)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pt (run TEXT, tag TEXT, nev INTEGER, tmin REAL, tmax REAL, PRIMARY KEY (run, tag));
CREATE TABLE IF NOT EXISTS pt_bin (run TEXT, tag TEXT, b INTEGER, n INTEGER, PRIMARY KEY (run, tag, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pt_var (run TEXT, tag TEXT, label TEXT, n INTEGER, PRIMARY KEY (run, tag, label)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS seen (idx TEXT, st TEXT, h BLOB, run TEXT, PRIMARY KEY (idx, st, h)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ent (run TEXT, tag TEXT, typ TEXT, low TEXT, val TEXT, n INTEGER, tmin REAL, tmax REAL,
                                UNIQUE (run, tag, typ, low));
CREATE TABLE IF NOT EXISTS ent_bin (run TEXT, tag TEXT, typ TEXT, low TEXT, b INTEGER, n INTEGER,
                                    PRIMARY KEY (run, tag, typ, low, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ent_sample (run TEXT, tag TEXT, typ TEXT, low TEXT, i INTEGER, ev INTEGER,
                                       PRIMARY KEY (run, tag, typ, low, i)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sample_ev (id INTEGER PRIMARY KEY, h BLOB UNIQUE, t REAL, raw TEXT);
CREATE TABLE IF NOT EXISTS co (a TEXT, b TEXT, run TEXT, tag TEXT, n INTEGER, tmin REAL, tmax REAL,
                               UNIQUE (a, b, run, tag));
CREATE TABLE IF NOT EXISTS co_bin (a TEXT, b TEXT, run TEXT, tag TEXT, bin INTEGER, n INTEGER,
                                   PRIMARY KEY (a, b, run, tag, bin)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dir_bin (src TEXT NOT NULL, dst TEXT NOT NULL, role TEXT NOT NULL DEFAULT '',
                                    run TEXT NOT NULL, tag TEXT NOT NULL DEFAULT '', b INTEGER NOT NULL, n INTEGER NOT NULL,
                                    PRIMARY KEY (src, dst, role, run, tag, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dir_stats (run TEXT NOT NULL, tag TEXT NOT NULL DEFAULT '',
                                      measured INTEGER NOT NULL DEFAULT 0, no_role INTEGER NOT NULL DEFAULT 0,
                                      parse_errors INTEGER NOT NULL DEFAULT 0, stopped_early INTEGER NOT NULL DEFAULT 0,
                                      skipped_after_stop INTEGER NOT NULL DEFAULT 0,
                                      PRIMARY KEY (run, tag)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ent_kind_bin (run TEXT NOT NULL, tag TEXT NOT NULL DEFAULT '', low TEXT NOT NULL,
                                         sig TEXT NOT NULL, b INTEGER NOT NULL, n INTEGER NOT NULL,
                                         PRIMARY KEY (run, tag, low, sig, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS seq_pair (id INTEGER PRIMARY KEY, run TEXT NOT NULL, tag TEXT NOT NULL DEFAULT '',
                                     UNIQUE (run, tag));
CREATE TABLE IF NOT EXISTS seq_low (id INTEGER PRIMARY KEY, low TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS seq_sig (id INTEGER PRIMARY KEY, sig TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS seq_bin (pair INTEGER NOT NULL, low INTEGER NOT NULL, b INTEGER NOT NULL,
                                    sig INTEGER NOT NULL, n INTEGER NOT NULL,
                                    PRIMARY KEY (pair, low, b, sig)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS co_seen (a TEXT, b TEXT, h BLOB, run TEXT, PRIMARY KEY (a, b, h)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS co_sample (a TEXT, b TEXT, i INTEGER, run TEXT, t REAL, ev INTEGER, idx TEXT, st TEXT,
                                      PRIMARY KEY (a, b, i)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kind (run TEXT, tag TEXT, sig TEXT, n INTEGER, tmin REAL, tmax REAL, ev INTEGER,
                                 PRIMARY KEY (run, tag, sig));
CREATE TABLE IF NOT EXISTS kind_bin (run TEXT, tag TEXT, sig TEXT, b INTEGER, n INTEGER,
                                     PRIMARY KEY (run, tag, sig, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kind_ex (run TEXT, tag TEXT, sig TEXT, hr INTEGER, ev INTEGER,
                                    PRIMARY KEY (run, tag, sig, hr)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kind_fam (run TEXT, tag TEXT, sig TEXT, fam TEXT, role TEXT, action TEXT, fields TEXT,
                                     PRIMARY KEY (run, tag, sig)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS run_parsers (run TEXT PRIMARY KEY, versions TEXT NOT NULL, recorded_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS window_parsers (run TEXT NOT NULL, n INTEGER NOT NULL, versions TEXT NOT NULL,
                                           recorded_at REAL NOT NULL, PRIMARY KEY (run, n));
CREATE TABLE IF NOT EXISTS topup_window (run TEXT NOT NULL, key TEXT NOT NULL, rn INTEGER NOT NULL, n INTEGER NOT NULL,
                                         held INTEGER, got INTEGER, finished TEXT, PRIMARY KEY (run, key, rn));
CREATE TABLE IF NOT EXISTS legacy_import (run TEXT PRIMARY KEY, good INTEGER NOT NULL, bad INTEGER NOT NULL,
                                          parts_sig TEXT NOT NULL, imported_at REAL NOT NULL);
"""
# ent_kind_bin: what each key entity did per pull, per 60-second bin, as stores before Stage E wrote it; seq_bin holds
# the same with the pull, entity and kind named once each in seq_pair, seq_low and seq_sig (about a tenth of the
# size). New pulls write seq_bin only; readers take both, so older stores read as before.
# kind, kind_bin (Z2): the kinds of the key entities' events (voyager.kinds) per pull, in 60-second bins, with the
# first event of each as its example; kind_ex: its first event of every active hour, so a window has its own example;
# kind_fam (spec R2): the family that reads the kind's example, the canonical field naming the key entity (its role),
# its action and its canonical fields
RUN_TABLES = ("s1", "pt", "pt_bin", "pt_var", "seen", "ent", "ent_bin", "ent_sample", "co", "co_bin", "dir_bin",
              "dir_stats", "ent_kind_bin", "seq_pair", "co_seen", "co_sample", "kind", "kind_bin", "kind_ex", "kind_fam",
              "pull_window", "run_parsers", "window_parsers", "legacy_import", "topup_window")
# the canonical fields that say what an event does, first found first
ACTION_FIELDS = ("event_id", "method", "operation", "action", "program", "op", "audit_type")

# Generic canonical role field tuples across all source families (never uses Splunk's reporting host or account domain).
# One address pair per event: first explicit source -> first explicit destination; falls back to writer host/computer
# ONLY when an explicit source address exists AND no explicit destination exists (inbound event).
_CANON_SRC_ADDR_FIELDS = ("workstation", "client_host", "src_host", "src_ip", "client_ip", "original_client_ip")
_CANON_EXPLICIT_DST_FIELDS = ("dest_ip", "dst_ip", "server_ip", "server_host", "dst_host", "dest_host",
                              "target_server", "server", "original_server_ip")
_CANON_INBOUND_DST_FIELDS = ("computer", "host")
_CANON_ALL_DST_FIELDS = _CANON_EXPLICIT_DST_FIELDS + _CANON_INBOUND_DST_FIELDS


def _family_has_role_fields(fam) -> bool:
    """True when a family's canonical field schema can ever produce a canonical direction pair."""
    flds = set(getattr(fam, "fields", ()) or ())
    has_addr = any(k in flds for k in _CANON_SRC_ADDR_FIELDS) and any(k in flds for k in _CANON_ALL_DST_FIELDS)
    has_acct = ("subject_account" in flds and "target_account" in flds)
    has_mail = ("sender" in flds and "recipient" in flds)
    return has_addr or has_acct or has_mail


def _kv_key_regex(raw_key: str) -> re.Pattern:
    return re.compile(rf'(?i)(?:^|[\s,;]){re.escape(raw_key)}=(?:"([^"\n]*)"|\'([^\'\n]*)\'|([^\s,;]+))')


def _kv_extract_val(pat: re.Pattern, text: str) -> str:
    m = pat.search(text)
    if not m:
        return ""
    return (m.group(1) or m.group(2) or m.group(3) or "").strip().lower()


def _learn_kv_role_plan(pairs, dirs: list[tuple[str, str, str]]) -> list[tuple[re.Pattern, re.Pattern, str]] | None:
    """From one family-parsed KV event, map each emitted `(src, dst, role)` pair back to its exact
    raw key names so subsequent events with the same `(tag, sig)` can extract those exact fields
    without re-running full format detection, tokenization, and all-field normalization."""
    if not pairs or not dirs:
        return None
    val_to_keys: dict[str, list[str]] = defaultdict(list)
    for k, v in pairs:
        if k and v not in (None, ""):
            vl = str(v).strip().lower()
            if vl:
                val_to_keys[vl].append(str(k))
    plan: list[tuple[re.Pattern, re.Pattern, str]] = []
    for s_v, d_v, role_k in dirs:
        s_ks = val_to_keys.get(s_v)
        d_ks = val_to_keys.get(d_v)
        if not s_ks or not d_ks:
            return None
        plan.append((_kv_key_regex(s_ks[0]), _kv_key_regex(d_ks[0]), role_k))
    return plan if plan else None


def _qual_acct(acct: str, domain: str) -> str:
    a = str(acct or "").strip()
    d = str(domain or "").strip()
    if not a or a in ("-", "none", "null"):
        return ""
    if d and d not in ("-", "none", "null") and "\\" not in a and "@" not in a:
        return f"{d}\\{a}".lower()
    return a.lower()


def _first_canon_val(got: dict, field_names: tuple[str, ...]) -> str:
    for k in field_names:
        v = got.get(k)
        if v not in (None, ""):
            s = str(v).strip().lower()
            if s and s not in ("-", "none", "null"):
                return s
    return ""


def canonical_directions(got: dict | None) -> list[tuple[str, str, str]]:
    """Derive `(src_low, dst_low, role)` pairs strictly from a family parser's canonical role fields:
      - At most ONE address pair: first explicit source -> first explicit destination (falling back to
        `computer`/`host` ONLY when no explicit destination exists, i.e. inbound event; never `domain`).
      - Plus `subject_account -> target_account` and `sender -> recipient` when both sides exist.
    Returns [] when the parsed event has no canonical role pair; NEVER uses Splunk's reporting host."""
    if not isinstance(got, dict) or not got:
        return []
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(s_raw: str, d_raw: str, role: str):
        sl = str(s_raw or "").strip().lower()
        dl = str(d_raw or "").strip().lower()
        if not sl or not dl or sl == dl or sl in ("-", "none", "null") or dl in ("-", "none", "null"):
            return
        k = (sl, dl, role)
        if k not in seen:
            seen.add(k)
            out.append(k)

    src_v = _first_canon_val(got, _CANON_SRC_ADDR_FIELDS)
    if src_v:
        dst_v = _first_canon_val(got, _CANON_EXPLICIT_DST_FIELDS)
        if not dst_v:
            dst_v = _first_canon_val(got, _CANON_INBOUND_DST_FIELDS)
        if dst_v:
            _add(src_v, dst_v, "src_to_dst")

    sa = _qual_acct(got.get("subject_account", ""), got.get("subject_domain", ""))
    ta = _qual_acct(got.get("target_account", ""), got.get("target_domain", ""))
    if sa and ta:
        _add(sa, ta, "subject_to_target")

    snd = str(got.get("sender") or "").strip()
    rcp = str(got.get("recipient") or "").strip()
    if snd and rcp:
        _add(snd, rcp, "sender_to_recipient")

    return out


def _is_malformed_structured(text: str) -> bool:
    """True when `text` looks like JSON or XML that failed to parse structurally."""
    if not text:
        return False
    c0 = text[0]
    if c0 == "{":
        try:
            json.loads(text)
        except ValueError:
            return True
    elif c0 == "<":
        try:
            ET.fromstring(text)
        except ET.ParseError:
            return True
    return False


def kind_family(raw, terms):
    """(family, role, action, fields JSON) of a kind's example event read by the families (spec R2), else None. The
    role is the first canonical field (in the family's order) whose value holds the key entity, spaced for a person
    ("target account"); the action the first of ACTION_FIELDS it has."""
    from voyager import families
    try:
        f, got = families.read({"_raw": raw})
    except Exception as e:      # a family's bug must not lose the pull: the kind stays, unread
        print(f"a family could not read a kind's example ({type(e).__name__}: {e}); it is left unread",
              file=sys.stderr)
        return None
    if f is None:
        return None
    _SENSITIVE_KIND_FIELDS = frozenset({"session", "external_session"})
    got = {k: ("****" if k in _SENSITIVE_KIND_FIELDS else str(v))
           for k, v in (got or {}).items() if v not in (None, "")}
    role = next((k.replace("_", " ") for k in f.fields if k in got
                 and any(var and var in got[k].lower() for _, var in terms)), "")
    action = next((got[k] for k in ACTION_FIELDS if got.get(k)), "")
    return f.name, role, action, json.dumps(got, sort_keys=True)


def path(cdir):
    return Path(cdir) / DB


def run_of(cdir, folder):
    return Path(folder).resolve().relative_to(Path(cdir).resolve()).as_posix()


def _unwrap(r):
    if not isinstance(r, dict):
        return {}
    return r["result"] if isinstance(r.get("result"), dict) else r


def legacy_parts(folder):
    """A pre-4.3 pull folder: the events are in part files (loose or zipped, JSONL or an older version's CSV)."""
    return bool(exportfiles.parts(folder, "jsonl") or exportfiles.parts(folder, "csv"))


def legacy_done(folder):
    """A pre-4.3 pull that finished (node.json, or every window of its manifest done)."""
    folder = Path(folder)
    if (folder / "node.json").is_file():
        return True
    try:
        m = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    ws = m.get("windows") or []
    return bool(ws) and all(w.get("state") == "done" for w in ws)


def _hook(a, hook, *args):
    """Run one analyzer hook; True when it worked. A failure is reported and never stops the caller (P3)."""
    try:
        getattr(a, hook)(*args)
        return True
    except Exception as e:                       # a plugin's bug must not stop a pull or a reader
        sys.stderr.write(f"analyzer {a.name}: {hook} failed ({type(e).__name__}: {e})\n")
        return False


def _open_analyzers(con):
    """The installed analyzers whose tables are ready in con (broken ones and failing opens left out)."""
    return [a for a in _analyzers.installed().values() if not a.broken and _hook(a, "open", con)]


class _Sink(WindowSink):
    def __init__(self, cdir, folder):
        super().__init__(path(cdir), run_of(cdir, folder))
        self.con.execute("PRAGMA cache_size = -32768")     # 32 MB of pages at most: the dedupe lookups stay in memory
        self.con.executescript(SCHEMA)
        self.analyzers = _open_analyzers(self.con)
        failed = self._failed_before()
        self.dead = [a for a in self.analyzers if a.name in failed]      # a resumed pull a module failed in: it
        self.analyzers = [a for a in self.analyzers if a.name not in failed]  # stays out (the marker holds)
        self._dispatch()

    def _failed_before(self):
        """The modules this pull already failed in (an_cov 'failed', committed before a stop): a resumed pull keeps
        them out, so it never adds rows the failure says are not there. A new pull has no marker."""
        try:
            return {a for (a,) in self.con.execute("SELECT analyzer FROM an_cov WHERE run = ? AND view = 'failed'",
                                                   (self.run,))}
        except sqlite3.OperationalError as e:
            if _analyzers.base._no_tables(e):
                return set()
            raise

    def _dispatch(self):
        """4i: legacy analyzers get every event (ingest); typed ones only the readings they consume (observe);
        joins-only ones none. Recomputed when an analyzer leaves the pull."""
        self.legacy = [a for a in self.analyzers if not a.module]
        self.typed = [a for a in self.analyzers if a.consumes]
        self.cov = Counter()                     # (analyzer, family, event type, view) -> events, this window
        self.dead = getattr(self, "dead", [])    # analyzers that failed in this pull: their cleanup and marker are
                                                 # written again in every later commit (a window rolled back with
                                                 # them must not bring them back half)

    def _may_keep(self, raw):
        """The typed modules that may keep the event (their prefilter); one whose prefilter fails leaves the pull
        (#56), the others go on."""
        out = []
        for a in list(self.typed):
            try:
                if a.may_keep(raw):
                    out.append(a)
            except Exception as x:               # reported once; the pull goes on without it
                self._fail(a, "prefilter", x)
        return out

    def _observe(self, e, cand, raw):
        """The event's one reading (decoded at most once, whatever the number of typed analyzers), to each typed
        analyzer that consumes it (#49): `cand`, the modules that may keep it (their prefilter; an event none may
        keep is never read). A module sees only the events of the families it consumes, plus the ones that could
        be its own but were not read (an error, too large, or in its own format no family reads: never a clean
        zero)."""
        try:
            r, status = _analyzers.base.reading_status(e)
        except Exception as x:                   # a family's bug: the event is unread for every module
            sys.stderr.write(f"a family could not read an event for the modules ({type(x).__name__}: {x})\n")
            r, status = None, "error"
        for a in cand:
            if a not in self.typed:              # it failed on this event already
                continue
            try:                                 # #56: a module's own hook failing takes out that module only
                if r is None:
                    if status in ("error", "oversized") or status == "not_read" and a.unread_is_mine(raw):
                        self.cov[(a.name, "", "", "seen")] += 1
                        self.cov[(a.name, "", "", status)] += 1      # its coverage says so: never a clean zero
                    continue
                if not a.wants(r):
                    continue
                self.cov[(a.name, "", "", "seen")] += 1
                got = a.observe(self.con, self.run, r)
            except Exception as x:               # reported once; the pull goes on without it
                self._fail(a, "observe", x)
                continue
            if isinstance(got, str) and got in _analyzers.base.UNREAD:   # its own record it could not tell
                self.cov[(a.name, "", "", got)] += 1
                continue
            self.cov[(a.name, r["family"], r["event_type"], r["view"])] += 1

    def _mark_window(self):
        """At a window's start (its transaction open, before the modules' begin): what the typed modules held of
        this pull so far, so that the window's own rows and counts can be told at its commit."""
        self._obs_mark, self._cov_snap = None, {}
        if not self.typed:
            return
        con = self.con
        self._obs_mark = con.execute("SELECT coalesce(max(rowid), 0) FROM an_obs").fetchone()[0]
        self._cov_snap = {(a, f, et, v): n for a, f, et, v, n in con.execute(
            "SELECT analyzer, family, event_type, view, n FROM an_cov WHERE run = ? AND view != 'failed'",
            (self.run,))}

    def _window_share(self, con, run, w, a):
        """One typed module's rows of the window `w` that it measured before (read again: a top-up, a newer
        selection) are merged with this reading, never added twice and never lost (#148): each observation (its
        kind, event, references, citation and body) is kept as often as the most either reading had it, so what the
        reading found again is not doubled, an event seen only now is kept, and what was held stays even when it was
        not found again. Its share of the counts is replaced only when the reading matched what was held without a
        loss (every held observation found again, no fewer records, nothing unread, the window's time its own);
        otherwise each count keeps the larger of the two. What the reading did not confirm is a gap (an_gap: "short",
        "multiplicity"). A store from before the per-window shares (an_wcov) has the pull's counts unsplit: the
        first window read again takes the whole unsplit remainder as what it held."""
        n = int(w["n"])
        snap = {k[1:]: c for k, c in self._cov_snap.items() if k[0] == a.name}
        cur = {(f, et, v): c for f, et, v, c in con.execute(
            "SELECT family, event_type, view, n FROM an_cov WHERE analyzer = ? AND run = ? AND view != 'failed'",
            (a.name, run))}
        new = {k: c - snap.get(k, 0) for k, c in cur.items() if c - snap.get(k, 0)}
        final = new
        if con.execute("SELECT 1 FROM an_win WHERE analyzer = ? AND run = ? AND n = ?", (a.name, run, n)).fetchone():
            rows = con.execute("SELECT family, event_type, view, cnt FROM an_wcov WHERE analyzer = ? AND run = ? "
                               "AND n = ?", (a.name, run, n)).fetchall()
            if rows:
                old = {(f, et, v): c for f, et, v, c in rows if v}
            else:
                done = Counter()
                for f, et, v, c in con.execute("SELECT family, event_type, view, cnt FROM an_wcov WHERE analyzer = ? "
                                               "AND run = ?", (a.name, run)):
                    done[(f, et, v)] += c
                old = {k: c - done[k] for k, c in snap.items() if c - done[k] > 0}
            held = con.execute("SELECT records FROM pull_window WHERE run = ? AND n = ?", (run, n)).fetchone()
            short = held is not None and held[0] is not None and getattr(self, "records", held[0]) < held[0]
            had, found = self._merge(con, run, w, a)
            gaps = []
            if short:
                gaps.append(("short", int(held[0]), int(self.records)))
            if found < had:
                gaps.append(("multiplicity", had, found))
            con.execute("DELETE FROM an_gap WHERE analyzer = ? AND run = ? AND n = ? AND kind IN ('short', "
                        "'multiplicity')", (a.name, run, n))
            con.executemany("INSERT INTO an_gap VALUES (?,?,?,?,?,?)", [(a.name, run, n, *g) for g in gaps])
            if short:           # read by coverage until the gaps are (A2); kept for stores read by older code
                con.execute("INSERT OR REPLACE INTO an_short VALUES (?,?,?,?,?)",
                            (a.name, run, n, int(held[0]), int(self.records)))
            else:
                con.execute("DELETE FROM an_short WHERE analyzer = ? AND run = ? AND n = ?", (a.name, run, n))
            unread = any(k[2] in _analyzers.base.UNREAD for k in new)
            shared = con.execute("SELECT 1 FROM pull_window WHERE run = ? AND n != ? AND earliest < ? AND latest > ?",
                                 (run, n, w["latest"], w["earliest"])).fetchone() is not None
            if gaps or unread or shared:
                final = {k: max(old.get(k, 0), new.get(k, 0)) for k in set(old) | set(new)}
            con.executemany("UPDATE an_cov SET n = n + ? WHERE analyzer = ? AND run = ? AND family = ? AND "
                            "event_type = ? AND view = ?",
                            [(final.get(k, 0) - old.get(k, 0) - new.get(k, 0), a.name, run, *k)
                             for k in set(old) | set(new) if final.get(k, 0) - old.get(k, 0) - new.get(k, 0)])
            con.execute("DELETE FROM an_cov WHERE analyzer = ? AND run = ? AND n <= 0 AND view != 'failed'",
                        (a.name, run))
        con.execute("DELETE FROM an_wcov WHERE analyzer = ? AND run = ? AND n = ?", (a.name, run, n))
        con.executemany("INSERT INTO an_wcov VALUES (?,?,?,?,?,?,?)",
                        [(a.name, run, n, "", "", "", 0)] + [(a.name, run, n, *k, c) for k, c in final.items() if c])

    _IDENT = "kind, eid, ref, view, principal, session, request, object, cites, body"

    def _merge(self, con, run, w, a):
        """#148: the module's observations of the window `w` it held (kept before this window's mark, in its time)
        and the ones this reading kept (after the mark), compared by identity on disk (temp tables, one window at a
        time): each identity is kept as often as the most either reading had it, so the reading's own copies of
        what was held go and nothing held does. Returns (held observations, how many of them were found again)."""
        ident = self._IDENT
        on = " AND ".join(["h.eid = x.eid", "h.kind = x.kind", "h.cites = x.cites"]
                          + [f"h.{c} IS x.{c}" for c in ("ref", "view", "principal", "session", "request", "object",
                                                        "body")])
        for t in ("topup_held", "topup_got"):
            con.execute(f"CREATE TEMP TABLE IF NOT EXISTS {t} (kind TEXT, eid BLOB, ref BLOB, view TEXT, "
                        f"principal TEXT, session TEXT, request TEXT, object TEXT, cites INTEGER, body TEXT, "
                        f"n INTEGER)")
            con.execute(f"CREATE INDEX IF NOT EXISTS temp.{t}_eid ON {t} (eid, kind)")
            con.execute(f"DELETE FROM temp.{t}")
        mark = self._obs_mark or 0
        con.execute(f"INSERT INTO temp.topup_held SELECT {ident}, count(*) FROM an_obs WHERE analyzer = ? AND run = ? "
                    f"AND rowid <= ? AND t >= ? AND t < ? GROUP BY {ident}",
                    (a.name, run, mark, w["earliest"], w["latest"]))
        con.execute(f"INSERT INTO temp.topup_got SELECT {ident}, count(*) FROM an_obs WHERE rowid > ? AND "
                    f"+analyzer = ? AND +run = ? GROUP BY {ident}", (mark, a.name, run))
        had, found = con.execute(f"SELECT coalesce(sum(h.n), 0), coalesce(sum(min(h.n, coalesce(x.n, 0))), 0) "
                                 f"FROM temp.topup_held h LEFT JOIN temp.topup_got x ON {on}").fetchone()
        con.execute(f"DELETE FROM an_obs WHERE rowid IN (SELECT x.rid FROM (SELECT rowid AS rid, {ident}, "
                    f"row_number() OVER (PARTITION BY {ident} ORDER BY rowid) AS k FROM an_obs WHERE rowid > ? AND "
                    f"+analyzer = ? AND +run = ?) x JOIN temp.topup_held h ON {on} WHERE x.k <= h.n)",
                    (mark, a.name, run))
        con.execute("DELETE FROM temp.topup_held")
        con.execute("DELETE FROM temp.topup_got")
        return int(had), int(found)

    def kept_records(self, w, records):
        """A window read again with fewer records than it held keeps the count it held (what its rows still are)."""
        held = self.con.execute("SELECT records FROM pull_window WHERE run = ? AND n = ?",
                                (self.run, int(w["n"]))).fetchone()
        return max(records, int(held[0])) if held and held[0] is not None else records

    def _write_cov(self, con, run, w):
        """In the window's transaction: the failures of this pull again (idempotent), the modules' counts, and the
        window as measured by every typed analyzer still in the pull, empty or not, with its own share of them."""
        for a in self.dead:
            a.drop(con, run)
            if a.module:
                a.failed(con, run)
        if self.cov:
            con.executemany("INSERT INTO an_cov VALUES (?,?,?,?,?,?) ON CONFLICT (analyzer, run, family, event_type, "
                            "view) DO UPDATE SET n = n + excluded.n",
                            [(a, run, f, et, v, n) for (a, f, et, v), n in self.cov.items()])
        for a in self.typed:
            self._window_share(con, run, w, a)
        if self.typed:
            con.executemany(
                "INSERT OR REPLACE INTO an_win(analyzer, run, n, ver) VALUES (?,?,?,?)",
                [(a.name, run, int(w["n"]), int(getattr(a, "selection_version", 1))) for a in self.typed],
            )
        self.cov = Counter()

    def _each(self, hook, *args):
        """Call a hook of every analyzer still in this pull; one that fails keeps nothing of it (_fail)."""
        for a in list(self.analyzers):
            try:
                getattr(a, hook)(*args)
            except Exception as e:
                self._fail(a, hook, e)

    def _fail(self, a, hook, e):
        """An analyzer failed in this pull: it leaves the pull, and what it kept of the pull so far (this window
        and the ones already committed) is dropped, so nothing half written stays. If even that fails, the error
        goes up: the window rolls back and the pull stops, as in Release 4."""
        sys.stderr.write(f"analyzer {a.name}: {hook} failed ({type(e).__name__}: {e}); "
                         f"nothing of this pull is kept for it\n")
        self.analyzers = [b for b in self.analyzers if b is not a]
        self.dead.append(a)
        self.legacy = [b for b in self.legacy if b is not a]       # 4i: out of the dispatch, its window counts too
        self.typed = [b for b in self.typed if b is not a]
        self.cov = Counter({k: n for k, n in self.cov.items() if k[0] != a.name})
        try:
            a.close(self.con, self.run)
        except Exception:
            pass
        a.drop(self.con, self.run)
        if a.module:                             # never a clean negative: the pull says it failed for it
            a.failed(self.con, self.run)


class Stage1Sink(_Sink):
    """Stage-1 rows (index, sourcetype, _time, count and s<i> columns) summed per hour."""
    def on_begin(self, w):
        self.acc = Counter()

    def on_rows(self, rows):
        for r in rows:
            r = _unwrap(r)
            t = pg.to_epoch(r.get("_time"))
            if t is None:
                continue
            b, idx, st = int(t // pg.BIN * pg.BIN), r.get("index", ""), r.get("sourcetype", "")
            for col, v in r.items():
                if col == "count" or re.fullmatch(r"s\d+", col):
                    try:
                        n = int(float(v or 0))
                    except (TypeError, ValueError):
                        continue
                    if n > 0:
                        self.acc[(idx, st, b, col)] += n

    def on_commit(self, w):
        self.con.executemany("INSERT INTO s1 VALUES (?,?,?,?,?,?) ON CONFLICT (run, idx, st, t, col) "
                             "DO UPDATE SET n = n + excluded.n", [(self.run, *k, n) for k, n in self.acc.items()])


def stage1_sink(cdir, folder):
    return Stage1Sink(cdir, folder)


def pull_tags(cdir, folder, meta, case=None):
    """{tag: value} of a raw pull: {"": value} for a value searched alone (seeds/<slug>/raw/*), the group members
    the pull was made for otherwise (groups/<id>/raw/*, node.json "seeds")."""
    parts = run_of(cdir, folder).split("/")
    if case is None:
        case = pg.case_load(cdir) if (Path(cdir) / "case.json").is_file() else {"seeds": []}
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    if len(parts) == 4 and parts[0] == "groups":
        members = {str(gi): s["value"] for s in seeds for gid, gi in pg.seed_group_refs(s) if gid == parts[1]}
        return {str(t): members[str(t)] for t in sorted(meta.get("seeds") or [], key=lambda x: int(x))
                if str(t) in members}
    if len(parts) == 4 and parts[0] == "seeds":
        v = next((s["value"] for s in seeds if s.get("slug") == parts[1]), None)
        return {"": v} if v else {}
    return {}


class RawSink(_Sink):
    """A raw pull (_time, _raw, index, sourcetype, host[, voyager_seeds]): graph facts for the pull's values and
    the authentication events, per window."""
    record_parsers = True                        # the window's parser versions and the store's mapping stamp

    def __init__(self, cdir, folder, meta, case=None):
        super().__init__(cdir, folder)
        self.fields = _analyzers.allowlist_setting()     # sourcetypes whose Splunk fields analyzers may see (P5)
        if case is None:
            case = pg.case_load(cdir) if (Path(cdir) / "case.json").is_file() else {"seeds": []}
        self.idx, self.st = meta.get("index", ""), meta.get("sourcetype", "")
        self.name = Path(folder).name
        self.tags = pull_tags(cdir, folder, meta, case) if meta else {}
        self.alone = list(self.tags) == [""]
        values = [s["value"] for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
        self.key = {v: pg.ent_key_for_seed(v) for v in values}
        self.terms = {v: [(lbl, var.lower()) for lbl, var in pg.variants(v)] for v in values}
        self.kpat = _kinds.compile_keys(values)               # Z2: where the key entities sit in a kind
        self.nsampled = self.con.execute("SELECT count(*) FROM (SELECT DISTINCT tag, typ, low FROM ent_sample "
                                         "WHERE run = ?)", (self.run,)).fetchone()[0]
        self._meta_stamped = False
        self._role_fam_by_tag = {}
        self._role_misses_by_tag = {}
        self._role_stopped_by_tag = set()
        self._role_plan_by_sig = {}   # (tg, sig) -> ("no_role_fam",) | ("kv", [(src_pat, dst_pat, role), ...])

    def on_begin(self, w):
        self.pt, self.ent, self.cand, self.co, self.co_cand, self.texts = {}, {}, {}, {}, {}, {}
        self.dir_bin = Counter()
        self.dir_stats = {}
        self.ent_kind_bin = Counter()
        self.kind, self.kex = {}, {}
        self.cov = Counter()
        self._mark_window()
        self._each("begin", self.con, self.run)

    def _dir_stat(self, tg: str) -> list[int]:
        st = self.dir_stats.get(tg)
        if st is None:
            # [measured, no_role, parse_errors, stopped_early, skipped_after_stop]
            st = self.dir_stats[tg] = [0, 0, 0, 1 if tg in self._role_stopped_by_tag else 0, 0]
        return st

    def _extract_directions(self, raw: str, tg: str, sig: str = "") -> list[tuple[str, str, str]]:
        """Parse canonical direction pairs per (run, tag) via the families module, reusing a
        per-(tag, sig) fast extraction plan learned from the family parser on first occurrence.
        Counts measured, no-role, parse errors, and per-tag early stops explicitly (never silent)."""
        from voyager import families
        st = self._dir_stat(tg)
        if tg in self._role_stopped_by_tag:
            st[3] = 1
            st[4] += 1
            return []
        text = str(raw or "").strip()
        if not text:
            st[1] += 1
            return []
        try:
            # Fast path learned per (tag, sig) from the real family parser (never bypasses malformed JSON/XML!)
            c0 = text[0]
            if sig and c0 not in ("{", "<"):
                plan = self._role_plan_by_sig.get((tg, sig))
                if plan is not None:
                    if plan[0] == "no_role_fam":
                        st[1] += 1
                        return []
                    if plan[0] == "kv":
                        out_kv: list[tuple[str, str, str]] = []
                        ok_kv = True
                        for s_pat, d_pat, role_k in plan[1]:
                            sv = _kv_extract_val(s_pat, text)
                            dv = _kv_extract_val(d_pat, text)
                            if not sv or not dv or sv == dv or sv in ("-", "none", "null") or dv in ("-", "none", "null"):
                                ok_kv = False
                                break
                            out_kv.append((sv, dv, role_k))
                        if ok_kv and out_kv:
                            st[0] += 1
                            return out_kv

            cached = self._role_fam_by_tag.get(tg)
            if cached is not None:
                fmt = families.detect_format(text)
                pairs = families.fields(text, fmt)
                got = cached.parse(text, fmt, pairs)[0]
                if cached.recognised(got):
                    if not _family_has_role_fields(cached):
                        if sig and c0 not in ("{", "<"):
                            self._role_plan_by_sig[(tg, sig)] = ("no_role_fam",)
                        st[1] += 1
                        return []
                    dirs = canonical_directions(got)
                    if dirs:
                        if sig and fmt == "kv" and c0 not in ("{", "<") and (tg, sig) not in self._role_plan_by_sig:
                            kv_p = _learn_kv_role_plan(pairs, dirs)
                            if kv_p:
                                self._role_plan_by_sig[(tg, sig)] = ("kv", kv_p)
                        st[0] += 1
                        return dirs
                    st[1] += 1
                    return []
            fam, got = families.read({"_raw": text})
            if fam is not None:
                if tg not in self._role_fam_by_tag:
                    self._role_fam_by_tag[tg] = fam
                if not _family_has_role_fields(fam):
                    if sig and c0 not in ("{", "<"):
                        self._role_plan_by_sig[(tg, sig)] = ("no_role_fam",)
                    st[1] += 1
                    return []
                dirs = canonical_directions(got)
                if dirs:
                    if sig and c0 not in ("{", "<") and (tg, sig) not in self._role_plan_by_sig:
                        fmt = families.detect_format(text)
                        if fmt == "kv":
                            kv_p = _learn_kv_role_plan(families.fields(text, fmt), dirs)
                            if kv_p:
                                self._role_plan_by_sig[(tg, sig)] = ("kv", kv_p)
                    st[0] += 1
                    return dirs
                st[1] += 1
                return []
            if _is_malformed_structured(text):
                st[2] += 1
                return []
            if tg not in self._role_fam_by_tag:
                misses = self._role_misses_by_tag.get(tg, 0) + 1
                self._role_misses_by_tag[tg] = misses
                if misses >= ROLE_PROBE_EARLY_STOP_MISSES:
                    self._role_stopped_by_tag.add(tg)
                    st[3] = 1
            st[1] += 1
            return []
        except Exception:
            st[2] += 1
            return []

    def on_rows(self, rows):
        for r in rows:
            r = _unwrap(r)
            if self.analyzers:
                raw = str(r.get("_raw") or "") if self.typed else ""
                cand = self._may_keep(raw)       # #49: an event no module may keep costs nothing
                if not (self.legacy or cand):
                    if self.tags:
                        self._graph(r)
                    continue
                e = _analyzers.trusted_view(r if r.get("sourcetype") or not self.st else dict(r, sourcetype=self.st),
                                            self.fields)
                for a in list(self.legacy):
                    try:
                        a.ingest(self.con, self.run, e)
                    except Exception as x:       # reported once; the pull goes on without it
                        self._fail(a, "ingest", x)
                if cand:
                    self._observe(e, cand, raw)
            if self.tags:
                self._graph(r)

    # ------------------------------------------------------------------ graph
    def _graph(self, r):
        t = pg.to_epoch(r.get("_time"))
        raw = r.get("_raw")
        if t is None or not raw:
            return
        raw = raw if isinstance(raw, str) else json.dumps(raw)
        tags = [""] if self.alone else [tg for tg in self.tags if tg in pg.ev_tags(r)]
        if not tags:
            return
        low = raw.lower()
        h = hashlib.sha1(f"{t}|{raw}".encode("utf-8", "replace")).digest()[:12]
        b = int(t // BIN * BIN)
        red = None
        for tg in tags:
            v = self.tags[tg]
            sk = self.key.get(v) or pg.ent_key_for_seed(v)
            p = self.pt.get(tg)
            if p is None:
                p = self.pt[tg] = [Counter(), t, t, Counter(), 0]
            p[0][b] += 1
            p[1], p[2] = min(p[1], t), max(p[2], t)
            for lbl, var in self.terms.get(v) or [(lbl, x.lower()) for lbl, x in pg.variants(v)]:
                if var in low:
                    p[3][lbl] += 1
            for ov, oterms in self.terms.items():
                if ov == v or not any(var in low for _, var in oterms):
                    continue
                a, c = sorted((sk, self.key[ov]))
                if self.con.execute("INSERT OR IGNORE INTO co_seen VALUES (?,?,?,?)", (a, c, h, self.run)).rowcount != 1:
                    continue
                x = self.co.get((a, c, tg))
                if x is None:
                    x = self.co[(a, c, tg)] = [0, t, t, Counter()]
                x[0] += 1
                x[1], x[2] = min(x[1], t), max(x[2], t)
                x[3][b] += 1
                cl = self.co_cand.setdefault((a, c), [])
                if len(cl) < CO_SAMPLES:
                    cl.append((h, t))
                    self.texts[h] = (t, raw)
            if self.con.execute("INSERT OR IGNORE INTO seen VALUES (?,?,?,?)",
                                (self.idx, self.st, h, self.run)).rowcount != 1:
                continue                         # pulled before (another value, another pull): counted there
            p[4] += 1
            sig = _kinds.template(raw, None, self.kpat)                   # Z2: the event's kind
            k = self.kind.get((tg, sig))
            if k is None:
                k = self.kind[(tg, sig)] = [0, t, t, Counter(), h]
                self.texts[h] = (t, raw)
            k[0] += 1
            if t < k[1]:
                k[1], k[4] = t, h
                self.texts[h] = (t, raw)
            k[2] = max(k[2], t)
            k[3][b] += 1
            hr = int(t // 3600 * 3600)
            x = self.kex.get((tg, sig, hr))
            if x is None or t < x[0]:
                self.kex[(tg, sig, hr)] = (t, h)
                self.texts[h] = (t, raw)
            red = red or pg.redact(raw)
            dir_pairs = self._extract_directions(raw, tg, sig)
            for s_low, d_low, role_k in dir_pairs:
                self.dir_bin[(s_low, d_low, role_k, tg, b)] += 1
            for typ, val in sorted(pg.extract(red, r.get("host"))):
                lv = val.lower()
                e = self.ent.get((tg, typ, lv))
                if e is None:
                    e = self.ent[(tg, typ, lv)] = [val, 0, t, t, Counter()]
                e[1] += 1
                e[2], e[3] = min(e[2], t), max(e[3], t)
                e[4][b] += 1
                self.ent_kind_bin[(tg, lv, sig, b)] += 1
                cl = self.cand.setdefault((tg, typ, lv), [])
                if len(cl) < SAMPLES and h not in cl:
                    cl.append(h)
                    self.texts[h] = (t, raw)

    def _ev(self, h):
        t, raw = self.texts[h]
        self.con.execute("INSERT OR IGNORE INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, t, raw))
        return self.con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]

    # ------------------------------------------------------------------ authentication
    # ------------------------------------------------------------------ commit
    def on_commit(self, w):
        con, run = self.con, self.run
        for tg, (bins, tmin, tmax, var, nev) in self.pt.items():
            con.execute("INSERT INTO pt VALUES (?,?,?,?,?) ON CONFLICT (run, tag) DO UPDATE SET nev = nev + excluded.nev, "
                        "tmin = min(tmin, excluded.tmin), tmax = max(tmax, excluded.tmax)", (run, tg, nev, tmin, tmax))
            con.executemany("INSERT INTO pt_bin VALUES (?,?,?,?) ON CONFLICT (run, tag, b) DO UPDATE SET n = n + excluded.n",
                            [(run, tg, b, n) for b, n in bins.items()])
            con.executemany("INSERT INTO pt_var VALUES (?,?,?,?) ON CONFLICT (run, tag, label) "
                            "DO UPDATE SET n = n + excluded.n", [(run, tg, lbl, n) for lbl, n in var.items()])
        con.executemany("INSERT INTO ent (run, tag, typ, low, val, n, tmin, tmax) VALUES (?,?,?,?,?,?,?,?) "
                        "ON CONFLICT (run, tag, typ, low) DO UPDATE SET n = n + excluded.n, "
                        "tmin = min(tmin, excluded.tmin), tmax = max(tmax, excluded.tmax)",
                        [(run, tg, typ, lv, e[0], e[1], e[2], e[3]) for (tg, typ, lv), e in self.ent.items()])
        con.executemany("INSERT INTO ent_bin VALUES (?,?,?,?,?,?) ON CONFLICT (run, tag, typ, low, b) "
                        "DO UPDATE SET n = n + excluded.n",
                        [(run, tg, typ, lv, b, n) for (tg, typ, lv), e in self.ent.items() for b, n in e[4].items()])
        for (tg, typ, lv), hs in self.cand.items():
            have = con.execute("SELECT count(*) FROM ent_sample WHERE run = ? AND tag = ? AND typ = ? AND low = ?",
                               (run, tg, typ, lv)).fetchone()[0]
            if have >= SAMPLES:
                continue
            if not have:
                self.nsampled += 1
            for i, h in enumerate(hs[:SAMPLES - have]):
                con.execute("INSERT INTO ent_sample VALUES (?,?,?,?,?,?)", (run, tg, typ, lv, have + i, self._ev(h)))
        for (a, c, tg), (n, tmin, tmax, bins) in self.co.items():
            con.execute("INSERT INTO co VALUES (?,?,?,?,?,?,?) ON CONFLICT (a, b, run, tag) DO UPDATE SET "
                        "n = n + excluded.n, tmin = min(tmin, excluded.tmin), tmax = max(tmax, excluded.tmax)",
                        (a, c, run, tg, n, tmin, tmax))
            con.executemany("INSERT INTO co_bin VALUES (?,?,?,?,?,?) ON CONFLICT (a, b, run, tag, bin) "
                            "DO UPDATE SET n = n + excluded.n", [(a, c, run, tg, b, x) for b, x in bins.items()])
        if self.dir_bin:
            con.executemany(
                "INSERT INTO dir_bin VALUES (?,?,?,?,?,?,?) ON CONFLICT (src, dst, role, run, tag, b) "
                "DO UPDATE SET n = n + excluded.n",
                [(s, d, rl, run, tg, b, n) for (s, d, rl, tg, b), n in self.dir_bin.items()],
            )
        if self.dir_stats:
            con.executemany(
                "INSERT INTO dir_stats VALUES (?,?,?,?,?,?,?) ON CONFLICT (run, tag) DO UPDATE SET "
                "measured = measured + excluded.measured, no_role = no_role + excluded.no_role, "
                "parse_errors = parse_errors + excluded.parse_errors, "
                "stopped_early = max(stopped_early, excluded.stopped_early), "
                "skipped_after_stop = skipped_after_stop + excluded.skipped_after_stop",
                [(run, tg, s[0], s[1], s[2], s[3], s[4]) for tg, s in self.dir_stats.items()],
            )
        if self.ent_kind_bin:
            write_seq(con, run, ((tg, lv, sig, b, n) for (tg, lv, sig, b), n in self.ent_kind_bin.items()))
        for (a, c), lst in self.co_cand.items():
            # numbered after the highest kept: a removed pull leaves gaps, so the count is not the next number
            have, nxt = con.execute("SELECT count(*), coalesce(max(i) + 1, 0) FROM co_sample WHERE a = ? AND b = ?",
                                    (a, c)).fetchone()
            for i, (h, t) in enumerate(lst[:max(0, CO_SAMPLES - have)]):
                con.execute("INSERT INTO co_sample VALUES (?,?,?,?,?,?,?,?)",
                            (a, c, nxt + i, run, t, self._ev(h), self.idx, self.st))
        for (tg, sig), (n, tmin, tmax, bins, h) in self.kind.items():
            old = con.execute("SELECT tmin FROM kind WHERE run = ? AND tag = ? AND sig = ?", (run, tg, sig)).fetchone()
            if old is None:
                con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, tg, sig, n, tmin, tmax, self._ev(h)))
                v = self.tags.get(tg, "")
                fam = kind_family(self.texts[h][1], self.terms.get(v) or [(lbl, x.lower()) for lbl, x in pg.variants(v)]) \
                    if h in self.texts else None
                if fam is not None:
                    con.execute("INSERT OR IGNORE INTO kind_fam VALUES (?,?,?,?,?,?,?)", (run, tg, sig, *fam))
            else:                                # the example stays the kind's first event
                ev = self._ev(h) if tmin < old[0] else None
                con.execute("UPDATE kind SET n = n + ?, tmin = min(tmin, ?), tmax = max(tmax, ?), "
                            "ev = coalesce(?, ev) WHERE run = ? AND tag = ? AND sig = ?",
                            (n, tmin, tmax, ev, run, tg, sig))
            con.executemany("INSERT INTO kind_bin VALUES (?,?,?,?,?) ON CONFLICT (run, tag, sig, b) "
                            "DO UPDATE SET n = n + excluded.n", [(run, tg, sig, b, x) for b, x in bins.items()])
        for (tg, sig, hr), (t, h) in self.kex.items():
            old = con.execute("SELECT e.t FROM kind_ex x JOIN sample_ev e ON e.id = x.ev WHERE x.run = ? AND x.tag = ? "
                              "AND x.sig = ? AND x.hr = ?", (run, tg, sig, hr)).fetchone()
            if old is None or t < old[0]:
                con.execute("INSERT OR REPLACE INTO kind_ex VALUES (?,?,?,?,?)", (run, tg, sig, hr, self._ev(h)))
        if not self.record_parsers:          # a top-up: the graph side was not read again
            if self.cov or self.typed or self.dead:
                self._write_cov(con, run, w)
            self.texts = {}
            return
        from voyager import families
        ver_json = json.dumps(families.versions(), sort_keys=True)
        now_ts = time.time()
        con.execute(
            "INSERT OR REPLACE INTO window_parsers (run, n, versions, recorded_at) VALUES (?, ?, ?, ?)",
            (run, int(w["n"]), ver_json, now_ts),
        )
        if not self._meta_stamped:
            con.execute(
                "INSERT OR IGNORE INTO run_parsers (run, versions, recorded_at) VALUES (?, ?, ?)",
                (run, ver_json, now_ts),
            )
            # the report version whose code mapped the store's oldest records: what a new module's rebuild is
            # decided from (#111). A store with windows from before this record was mapped by older code first.
            from voyager import report_scope
            from voyager.analyzers import incident
            ver = int(incident.REPORT_VERSION)
            if not con.execute("SELECT 1 FROM mapper_meta WHERE key = 'mapped_by_report'").fetchone() and (
                    con.execute("SELECT EXISTS (SELECT 1 FROM window_parsers WHERE NOT (run = ? AND n = ?))",
                                (run, int(w["n"]))).fetchone()[0]
                    or con.execute("SELECT EXISTS (SELECT 1 FROM run_parsers WHERE run != ?)", (run,)).fetchone()[0]):
                ver = min(ver, report_scope.UNSTAMPED)
            con.execute("INSERT INTO mapper_meta (key, value) VALUES ('mapped_by_report', ?) ON CONFLICT (key) "
                        "DO UPDATE SET value = CAST(min(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER)) "
                        "AS TEXT)", (str(ver),))
            self._meta_stamped = True
        self._each("commit", con, run)           # a module's own commit writes rows of this window too
        if self.cov or self.typed or self.dead:
            self._write_cov(con, run, w)
        if self.nsampled > 2 * SAMPLE_ENTS:
            self._prune()
        self.texts = {}

    def close(self):
        self._each("close", self.con, self.run)
        super().close()

    def _prune(self):
        """Keep the sample events of the pull's SAMPLE_ENTS busiest entities only (the others never reach the
        graph's page); disk stays bounded however many distinct entities a pull has."""
        con, run = self.con, self.run
        con.execute("CREATE TEMP TABLE IF NOT EXISTS keep_ent (tag TEXT, typ TEXT, low TEXT, PRIMARY KEY (tag, typ, low)) "
                    "WITHOUT ROWID")
        con.execute("DELETE FROM temp.keep_ent")
        con.execute("INSERT INTO temp.keep_ent SELECT tag, typ, low FROM ent WHERE run = ? ORDER BY n DESC LIMIT ?",
                    (run, SAMPLE_ENTS))
        con.execute("DELETE FROM ent_sample WHERE run = ? AND (tag, typ, low) NOT IN "
                    "(SELECT tag, typ, low FROM temp.keep_ent)", (run,))
        _orphans(con)
        self.nsampled = SAMPLE_ENTS


def _orphans(con):
    con.execute("DELETE FROM sample_ev WHERE id NOT IN (SELECT ev FROM ent_sample UNION SELECT ev FROM co_sample "
                "UNION SELECT ev FROM kind WHERE ev IS NOT NULL UNION SELECT ev FROM kind_ex)")


def raw_sink(cdir, folder, meta, case=None):
    return RawSink(cdir, folder, meta, case)


class TopUpSink(RawSink):
    """A top-up of a raw pull (auto top-up): its windows read again for the named typed modules only (a module
    added or whose selection changed since). Nothing else is read: no graph facts, no parser record, no other
    module. The reading is a replay of its own (#150): `replay(key, {(earliest, latest): the pull's window})` names
    the windows by their bounds, the replay's own numbering never reaches the pull's rows; what it read is recorded
    in topup_window (the replay's key and window), never in the pull's window records, so the pull's manifest and
    records stay as they are and a replay resumes where it stopped under the same key only. Without replay() the
    windows are the pull's own (key "")."""
    record_parsers = False

    def __init__(self, cdir, folder, meta, names, case=None):
        super().__init__(cdir, folder, meta, case)
        names = set(names)
        self.analyzers = [a for a in self.analyzers if a.name in names and a.consumes]
        self.dead = [a for a in self.dead if a.name in names]
        self._dispatch()
        self.tags, self.alone = {}, False
        self.key, self.owner = "", None
        self.failed_now = set()                  # modules that failed in this replay: a gap of their run (#148)

    def replay(self, key, owner):
        self.key = str(key)
        self.owner = {(int(e), int(lt)): int(n) for (e, lt), n in owner.items()}

    def committed(self):
        """{window: (earliest, latest, records)} the pull itself committed."""
        return {int(n): (e, lt, r) for n, e, lt, r in self.con.execute(
            "SELECT n, earliest, latest, records FROM pull_window WHERE run = ?", (self.run,))}

    def _own(self, w):
        """The replay's window as the pull's own (its number), by its bounds; one it does not name is refused."""
        if self.owner is None:
            return w
        n = self.owner.get((int(w["earliest"]), int(w["latest"])))
        if n is None:
            raise ValueError(f"the replay's window {w.get('n')} is none of the pull's windows")
        return dict(w, n=n)

    def done(self, n):
        """The replay committed this window of its own (under its key)."""
        return self.con.execute("SELECT 1 FROM topup_window WHERE run = ? AND key = ? AND rn = ?",
                                (self.run, self.key, int(n))).fetchone() is not None

    def begin(self, w):
        super().begin(self._own(w))

    def commit(self, w, records):
        own = self._own(w)
        self.records = int(records)
        held = self.con.execute("SELECT records FROM pull_window WHERE run = ? AND n = ?",
                                (self.run, int(own["n"]))).fetchone()
        self.on_commit(own)
        self._gaps()
        self.con.execute("INSERT OR REPLACE INTO topup_window VALUES (?,?,?,?,?,?,?)",
                         (self.run, self.key, int(w["n"]), int(own["n"]), held[0] if held else None, int(records),
                          datetime.now().isoformat(timespec="seconds")))
        self.con.execute("COMMIT")
        self.window = None
        self.on_committed(own)

    def _gaps(self):
        """In the window's transaction: a module that failed in this replay is a gap of its run (n = 0); one that
        has measured every window of the run at its current selection has none left."""
        con = self.con
        con.executemany("INSERT OR IGNORE INTO an_gap VALUES (?,?,0,'failed',NULL,NULL)",
                        [(a, self.run) for a in sorted(self.failed_now)])
        for a in self.typed:
            if a.name not in self.failed_now and not con.execute(
                    "SELECT 1 FROM pull_window p WHERE p.run = ? AND NOT EXISTS (SELECT 1 FROM an_win x WHERE "
                    "x.analyzer = ? AND x.run = p.run AND x.n = p.n AND x.ver = ?)",
                    (self.run, a.name, int(getattr(a, "selection_version", 1)))).fetchone():
                con.execute("DELETE FROM an_gap WHERE analyzer = ? AND run = ? AND n = 0 AND kind = 'failed'",
                            (a.name, self.run))

    def _fail(self, a, hook, e):
        """#148: a module failing in a top-up leaves the replay and takes back only what it kept in this window's
        reading: what every window held stays, with no failure marker (the pull's own reading stands); its run has
        a "failed" gap instead, written with the next window's commit (_gaps). The first ingest's _fail is
        unchanged."""
        sys.stderr.write(f"analyzer {a.name}: {hook} failed in a top-up ({type(e).__name__}: {e}); "
                         f"what it held is kept, this reading of it is not\n")
        self.analyzers = [b for b in self.analyzers if b is not a]
        self.legacy = [b for b in self.legacy if b is not a]
        self.typed = [b for b in self.typed if b is not a]
        self.cov = Counter({k: n for k, n in self.cov.items() if k[0] != a.name})
        self.failed_now.add(a.name)
        mark = getattr(self, "_obs_mark", None)
        if mark is None or not self.con.in_transaction:
            return
        con = self.con
        cited = [x for (x,) in con.execute("SELECT DISTINCT eid FROM an_obs WHERE rowid > ? AND +analyzer = ? AND "
                                           "+run = ? AND cites = 1", (mark, a.name, self.run))]
        con.execute("DELETE FROM an_obs WHERE rowid > ? AND +analyzer = ? AND +run = ?", (mark, a.name, self.run))
        con.executemany("DELETE FROM an_evidence WHERE eid = ? AND NOT EXISTS (SELECT 1 FROM an_obs WHERE eid = ? "
                        "AND cites = 1)", [(x, x) for x in cited])


def topup_sink(cdir, folder, meta, names, case=None):
    return TopUpSink(cdir, folder, meta, names, case)


# ---------------------------------------------------------------------- runs
DROP_BATCH = 2000               # rows deleted per transaction: the log stays small however large the search was
DROP_BYTES = 1 << 20            # examples (sample_ev) removed per transaction, by size
_DROP_HOOK = None               # tests: called with the database path after every committed batch
CHECKPOINT_WAIT_MS = 30000      # how long emptying the log waits for readers before the drop stops


def _seq_ids(con, table, col, values):
    con.executemany(f"INSERT OR IGNORE INTO {table} ({col}) VALUES (?)", [(v,) for v in values])
    return {v: con.execute(f"SELECT id FROM {table} WHERE {col} = ?", (v,)).fetchone()[0] for v in values}


def write_seq(con, run, rows):
    """Add (tag, entity, kind, bin, count) rows of one pull to seq_bin: a bin already there adds the count (a
    pull extended writes into the same run)."""
    rows = list(rows)
    if not rows:
        return
    pairs = {}
    for tg in {r[0] for r in rows}:
        con.execute("INSERT OR IGNORE INTO seq_pair (run, tag) VALUES (?, ?)", (run, tg))
        pairs[tg] = con.execute("SELECT id FROM seq_pair WHERE run = ? AND tag = ?", (run, tg)).fetchone()[0]
    lows = _seq_ids(con, "seq_low", "low", {r[1] for r in rows})
    sigs = _seq_ids(con, "seq_sig", "sig", {r[2] for r in rows})
    con.executemany("INSERT INTO seq_bin VALUES (?,?,?,?,?) ON CONFLICT (pair, low, b, sig) "
                    "DO UPDATE SET n = n + excluded.n",
                    [(pairs[tg], lows[lv], b, sigs[sig], n) for tg, lv, sig, b, n in rows])


class DropBusy(RuntimeError):
    """A reader kept the log from being emptied: the drop stopped where it was, and is finished when run again."""
# examples (sample_ev ids) the dropped rows pointed to: kept in the database, so a stopped drop finishes them
_SAMPLE_REFS = (("ent_sample", "ev"), ("co_sample", "ev"), ("kind", "ev"), ("kind_ex", "ev"))


def _drop_tables(con):
    """(table, key columns) for every table holding rows per run."""
    from voyager.analyzers.anomalies import TABLES as an_tables
    from voyager.analyzers.auth.store import TABLES as auth_tables
    out = []
    for t in RUN_TABLES + tuple(an_tables) + tuple(auth_tables) + ("an_event",) + _analyzers.base.MODULE_TABLES:
        info = con.execute(f"PRAGMA table_info({t})").fetchall()
        cols = [r[1] for r in info]
        if "run" not in cols:
            continue
        rowid = not con.execute("SELECT 1 FROM sqlite_master WHERE name = ? AND sql LIKE '%WITHOUT ROWID%'",
                                (t,)).fetchone()
        key = ["rowid"] if rowid else [r[1] for r in sorted((r for r in info if r[5]), key=lambda r: r[5])]
        out.append((t, key))
    return out


def _batches(con, db):
    """Commit, let tests look at the log, and empty it so the next batch starts from nothing. When a reader keeps
    it from being emptied, stop (DropBusy) rather than let the log grow batch after batch; what was committed stays
    removed and the next run goes on from there."""
    con.execute("COMMIT")
    if _DROP_HOOK:
        _DROP_HOOK(db)
    con.execute(f"PRAGMA busy_timeout={int(CHECKPOINT_WAIT_MS)}")
    try:
        busy, log, _ = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    except sqlite3.OperationalError as e:
        raise DropBusy(f"the database log could not be emptied ({e}); run the removal again") from e
    finally:
        con.execute("PRAGMA busy_timeout=300000")
    if busy or log > 0:                     # TRUNCATE leaves an empty log (-1: not in WAL mode)
        raise DropBusy("another program is reading the database, so its log could not be emptied; the removal "
                       "stopped and goes on when run again")


def _sweep_seq(con, db):
    """Remove the entity and kind names no seq_bin row uses any more, after a removal took seq_bin rows (marked in
    the same commit, so a removal stopped before this finishes it next time). One read of seq_bin, in the same write
    transaction as the deletes so no pull can start using a name between them; the names are few."""
    if not con.execute("SELECT 1 FROM mapper_meta WHERE key = 'seq_sweep'").fetchone():
        return
    con.execute("BEGIN IMMEDIATE")
    lows, sigs = set(), set()
    for lo, sg in con.execute("SELECT low, sig FROM seq_bin"):
        lows.add(lo)
        sigs.add(sg)
    for t, used in (("seq_low", lows), ("seq_sig", sigs)):
        con.executemany(f"DELETE FROM {t} WHERE id = ?",
                        [(i,) for (i,) in con.execute(f"SELECT id FROM {t}").fetchall() if i not in used])
    con.execute("DELETE FROM mapper_meta WHERE key = 'seq_sweep'")
    _batches(con, db)


def drop(cdir, prefix, batch=None):
    """Forget what the runs at or under `prefix` (a folder relative to the case) kept: called when that folder is
    removed (pulled again, new range, value removed, search discarded).

    Rows go in small committed batches (DROP_BATCH), so throwing a large search away never needs a log the size
    of the search; a drop stopped half way is finished by the next one. The examples the removed rows pointed to
    are removed last, each batch checked again against every row that may point to it."""
    p = path(cdir)
    if not p.is_file():
        return
    batch = batch or DROP_BATCH
    pre = prefix.rstrip("/")
    con = sqlite3.connect(p, timeout=300, isolation_level=None)
    con.execute("PRAGMA busy_timeout=300000")
    try:
        try:
            con.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        con.executescript(SCHEMA)
        con.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, "
                    "latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")
        con.execute("CREATE TABLE IF NOT EXISTS drop_cand (ev INTEGER PRIMARY KEY)")
        modules = bool(con.execute("SELECT 1 FROM sqlite_master WHERE name = 'an_obs'").fetchone())
        if modules:                                     # the evidence the removed observations cited, checked last
            con.execute("CREATE TABLE IF NOT EXISTS an_drop_cand (eid BLOB PRIMARY KEY)")
        found = _open_analyzers(con)
        if con.execute("SELECT 1 FROM sqlite_master WHERE name = 'auth_seen'").fetchone():
            from voyager.analyzers.auth.store import _rehome_auth
            while True:                                 # the events another, staying run also read move to it first
                con.execute("BEGIN IMMEDIATE")
                moved = _rehome_auth(con, pre, limit=batch)
                _batches(con, p)
                if not moved:
                    break
        cond = "run >= ? AND run < ? AND (run = ? OR substr(run, 1, ?) = ?)"
        cargs = [pre, pre + "0", pre, len(pre) + 1, pre + "/"]
        # seq_bin names its pull through seq_pair: emptied first, so a drop stopped between them leaves no row
        # without its pull
        seq = [("seq_bin", ["pair", "low", "b", "sig"], f"pair IN (SELECT id FROM seq_pair WHERE {cond})")]
        for t, key, where in seq + [(t, key, cond) for t, key in _drop_tables(con) if t != "seq_pair"]:
            args = list(cargs)
            ref = dict(_SAMPLE_REFS).get(t)
            cand = "drop_cand"
            if t == "an_obs":                           # 4i: the module evidence these rows cite
                ref, cand = "CASE WHEN cites = 1 THEN eid END", "an_drop_cand"
            kc = ", ".join(key)
            cur = None
            while True:
                con.execute("BEGIN IMMEDIATE")
                after = f" AND ({kc}) > ({', '.join('?' * len(key))})" if cur else ""
                rows = con.execute(f"SELECT {kc}{', ' + ref if ref else ''} FROM {t} WHERE {where}{after} "
                                   f"ORDER BY {kc} LIMIT ?", args + list(cur or ()) + [batch]).fetchall()
                if not rows:
                    con.execute("COMMIT")
                    break
                n = len(key)
                if ref:
                    con.executemany(f"INSERT OR IGNORE INTO {cand} VALUES (?)", [(r[n],) for r in rows
                                                                                if r[n] is not None])
                con.executemany(f"DELETE FROM {t} WHERE {' AND '.join(k + ' = ?' for k in key)}",
                                [r[:n] for r in rows])
                if t == "seq_bin":                      # its entity and kind names may now be used by nothing
                    con.execute("INSERT OR REPLACE INTO mapper_meta VALUES ('seq_sweep', '1')")
                cur = rows[-1][:n]
                _batches(con, p)
        while True:     # a pull's name goes only when none of its bins is left (one written meanwhile stops it)
            con.execute("BEGIN IMMEDIATE")
            ids = [i for (i,) in con.execute(f"SELECT id FROM seq_pair WHERE {cond} ORDER BY id LIMIT ?",
                                             cargs + [batch])]
            if not ids:
                con.execute("COMMIT")
                break
            if any(con.execute("SELECT 1 FROM seq_bin WHERE pair = ? LIMIT 1", (i,)).fetchone() for i in ids):
                con.execute("ROLLBACK")
                raise DropBusy("a pull wrote to a search while it was being removed; run the removal again")
            con.executemany("DELETE FROM seq_pair WHERE id = ?", [(i,) for i in ids])
            _batches(con, p)
        _sweep_seq(con, p)
        con.execute("BEGIN IMMEDIATE")
        for a in found:                                  # what each analyzer keeps elsewhere (normally nothing left)
            try:
                a.drop(con, pre)
            except Exception as e:
                con.execute("ROLLBACK")
                raise RuntimeError(f"analyzer {a.name}: drop failed ({type(e).__name__}: {e}); run the removal "
                                   f"again once it is fixed") from e
        _batches(con, p)
        _drop_samples(con, p, batch)
        if modules:
            _drop_evidence(con, p, batch)
    finally:
        con.close()


def _drop_evidence(con, db, batch):
    """Remove the module evidence (an_evidence) the dropped observations cited and no observation of another pull
    or module still cites, in committed batches (a stopped drop finishes them next time)."""
    while True:
        con.execute("BEGIN IMMEDIATE")
        ids = [e for (e,) in con.execute("SELECT eid FROM an_drop_cand ORDER BY eid LIMIT ?", (batch,))]
        if not ids:
            con.execute("COMMIT")
            return
        con.executemany("DELETE FROM an_evidence WHERE eid = ? AND NOT EXISTS (SELECT 1 FROM an_obs WHERE eid = ? AND "
                        "cites = 1)", [(e, e) for e in ids])
        con.executemany("DELETE FROM an_drop_cand WHERE eid = ?", [(e,) for e in ids])
        _batches(con, db)


def _drop_samples(con, db, batch):
    """Remove the examples no row points to any more, from the candidates the drop collected. Each batch runs
    while holding the write lock; when another connection has written since the last check (data_version), every
    candidate is checked again first, so an example someone just pointed to stays."""
    last = None
    while True:
        con.execute("BEGIN IMMEDIATE")
        con.execute("SELECT count(*) FROM drop_cand WHERE ev < 0").fetchone()
        dv = con.execute("PRAGMA data_version").fetchone()[0]
        if dv != last:
            for t, col in _SAMPLE_REFS:
                con.execute(f"DELETE FROM drop_cand WHERE ev IN (SELECT {col} FROM {t} WHERE {col} IS NOT NULL)")
            last = dv
        ids, size = [], 0
        for ev, n in con.execute("SELECT c.ev, length(s.raw) FROM drop_cand c LEFT JOIN sample_ev s ON s.id = c.ev "
                                 "ORDER BY c.ev LIMIT ?", (batch,)):
            if ids and size + (n or 0) > DROP_BYTES:
                break
            ids.append((ev,))
            size += n or 0
        if not ids:
            con.execute("COMMIT")
            return
        con.executemany("DELETE FROM sample_ev WHERE id = ?", ids)
        con.executemany("DELETE FROM drop_cand WHERE ev = ?", ids)
        _batches(con, db)


def raw_folders(cdir):
    cdir = Path(cdir)
    return sorted(p for sub in ("seeds", "groups") for p in (cdir / sub).glob("*/raw/*") if p.is_dir())


def stage1_folders(cdir):
    cdir = Path(cdir)
    return sorted(p for sub in ("seeds", "groups") for p in (cdir / sub).glob("*/stage1") if p.is_dir())


def has_pulls(cdir):
    return path(cdir).is_file() or bool(raw_folders(cdir)) or bool(stage1_folders(cdir))


def legacy_part_paths(folder) -> list[Path]:
    """Actual on-disk part files and part archives of a pre-4.3 pull folder."""
    seen: dict[str, Path] = {}
    for ext in ("jsonl", "csv"):
        for part in exportfiles.parts(folder, ext):
            p = part._path or part._zip
            if p and os.path.isfile(p):
                seen[p] = Path(p)
    return [seen[k] for k in sorted(seen)]


def parts_signature(folder) -> list:
    """Stable [[name, size, mtime_ns], ...] fingerprint of a legacy folder's part files."""
    out = []
    for p in legacy_part_paths(folder):
        try:
            st = p.stat()
            out.append([p.name, st.st_size, st.st_mtime_ns])
        except OSError:
            continue
    return out


_LAST_PART_COUNTS: dict = {"good": 0, "bad": 0}


def _part_rows(folder):
    counts = {"good": 0, "bad": 0}
    _LAST_PART_COUNTS.clear()
    _LAST_PART_COUNTS.update(counts)
    for part in exportfiles.parts(folder, "jsonl"):
        with part.open() as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    counts["bad"] += 1
                    _LAST_PART_COUNTS["bad"] = counts["bad"]
                    continue
                counts["good"] += 1
                _LAST_PART_COUNTS["good"] = counts["good"]
                yield row


def ingest_legacy(cdir, log=None, *, after_import=None):
    """Pre-4.3 raw pulls (part files) go through the same sink once, in windows of LEGACY_CHUNK events (n -1, -2,
    ... in part order, so a read stopped part way resumes after the windows it committed), then an empty window 0
    that marks the folder read only when zero malformed lines occurred. Their files are read where they are and
    never changed. Returns the number of folders read now."""
    cdir = Path(cdir)
    todo = [f for f in raw_folders(cdir) if legacy_parts(f)]
    if not todo:
        return _ingest_legacy_stage1(cdir, log=log, after_import=after_import)
    case = pg.case_load(cdir) if (cdir / "case.json").is_file() else {"seeds": []}
    n = 0
    for at, f in enumerate(todo):
        meta = {}
        progress.stage("Reading earlier pulls into the store", at, len(todo))
        if (f / "node.json").is_file():
            try:
                meta = json.loads((f / "node.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
        sig_json = json.dumps(parts_signature(f))
        _LAST_PART_COUNTS.clear()
        _LAST_PART_COUNTS.update({"good": 0, "bad": 0})
        sink = RawSink(cdir, f, meta, case)
        try:
            if sink.done(0):
                continue
            if log:
                log(f"Reading the earlier version's pull {sink.run}")
            w, rec, batch, k = None, 0, [], 0
            try:
                good_seen = 0
                for i, r in enumerate(_part_rows(f)):
                    good_seen += 1
                    if i % LEGACY_CHUNK == 0:
                        if w is not None:
                            sink.rows(batch)
                            sink.commit(w, rec + len(batch))
                        k, w, rec, batch = k + 1, None, 0, []
                        if not sink.done(-k):
                            w = {"n": -k, "earliest": None, "latest": None}
                            sink.begin(w)
                    if w is None:
                        continue                  # committed by a read that stopped later
                    batch.append(r)
                    if len(batch) >= 5000:
                        sink.rows(batch)
                        rec, batch = rec + len(batch), []
                if w is not None:
                    sink.rows(batch)
                    sink.commit(w, rec + len(batch))
                bad_cnt = int(_LAST_PART_COUNTS.get("bad", 0))
                sink.con.execute(
                    "INSERT OR REPLACE INTO legacy_import (run, good, bad, parts_sig, imported_at) VALUES (?,?,?,?,?)",
                    (sink.run, good_seen, bad_cnt, sig_json, time.time()),
                )
                sink.con.commit()
                if bad_cnt > 0:
                    msg = (f"WARNING {sink.run}: skipped {bad_cnt:,} malformed JSONL line(s) "
                           f"({good_seen:,} valid); folder not marked fully consumed")
                    if log:
                        log(msg)
                    else:
                        print(msg, file=sys.stderr)
                else:
                    w = {"n": 0, "earliest": None, "latest": None}
                    sink.begin(w)
                    sink.commit(w, 0)
            except BaseException:
                if w is not None:
                    sink.abort(w)
                raise
            n += 1
        finally:
            sink.close()
        if after_import is not None and not after_import():
            return n
    n += _ingest_legacy_stage1(cdir, log=log, after_import=after_import)
    return n


def _ingest_legacy_stage1(cdir, log=None, *, after_import=None):
    """Populate s1 in mapper.db from pre-4.3 stage1 part files (JSONL or CSV) once, leaving legacy files untouched."""
    cdir = Path(cdir)
    todo = [f for f in stage1_folders(cdir) if legacy_parts(f)]
    if not todo:
        return 0
    n = 0
    for f in todo:
        sig_json = json.dumps(parts_signature(f))
        _LAST_PART_COUNTS.clear()
        _LAST_PART_COUNTS.update({"good": 0, "bad": 0})
        sink = Stage1Sink(cdir, f)
        try:
            if sink.done(0):
                continue
            if log:
                log(f"Reading the earlier version's stage-1 counts {sink.run}")
            fmt = "jsonl" if exportfiles.parts(f, "jsonl") else "csv"
            rows_it = _part_rows(f) if fmt == "jsonl" else pg.read_parts(f, fmt)
            w, rec, batch, k = None, 0, [], 0
            try:
                good_seen = 0
                for i, r in enumerate(rows_it):
                    good_seen += 1
                    if i % LEGACY_CHUNK == 0:
                        if w is not None:
                            sink.rows(batch)
                            sink.commit(w, rec + len(batch))
                        k, w, rec, batch = k + 1, None, 0, []
                        if not sink.done(-k):
                            w = {"n": -k, "earliest": None, "latest": None}
                            sink.begin(w)
                    if w is None:
                        continue
                    batch.append(r)
                    if len(batch) >= 5000:
                        sink.rows(batch)
                        rec, batch = rec + len(batch), []
                if w is not None:
                    sink.rows(batch)
                    sink.commit(w, rec + len(batch))
                bad_cnt = int(_LAST_PART_COUNTS.get("bad", 0)) if fmt == "jsonl" else 0
                sink.con.execute(
                    "INSERT OR REPLACE INTO legacy_import (run, good, bad, parts_sig, imported_at) VALUES (?,?,?,?,?)",
                    (sink.run, good_seen, bad_cnt, sig_json, time.time()),
                )
                sink.con.commit()
                if bad_cnt > 0:
                    msg = (f"WARNING {sink.run}: skipped {bad_cnt:,} malformed stage-1 JSONL line(s); "
                           "folder not marked fully consumed")
                    if log:
                        log(msg)
                    else:
                        print(msg, file=sys.stderr)
                else:
                    w = {"n": 0, "earliest": None, "latest": None}
                    sink.begin(w)
                    sink.commit(w, 0)
            except BaseException:
                if w is not None:
                    sink.abort(w)
                raise
            n += 1
        finally:
            sink.close()
        if after_import is not None and not after_import():
            return n
    return n


# ---------------------------------------------------------------------- readers
def connect(cdir, readonly=True, timeout=5.0):
    """A connection to the case's store, None when there is none yet (nothing is created).

    Read-only by default (no DDL, never takes a SQLite write lock while a pull holds BEGIN IMMEDIATE)."""
    p = path(cdir)
    if not p.is_file():
        return None
    if readonly:
        return sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True, timeout=timeout)
    con = sqlite3.connect(p, timeout=max(300, timeout))
    con.execute(f"PRAGMA busy_timeout={max(300, timeout) * 1000}")
    try:
        con.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    con.executescript(SCHEMA)
    _open_analyzers(con)
    return con


def stage1(cdir, run, col="count"):
    """pivot_graph.stage1_nodes from the store."""
    nodes = {}
    con = connect(cdir)
    if con is None:
        return nodes
    try:
        try:
            rows = con.execute("SELECT idx, st, t, n FROM s1 WHERE run = ? AND col = ? ORDER BY idx, st, t",
                               (run, col))
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return nodes
            raise
        for idx, st, t, n in rows:
            d = nodes.setdefault((idx, st), {"count": 0, "bins": defaultdict(int)})
            d["count"] += n
            d["bins"][t] += n
    finally:
        con.close()
    return nodes


class Reader:
    """What the digest reads of one case's pulls."""
    def __init__(self, cdir):
        self.cdir = Path(cdir)
        self.con = connect(cdir)
        self._tables = (
            {r[0] for r in self.con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if self.con is not None else set()
        )

    def close(self):
        if self.con is not None:
            self.con.close()

    def pull(self, run, tag):
        if self.con is None or "pt" not in self._tables:
            return None
        row = self.con.execute("SELECT nev, tmin, tmax FROM pt WHERE run = ? AND tag = ?", (run, tag)).fetchone()
        if row is None:
            return None
        bins = dict(self.con.execute("SELECT b, n FROM pt_bin WHERE run = ? AND tag = ?", (run, tag))) if "pt_bin" in self._tables else {}
        var = dict(self.con.execute("SELECT label, n FROM pt_var WHERE run = ? AND tag = ?", (run, tag))) if "pt_var" in self._tables else {}
        return {"nev": row[0], "tmin": row[1], "tmax": row[2], "bins": bins, "variants": var}

    def events(self, run):
        if self.con is None or "pull_window" not in self._tables:
            return 0
        return self.con.execute("SELECT coalesce(sum(records), 0) FROM pull_window WHERE run = ?", (run,)).fetchone()[0]

    def entities(self, run, tag):
        """[(typ, low, val, n, tmin, tmax, {60-s bin: n})] of one value in one pull."""
        if self.con is None or "ent" not in self._tables:
            return []
        bins = defaultdict(dict)
        if "ent_bin" in self._tables:
            for typ, low, b, n in self.con.execute("SELECT typ, low, b, n FROM ent_bin WHERE run = ? AND tag = ?", (run, tag)):
                bins[(typ, low)][b] = n
        return [(typ, low, val, n, tmin, tmax, bins.get((typ, low), {})) for typ, low, val, n, tmin, tmax in
                self.con.execute("SELECT typ, low, val, n, tmin, tmax FROM ent WHERE run = ? AND tag = ? ORDER BY typ, low",
                                 (run, tag))]

    def samples(self, run, tag):
        """{(typ, low): [(sample event id, t)]} of one value in one pull."""
        out = defaultdict(list)
        if self.con is None or not {"ent_sample", "sample_ev"} <= self._tables:
            return out
        for typ, low, ev, t in self.con.execute(
                "SELECT s.typ, s.low, s.ev, e.t FROM ent_sample s JOIN sample_ev e ON e.id = s.ev WHERE s.run = ? "
                "AND s.tag = ? ORDER BY s.typ, s.low, s.i", (run, tag)):
            out[(typ, low)].append((ev, t))
        return out

    def co(self, run, tag):
        if self.con is None or "co" not in self._tables:
            return []
        out = []
        has_bin = "co_bin" in self._tables
        for a, b, n, tmin, tmax in self.con.execute("SELECT a, b, n, tmin, tmax FROM co WHERE run = ? AND tag = ? "
                                                    "ORDER BY a, b", (run, tag)).fetchall():
            bins = dict(self.con.execute("SELECT bin, n FROM co_bin WHERE a = ? AND b = ? AND run = ? AND tag = ?",
                                         (a, b, run, tag))) if has_bin else {}
            out.append((a, b, n, tmin, tmax, bins))
        return out

    def co_samples(self, a, b):
        if self.con is None or not {"co_sample", "sample_ev"} <= self._tables:
            return []
        return self.con.execute("SELECT s.t, e.raw, s.idx, s.st FROM co_sample s JOIN sample_ev e ON e.id = s.ev "
                                "WHERE s.a = ? AND s.b = ? ORDER BY s.i", (a, b)).fetchall()

    def texts(self, ids):
        out = {}
        if self.con is None or "sample_ev" not in self._tables:
            return out
        ids = list(ids)
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            out.update(self.con.execute(f"SELECT id, raw FROM sample_ev WHERE id IN ({','.join('?' * len(chunk))})",
                                        chunk))
        return out


def has_auth(cdir):
    con = connect(cdir)
    if con is None:
        return False
    try:
        return con.execute("SELECT 1 FROM pull_window WHERE run IN (SELECT run FROM pt UNION SELECT run FROM auth_stat) "
                           "LIMIT 1").fetchone() is not None
    except sqlite3.OperationalError:
        return False
    finally:
        con.close()


# Release 4 names of the auth plugin's readers (attack map, tests)
auth_events = _auth_store.events
auth_stats = _auth_store.stats
auth_samples = _auth_store.samples
AUTH_BLOCK, AUTH_SAMPLES = _auth_store.AUTH_BLOCK, _auth_store.AUTH_SAMPLES
