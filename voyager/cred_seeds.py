"""Y1-Y2 (Release 13.3): passwords the report finds in clear searched again as mapped values.

Each password the report's Credentials found lists in clear (is_password: MIN_LEN characters or more, not a token),
not yet mapped and not unmapped by the user, is searched as a mapped value of the kind credential; the report is
written again, and new passwords found that way are searched in turn. Nothing else is searched on its own
(owner, 2026-12-11: "instead of focusing on what matter, like leaked passwords, it started adding every type of
network artifact"). Such a value is named by whose it is and its row (label()) everywhere but the report's
Credentials found table.

    python -m voyager.cred_seeds ENTITIES_DIR --seeds JSON --report JSON

The two JSON arguments are the argv of the seeds search (without values: it reads them from the investigation's
files with --credentials) and the report; neither holds a value."""
import argparse
import contextvars
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

_CACHE_LOCK = threading.Lock()
_FOUND_CACHE = {}       # str(path) -> (sig, list)
_AUTO_CACHE = {}        # (str(ed), bool) -> (sig, base_sig, ts, list)
_AUTO_WAL_TTL_S = 10.0


def _file_sig(path):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None

MIN_LEN = 6
FOUND = "credentials_found.json"            # written by the report: ref, value, verdict, shape of each row
UNMAPPED = "credentials_unmapped.json"      # in the investigation folder: tags the user unmapped (kept on "delete all")
KIND = "credential"


def tag(value):
    return "cred-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def is_password(value, fields=(), verd=""):
    """Single source of truth shared with credential triage (creds.is_expandable_password):
    True ONLY for genuine clear passwords (never API keys, cloud secret-access-keys, tokens,
    escaped-JSON/header/pipe/syntax artifacts, plain single-case words, or Word+Digits identifiers)."""
    from voyager.analyzers.incident import creds
    return creds.is_expandable_password(value, fields=fields, verd=verd, min_len=MIN_LEN)


def label(value, ed=None):
    """How a searched password is named outside its row: "password of jdoe (K2)", "password K2" when the report
    names no account; never its value, never a hash tag (owner, 2026-12-11)."""
    from voyager.analyzers.incident import creds
    row = next((r for r in found(ed) if r.get("value") == value), {}) if ed else {}
    ref, acc = row.get("ref"), creds._clean_account(row.get("account") or "")
    if acc:
        return f"password of {acc}" + (f" ({ref})" if ref else "")
    return f"password {ref}" if ref else "a password found in clear"


def _read(p, default):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def unmapped(ed):
    return set(_read(Path(ed).parent / UNMAPPED, []))


def account_unmapped(ed, name):
    """Whether the user removed an account, in any form its name is written in (with a domain, as an address)."""
    gone = unmapped(ed)
    return any(tag(v) in gone for v in account_names(name))


def account_names(name):
    """An account as written, case-folded and bare."""
    from voyager.analyzers.incident.temporal.principals import _parse_account_parts
    return [v for v in dict.fromkeys((name, name.casefold(), _parse_account_parts(name)[0])) if v]


def dismiss(ed, values):
    """The user unmapped these values: they are not searched again."""
    if not values:
        return
    p = Path(ed).parent / UNMAPPED
    tags = sorted(unmapped(ed) | {tag(v) for v in values})
    p.write_text(json.dumps(tags), encoding="utf-8")


def undismiss(ed, values):
    """Allow these values to be searched again (e.g. cleared without blacklisting or manually re-mapped)."""
    if not values:
        return
    p = Path(ed).parent / UNMAPPED
    if not p.is_file():
        return
    cur = unmapped(ed)
    nxt = cur - {tag(v) for v in values}
    if nxt != cur:
        p.write_text(json.dumps(sorted(nxt)), encoding="utf-8")


_FOUND_IN = contextvars.ContextVar("found_in", default=None)


@contextmanager
def found_in(folder):
    """While a report is written to `folder` (a rebuild's stage, #109): once it has written its rows there, they
    are the ones read, so its labels never come from the set it replaces."""
    token = _FOUND_IN.set(Path(folder))
    try:
        yield
    finally:
        _FOUND_IN.reset(token)


def found(ed):
    """The report's rows (ref, value, verdict, shape), [] before the first report (cached by file signature)."""
    alt = _FOUND_IN.get()
    from voyager import published
    p = alt / FOUND if alt is not None and (alt / FOUND).is_file() else published.path(ed, FOUND)
    sig = _file_sig(p)
    if sig is None:
        return []
    key = str(p)
    with _CACHE_LOCK:
        hit = _FOUND_CACHE.get(key)
    if hit and hit[0] == sig:
        return hit[1]
    rows = _read(p, [])
    rows = rows if isinstance(rows, list) else []
    with _CACHE_LOCK:
        if len(_FOUND_CACHE) > 256:
            _FOUND_CACHE.clear()
        _FOUND_CACHE[key] = (sig, rows)
    return rows


# a name as an account is written, alone, with its domain or as an address; a long hexadecimal text is a hash
_ACCOUNT_NAME = re.compile(r"(?!(?:[0-9A-Fa-f]{32,})$)(?:[^\\/:\s@]+\\)?[^\\/:\s@]+(?:@[^\\/:\s@]+)?")


def is_account(value, named=()):
    """Whether a selected value is written as an account. A full host name ("srv01.corp.local") is none, unless
    `named` (the accounts the logs name, lowercased) holds it."""
    from voyager import pivot_graph
    v = value.strip()
    return bool(pivot_graph.ent_key_for_seed(v).split(":", 1)[0] in ("ioc", "email", "account")
                and _ACCOUNT_NAME.fullmatch(v)
                and (v.casefold() in named or not re.fullmatch(r"[\w-]+(?:\.[\w-]+){2,}", v)))


def same_domain(a, b):
    """Equal, one not given, or the short name of the other ("corp", "corp.example.com")."""
    return not a or not b or a == b or (("." in a) != ("." in b) and a.split(".", 1)[0] == b.split(".", 1)[0])


def _of_a_selected_account(case, rows=()):
    """row -> whether its password may be searched on its own. In a case about accounts, only a password of one of the
    accounts the user selected: the logs of a shared server hold everybody's, each search brings in events with more
    of them, and the case grows without end (owner, 2026-12-22). A selected address, network name or file is no
    account: whose password it met is what such a case asks, so any is searched, as before. Neither is a full host
    name under an internal suffix ("srv01.corp.local"), unless a row names it as an account."""
    from voyager import explicit_accounts
    case = {"seeds": [{**s, "slug": s.get("slug") or ""} for s in case.get("seeds", [])]}
    selected = [str(v) for v in explicit_accounts._roots(case)]
    named = {explicit_accounts._identity(str(r.get("account") or ""))[0] for r in rows}
    if not selected or not all(is_account(v, named) for v in selected):
        return lambda row: True
    mine = [explicit_accounts._identity(v) for v in selected]

    def allowed(row):
        name, realm = explicit_accounts._identity(str(row.get("account") or ""))
        return bool(name) and any(name == n and same_domain(realm, r) for n, r in mine)
    return allowed


def pending(ed):
    """The values to search: genuine clear passwords (never API keys/tokens), MIN_LEN or more,
    not mapped, not unmapped, of a selected account when the case is about accounts; in the report's order."""
    from voyager.analyzers.incident import creds
    case = _read(Path(ed) / "case.json", {})
    have = {s.get("value") for s in case.get("seeds", []) if isinstance(s, dict)}
    gone = unmapped(ed)
    rows = found(ed)
    allowed = _of_a_selected_account({"seeds": [s for s in case.get("seeds", []) if isinstance(s, dict)]}, rows)
    out = []
    for r in rows:
        if not allowed(r) or r.get("left_out"):       # an event the report is not about is no reason to search
            continue
        v = (r.get("value") or "").strip()            # as the search maps it
        fields = r.get("fields") or ()
        verd = r.get("verdict") or ""
        ctype = r.get("cred_type") or ""
        if ctype and ctype != "Password":
            continue
        if verd == creds.CLEAR and is_password(v, fields=fields, verd=verd) and v not in have \
                and tag(v) not in gone and v not in out:
            out.append(v)
    return out


def pending_all(ed):
    """The values the next search maps: the passwords in clear (pending); nothing else is searched on its own."""
    return pending(ed)


def _stage1_total(ed, seed):
    """Total Stage-1 Splunk events recorded for one seed (0 if unknown)."""
    try:
        from voyager import pivot_graph as pg
        s1 = pg.seed_stage1(Path(ed), seed)
        return sum(int((d or {}).get("count") or 0) for d in (s1 or {}).values())
    except Exception:                                    # noqa: BLE001 - best-effort check
        return 0


def _all_stage1_totals(ed, case):
    """Compute Stage-1 event totals for every seed in `case` with ONE read-only mapper.db query (avoiding
    O(N*M) SQLite opens during volume-outlier checks), falling back to legacy stage-1 files only when needed."""
    ed = Path(ed)
    seeds = [s for s in (case.get("seeds") or []) if isinstance(s, dict) and s.get("value")]
    if not seeds:
        return {}
    from voyager import pivot_graph as pg
    by_key = {}
    for s in seeds:
        v = s["value"]
        if not s.get("group") and s.get("slug"):
            by_key[(f"seeds/{s['slug']}/stage1", "count")] = v
        for gid, gi in pg.seed_group_refs(s):
            by_key[(f"groups/{gid}/stage1", f"s{gi}")] = v
    totals = {}
    db = ed / "mapper.db"
    if db.is_file() and by_key:
        con = None
        try:
            con = sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=ro", uri=True, timeout=1.0)
            has_s1 = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='s1'").fetchone()
            if has_s1:
                for run, col, evs in con.execute("SELECT run, col, sum(n) FROM s1 GROUP BY run, col"):
                    v = by_key.get((str(run).replace("\\", "/"), col))
                    if v is not None:
                        totals[v] = totals.get(v, 0) + int(evs or 0)
        except sqlite3.Error:
            pass
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
    # Only fall back to per-seed legacy file reader when mapper.db has no stage-1 rows for a seed
    for s in seeds:
        v = s["value"]
        if v not in totals:
            if s.get("group") and (ed / "groups" / str(s["group"]) / "stage1").is_dir():
                totals[v] = _stage1_total(ed, s)
            elif s.get("slug") and (ed / "seeds" / str(s["slug"]) / "stage1").is_dir():
                totals[v] = _stage1_total(ed, s)
            else:
                totals[v] = 0
    return totals


def _is_volume_outlier(ed, seed, case, totals=None):
    """Criterion-based check (no fixed event count cap): a candidate password whose Stage-1 event volume
    is >100x the largest non-credential key entity's Stage-1 volume in the same investigation is a noisy
    generic log token rather than that investigation's leaked password."""
    if totals is None:
        totals = _all_stage1_totals(ed, case)
    cand_n = int(totals.get(seed.get("value"), 0))
    if cand_n <= 0:
        return False
    base_max = max(
        (int(totals.get(s.get("value"), 0)) for s in (case.get("seeds") or [])
         if isinstance(s, dict) and s.get("value")
         and s.get("kind") != KIND and "_cred-" not in str(s.get("slug") or "")),
        default=0,
    )
    return bool(base_max > 0 and cand_n > base_max * 100)


def auto_added(ed, prune_stale=False):
    """What earlier releases mapped on their own and this one no longer would: the entities the report expanded to
    (Z3, removed in 14.2), credentials that are not passwords (API keys, secret access keys, tokens, encoded keys,
    Word+Digits identifiers, syntax/escape garbage), extreme volume outliers (>100x investigated key entities), and
    (when prune_stale is set after a current report) auto-mapped credential seeds no longer found as expandable
    clear passwords in any event, told or left out.

    Cached by file signatures (with a short WAL-churn TTL) so frequent polling never repeats SQLite scans."""
    from voyager import published
    from voyager.analyzers.incident import creds
    ed_p = Path(ed)
    found_path = published.path(ed_p, FOUND)
    case_sig = _file_sig(ed_p / "case.json")
    found_sig = (str(found_path), _file_sig(found_path))
    db_sig = _file_sig(ed_p / "mapper.db")
    wal_sig = _file_sig(ed_p / "mapper.db-wal")
    base_sig = (case_sig, found_sig)
    full_sig = (case_sig, found_sig, db_sig, wal_sig)
    ck = (str(ed_p), bool(prune_stale))
    now_m = time.monotonic()
    with _CACHE_LOCK:
        hit = _AUTO_CACHE.get(ck)
    if hit:
        if hit[0] == full_sig or (hit[1] == base_sig and (now_m - hit[2]) < _AUTO_WAL_TTL_S):
            return list(hit[3])

    case = _read(ed_p / "case.json", {})
    found_rows = found(ed_p) if found_path.is_file() else []
    by_val_fields = {}
    by_val_non_pw = set()
    for r in found_rows:
        rv = str(r.get("value") or "").strip()
        if not rv:
            continue
        by_val_fields.setdefault(rv, set()).update(r.get("fields") or ())
        if (r.get("cred_type") and r.get("cred_type") != "Password") or (
                r.get("verdict") and r.get("verdict") != creds.CLEAR):
            by_val_non_pw.add(rv)
    found_clear = None
    if prune_stale and found_path.is_file():
        found_clear = {str(r.get("value") or "").strip() for r in found_rows
                       if r.get("verdict") == creds.CLEAR
                       and (not r.get("cred_type") or r.get("cred_type") == "Password")
                       and is_password(str(r.get("value") or "").strip(),
                                       fields=r.get("fields") or (), verd=r.get("verdict") or "")}
    seeds = case.get("seeds", [])
    has_cred_seeds = any(
        isinstance(s, dict) and s.get("value")
        and (s.get("kind") == KIND or "_cred-" in str(s.get("slug") or ""))
        for s in seeds
    )
    totals = _all_stage1_totals(ed_p, case) if has_cred_seeds else None
    out = []
    for s in seeds:
        if not isinstance(s, dict) or not s.get("value"):
            continue
        if s.get("expanded"):
            out.append((s, s["value"]))
        elif (s.get("kind") == KIND or "_cred-" in str(s.get("slug") or "")):
            sv = s["value"].strip()
            s_fields = tuple(by_val_fields.get(sv, ()))
            if (sv in by_val_non_pw
                    or not is_password(sv, fields=s_fields)
                    or _is_volume_outlier(ed_p, s, case, totals=totals)
                    or (found_clear is not None and sv not in found_clear)):
                out.append((s, tag(s["value"])))
    with _CACHE_LOCK:
        if len(_AUTO_CACHE) > 256:
            _AUTO_CACHE.clear()
        _AUTO_CACHE[ck] = (full_sig, base_sig, now_m, tuple(out))
    return out


def credential_values(ed):
    """The values mapped as credentials."""
    case = _read(Path(ed) / "case.json", {})
    return [s["value"] for s in case.get("seeds", []) if isinstance(s, dict) and s.get("kind") == KIND
            and s.get("value")]


def literal_masker(labels, left, right, *, ignore_case=False):
    """Replace the longest eligible literal at each position. Boundaries apply to alphanumeric ends.

    Test the common left boundary once, then dispatch by first character instead of retrying every
    form at every character of a report. Folded ASCII initials are disjoint even with re.I; Unicode
    initials can match one another, so keep their global length order in that case.
    """
    if not labels:
        return lambda text: text
    flags = re.I if ignore_case else 0
    ordered = sorted(labels, key=len, reverse=True)
    group_initials = not ignore_case or all(v[0].isascii() for v in ordered)
    groups = {}
    for value in ordered:
        guarded = value[0].isalnum()
        prefix = value[:1] if group_initials else ""
        suffix = re.escape(value[len(prefix):]) + (right if value[-1].isalnum() else "")
        if not group_initials and guarded:
            suffix = left + suffix
        groups.setdefault(group_initials and guarded, {}).setdefault(prefix, []).append(suffix)
    branches = []
    for guarded, initials in groups.items():
        choices = [re.escape(c) + "(?:" + "|".join(tails) + ")" for c, tails in initials.items()]
        branches.append((left if guarded else "") + "(?:" + "|".join(choices) + ")")
    rx = re.compile("|".join(branches), flags)

    def replacement(match):
        text = match.group()
        key = text.lower() if ignore_case else text
        if key in labels:
            return labels[key]
        # Unicode case-insensitive matching covers more than lower(), e.g. long s and s.
        for value in ordered:
            if re.fullmatch(re.escape(value), text, flags):
                return labels[value]
        return "****"

    return lambda text: rx.sub(replacement, text) if text else text


def masker(values, ed=None):
    """text -> text with every searched form of each value (as given, encoded, decoded...) replaced by its label."""
    if not values:
        return lambda text: text
    from voyager import pivot_graph
    forms = {}
    for v in values:
        for _, f in pivot_graph.variants(v):
            # as searched, and as an HTML page or a Markdown table cell writes it
            for g in (f, html.escape(f), html.escape(f, quote=False), f.replace("\\", "\\\\"), f.replace("|", "\\|")):
                forms.setdefault(g.lower(), label(v, ed))
    return literal_masker(forms, r"(?<![A-Za-z0-9_])", r"(?![A-Za-z0-9_])", ignore_case=True)


def mask_data(obj, mask):
    """Every string of a JSON-like structure (keys too) through mask."""
    if isinstance(obj, str):
        return mask(obj)
    if hasattr(obj, "masked"):
        return obj.masked(mask)
    if isinstance(obj, list):
        return [mask_data(x, mask) for x in obj]
    if isinstance(obj, tuple):
        return tuple(mask_data(x, mask) for x in obj)
    if isinstance(obj, dict):
        return {mask_data(k, mask): mask_data(v, mask) for k, v in obj.items()}
    return obj


def mask_data_in_place(obj, mask):
    """Mask every string of a JSON-like structure (keys too) in place, avoiding deep copies of large structures. Rows
    kept on disk (workspace/event_rows.py) are masked as they are read."""
    if isinstance(obj, str):
        return mask(obj)
    if hasattr(obj, "masked"):
        return obj.masked(mask)
    if isinstance(obj, list):
        for i, x in enumerate(obj):
            obj[i] = mask(x) if isinstance(x, str) else mask_data_in_place(x, mask)
        return obj
    if isinstance(obj, tuple):
        return tuple(mask_data_in_place(x, mask) for x in obj)
    if isinstance(obj, dict):
        changed = []
        for k, v in obj.items():
            nv = mask(v) if isinstance(v, str) else mask_data_in_place(v, mask)
            nk = mask(k) if isinstance(k, str) else mask_data_in_place(k, mask)
            if nk != k:
                changed.append((k, nk, nv))
            elif nv is not v:
                obj[k] = nv
        for k, nk, nv in changed:
            del obj[k]
            obj[nk] = nv
        return obj
    return obj


def prune(ed):
    """Remove stale or invalid auto-added seeds (and their stored runs/folders) right after a current report
    writes credentials_found.json, so stale seeds vanish immediately without waiting for a second page open.
    Returns the list of removed seed values."""
    ed = Path(ed)
    gone = auto_added(ed, prune_stale=True)
    if not gone:
        return []
    case = _read(ed / "case.json", {})
    seeds = case.get("seeds", [])
    drop_vals = {s["value"] for s, _ in gone}
    stay = [s for s in seeds if not (isinstance(s, dict) and s.get("value") in drop_vals)]
    dismiss(ed, sorted(drop_vals))
    from voyager import mapper_store, pivot_graph as pg
    dirs, detach_groups = [], set()
    for s, _ in gone:
        gids = pg.seed_all_groups(s)
        if gids:
            for gid in gids:
                g = ed / "groups" / gid
                peers = [o for o in stay if gid in pg.seed_all_groups(o)]
                if not peers or not any(o.get("done") for o in peers):
                    if peers:
                        detach_groups.add(gid)
                    if g not in dirs:
                        dirs.append(g)
        else:
            dirs.append(ed / "seeds" / s.get("slug", "-"))
    for p in dirs:
        shutil.rmtree(p, ignore_errors=True)
        try:
            mapper_store.drop(ed, p.relative_to(ed).as_posix())
        except Exception:
            pass
    for o in stay:
        if o.get("group") in detach_groups:
            o.pop("group", None)
            o.pop("gi", None)
        if o.get("extra_groups"):
            kept_eg = [eg for eg in o["extra_groups"]
                       if not (isinstance(eg, dict) and eg.get("group") in detach_groups)]
            if kept_eg:
                o["extra_groups"] = kept_eg
            else:
                o.pop("extra_groups", None)
    case["seeds"] = stay
    used = {gid for s in stay if isinstance(s, dict) for gid in pg.seed_all_groups(s)}
    cleaned_groups = {}
    for g, v in (case.get("groups") or {}).items():
        if g not in used:
            continue
        gv = dict(v) if isinstance(v, dict) else v
        if isinstance(gv, dict) and isinstance(gv.get("values"), list):
            gv["values"] = [x for x in gv["values"] if x not in drop_vals]
        cleaned_groups[g] = gv
    case["groups"] = cleaned_groups
    (ed / "case.json").write_text(json.dumps(case, indent=2), encoding="utf-8")
    return sorted(drop_vals)


def incomplete(ed):
    """Mapped seeds in case.json (with a recorded time range and folder/group) whose Stage-1 Splunk search has not
    completed yet (no done flag, no Stage-1 rows in mapper.db, and no completed Stage-1 manifest)."""
    import sqlite3
    ed = Path(ed)
    case = _read(ed / "case.json", {})
    seeds = [s for s in (case.get("seeds") or []) if isinstance(s, dict) and s.get("value")]
    if not seeds:
        return []
    have_s1 = set()
    db = ed / "mapper.db"
    if db.is_file():
        by_key = {}
        for s in seeds:
            if s.get("group") and s.get("gi") is not None:
                by_key[(f"groups/{s['group']}/stage1", f"s{s['gi']}")] = s["value"]
            elif s.get("slug"):
                by_key[(f"seeds/{s['slug']}/stage1", "count")] = s["value"]
        if by_key:
            try:
                con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
                try:
                    if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='s1'").fetchone():
                        for run, col in con.execute("SELECT DISTINCT run, col FROM s1"):
                            v = by_key.get((run, col))
                            if v is not None:
                                have_s1.add(v)
                finally:
                    con.close()
            except sqlite3.Error:
                pass
    out = []
    for s in seeds:
        v = str(s["value"]).strip()
        if not v or s.get("done") or v in have_s1:
            continue
        if not s.get("earliest") or not (s.get("group") or s.get("slug")):
            continue
        m = (ed / "groups" / s["group"] / "stage1" / "manifest.json") if s.get("group") else (
            ed / "seeds" / s["slug"] / "stage1" / "manifest.json")
        ws = (_read(m, {}) or {}).get("windows") or []
        if ws and all(w.get("state") == "done" for w in ws):
            continue
        if v not in out:
            out.append(v)
    return out


def loop(ed, seeds, report, run=None):
    """Prune any stale auto-added seeds dropped by the just-written report, then automatically search any
    incomplete entities and pending clear passwords together (with URL-encoding variants) and rewrite the report,
    one round of each per job. Returns 0, the failed step's exit code, or 1 when a credential search mapped none of
    its values.

    One round per job (more conservative than the loop before 545f837, which searched until nothing new was found):
    a password the round's own report finds is left to a later job. Known residual: that later job's round still
    searches it, so a password first seen in the events of a password searched on its own is reached one refresh
    later (one hop per job, not one hop in total); the credential rows do not record which seed's events held them."""
    run = run or (lambda argv: subprocess.call(argv))
    pruned = prune(ed)
    if pruned:
        print(f"Removed {len(pruned)} stale auto-mapped seed(s) no longer found in clear; rewriting report.",
              flush=True)
        rc = run([sys.executable if a == "{python}" else a for a in report])
        if rc:
            return rc
    rounds = 0
    tried_inc = tried_creds = False
    while True:
        inc = [] if tried_inc else incomplete(ed)
        todo = [] if tried_creds else pending_all(ed)
        if not inc and not todo:
            print(f"Nothing more for this job to search ({rounds} round(s)).", flush=True)
            return 0
        rounds += 1
        flags = []
        bits = []
        if inc:
            tried_inc = True
            flags.append("--incomplete")
            bits.append(f"{len(inc)} incomplete value(s)")
        if todo:
            tried_creds = True
            flags.append("--credentials")
            bits.append(f"{len(todo)} password(s): " + ", ".join(label(v, ed) for v in todo))
        print(f"Round {rounds}: searching " + " and ".join(bits), flush=True)
        for i, argv in enumerate((list(seeds) + flags, report)):
            rc = run([sys.executable if a == "{python}" else a for a in argv])     # as the job runner does
            if rc:
                return rc
            if i == 0 and todo and set(todo) & set(pending_all(ed)):
                print("The search did not map the values it was given; stopping.", flush=True)
                return 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("entities")
    ap.add_argument("--seeds", required=True)
    ap.add_argument("--report", required=True)
    a = ap.parse_args(argv)
    sys.exit(loop(a.entities, json.loads(a.seeds), json.loads(a.report)))


if __name__ == "__main__":
    main()
