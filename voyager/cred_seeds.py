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
import hashlib
import html
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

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


def found(ed):
    """The report's rows (ref, value, verdict, shape), [] before the first report."""
    rows = _read(Path(ed) / FOUND, [])
    return rows if isinstance(rows, list) else []


def pending(ed):
    """The values to search: genuine clear passwords (never API keys/tokens), MIN_LEN or more,
    not mapped, not unmapped; in the report's order."""
    from voyager.analyzers.incident import creds
    case = _read(Path(ed) / "case.json", {})
    have = {s.get("value") for s in case.get("seeds", []) if isinstance(s, dict)}
    gone = unmapped(ed)
    out = []
    for r in found(ed):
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


def _is_volume_outlier(ed, seed, case):
    """Criterion-based check (no fixed event count cap): a candidate password whose Stage-1 event volume
    is >100x the largest non-credential key entity's Stage-1 volume in the same investigation is a noisy
    generic log token rather than that investigation's leaked password."""
    cand_n = _stage1_total(ed, seed)
    if cand_n <= 0:
        return False
    base_counts = [
        _stage1_total(ed, s)
        for s in (case.get("seeds") or [])
        if isinstance(s, dict) and s.get("value")
        and s.get("kind") != KIND and "_cred-" not in str(s.get("slug") or "")
    ]
    base_max = max((n for n in base_counts if n > 0), default=0)
    return bool(base_max > 0 and cand_n > base_max * 100)


def auto_added(ed, prune_stale=False):
    """What earlier releases mapped on their own and this one no longer would: the entities the report expanded to
    (Z3, removed in 14.2), credentials that are not passwords (API keys, secret access keys, tokens, encoded keys,
    Word+Digits identifiers, syntax/escape garbage), extreme volume outliers (>100x investigated key entities), and
    (when prune_stale is set after a current report) auto-mapped credential seeds no longer found as expandable
    clear passwords."""
    from voyager.analyzers.incident import creds
    case = _read(Path(ed) / "case.json", {})
    found_path = Path(ed) / FOUND
    found_rows = found(ed) if found_path.is_file() else []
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
    out = []
    for s in case.get("seeds", []):
        if not isinstance(s, dict) or not s.get("value"):
            continue
        if s.get("expanded"):
            out.append((s, s["value"]))
        elif (s.get("kind") == KIND or "_cred-" in str(s.get("slug") or "")):
            sv = s["value"].strip()
            s_fields = tuple(by_val_fields.get(sv, ()))
            if (sv in by_val_non_pw
                    or not is_password(sv, fields=s_fields)
                    or _is_volume_outlier(ed, s, case)
                    or (found_clear is not None and sv not in found_clear)):
                out.append((s, tag(s["value"])))
    return out


def credential_values(ed):
    """The values mapped as credentials."""
    case = _read(Path(ed) / "case.json", {})
    return [s["value"] for s in case.get("seeds", []) if isinstance(s, dict) and s.get("kind") == KIND
            and s.get("value")]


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
    parts = []
    for f in sorted(forms, key=len, reverse=True):
        left = r"(?<![A-Za-z0-9_])" if f and f[0].isalnum() else ""
        right = r"(?![A-Za-z0-9_])" if f and f[-1].isalnum() else ""
        parts.append(f"{left}{re.escape(f)}{right}")
    rx = re.compile("|".join(parts), re.I)
    return lambda text: rx.sub(lambda m: forms[m.group(0).lower()], text) if text else text


def mask_data(obj, mask):
    """Every string of a JSON-like structure (keys too) through mask."""
    if isinstance(obj, str):
        return mask(obj)
    if isinstance(obj, list):
        return [mask_data(x, mask) for x in obj]
    if isinstance(obj, tuple):
        return tuple(mask_data(x, mask) for x in obj)
    if isinstance(obj, dict):
        return {mask_data(k, mask): mask_data(v, mask) for k, v in obj.items()}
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
    dirs, detach_groups = [], set()
    for s, _ in gone:
        if s.get("group"):
            gid = s["group"]
            g = ed / "groups" / gid
            peers = [o for o in stay if o.get("group") == gid]
            if not peers or not any(o.get("done") for o in peers):
                if peers:
                    detach_groups.add(gid)
                if g not in dirs:
                    dirs.append(g)
        else:
            dirs.append(ed / "seeds" / s.get("slug", "-"))
    from voyager import mapper_store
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
    case["seeds"] = stay
    used = {s.get("group") for s in stay if isinstance(s, dict) and s.get("group")}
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
    incomplete entities and pending clear passwords together (with URL-encoding variants) and rewrite the report
    until nothing new is pending. Returns 0, the failed step's exit code, or 1 when a credential search mapped
    none of its values (it would loop)."""
    run = run or (lambda argv: subprocess.call(argv))
    pruned = prune(ed)
    if pruned:
        print(f"Removed {len(pruned)} stale auto-mapped seed(s) no longer found in clear; rewriting report.",
              flush=True)
        rc = run([sys.executable if a == "{python}" else a for a in report])
        if rc:
            return rc
    rounds = 0
    tried_inc = False
    while True:
        inc = [] if tried_inc else incomplete(ed)
        todo = pending_all(ed)
        if not inc and not todo:
            print(f"No incomplete entities or passwords in clear left to search ({rounds} round(s)).", flush=True)
            return 0
        rounds += 1
        flags = []
        bits = []
        if inc:
            tried_inc = True
            flags.append("--incomplete")
            bits.append(f"{len(inc)} incomplete value(s)")
        if todo:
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
