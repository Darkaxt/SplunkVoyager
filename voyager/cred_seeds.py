"""Y1-Y2 (Release 13.3): passwords the report finds in clear searched again as mapped values.

Each value the report's Credentials found lists as in clear, MIN_LEN characters or more, not yet mapped and not
unmapped by the user, is searched as a mapped value of the kind credential; the graph and report are written again,
and new values found that way are searched in turn. Such a value is named by its tag and shape (label()) everywhere
but the report's Credentials found table.

    python -m voyager.cred_seeds ENTITIES_DIR --seeds JSON --build JSON --report JSON

The three JSON arguments are the argv of the seeds search (without values: it reads them from the investigation's
files with --credentials), the graph build and the report; none of them holds a value."""
import argparse
import hashlib
import html
import json
import re
import subprocess
import sys
from pathlib import Path

MIN_LEN = 6
FOUND = "credentials_found.json"            # written by the report: ref, value, verdict, shape of each row
UNMAPPED = "credentials_unmapped.json"      # in the investigation folder: tags the user unmapped (kept on "delete all")
KIND = "credential"
EXPAND = "expand.json"                      # Z3, written by the report: value, typ, item, source, why of each row


def tag(value):
    return "cred-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def label(value):
    from voyager.analyzers.incident import creds
    return f"{tag(value)} · {creds.shape(value)}"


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


def found(ed):
    """The report's rows (ref, value, verdict, shape), [] before the first report."""
    rows = _read(Path(ed) / FOUND, [])
    return rows if isinstance(rows, list) else []


def pending(ed):
    """The values to search: in clear, MIN_LEN or more, not mapped, not unmapped; in the report's order."""
    from voyager.analyzers.incident import creds
    case = _read(Path(ed) / "case.json", {})
    have = {s.get("value") for s in case.get("seeds", []) if isinstance(s, dict)}
    gone = unmapped(ed)
    out = []
    for r in found(ed):
        v = (r.get("value") or "").strip()            # as the search maps it
        if r.get("verdict") == creds.CLEAR and len(v) >= MIN_LEN and v not in have and tag(v) not in gone \
                and v not in out:
            out.append(v)
    return out


def expansions(ed):
    """Z3: the report's expansion rows not mapped yet and not unmapped by the user, in the report's order."""
    rows = _read(Path(ed) / EXPAND, [])
    case = _read(Path(ed) / "case.json", {})
    have = {str(s.get("value", "")).lower() for s in case.get("seeds", []) if isinstance(s, dict)}
    for g in (case.get("groups") or {}).values():
        have |= {str(v).lower() for v in g.get("values") or []}
    gone = unmapped(ed)
    out, seen = [], set()
    for r in rows if isinstance(rows, list) else []:
        v = str(r.get("value") or "").strip() if isinstance(r, dict) else ""
        if v and v.lower() not in have and v.lower() not in seen and tag(v) not in gone:
            seen.add(v.lower())
            out.append(dict(r, value=v))
    return out


def pending_all(ed):
    """The values the next search maps: the passwords in clear (pending), then the expansions (Z3)."""
    out = pending(ed)
    return out + [r["value"] for r in expansions(ed) if r["value"] not in out]


def credential_values(ed):
    """The values mapped as credentials."""
    case = _read(Path(ed) / "case.json", {})
    return [s["value"] for s in case.get("seeds", []) if isinstance(s, dict) and s.get("kind") == KIND
            and s.get("value")]


def masker(values):
    """text -> text with every searched form of each value (as given, encoded, decoded...) replaced by its label."""
    if not values:
        return lambda text: text
    from voyager import pivot_graph
    forms = {}
    for v in values:
        for _, f in pivot_graph.variants(v):
            # as searched, and as an HTML page or a Markdown table cell writes it
            for g in (f, html.escape(f), html.escape(f, quote=False), f.replace("\\", "\\\\"), f.replace("|", "\\|")):
                forms.setdefault(g.lower(), label(v))
    rx = re.compile("|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True)), re.I)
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


def loop(ed, seeds, build, report, run=None):
    """Search what is pending, write the graph and report again, until nothing new is pending. Returns 0, the
    failed step's exit code, or 1 when a search mapped none of its values (it would loop)."""
    run = run or (lambda argv: subprocess.call(argv))
    rounds = 0
    while True:
        todo = pending_all(ed)
        if not todo:
            print(f"No password in clear or entity to expand left to search ({rounds} round(s)).", flush=True)
            return 0
        rounds += 1
        creds = set(pending(ed))
        print(f"Round {rounds}: searching {len(todo)} value(s) found by the report: "
              + ", ".join(label(v) if v in creds else v for v in todo), flush=True)
        for i, argv in enumerate((list(seeds) + ["--credentials"], build, report)):
            rc = run([sys.executable if a == "{python}" else a for a in argv])     # as the job runner does
            if rc:
                return rc
            if i == 0 and set(todo) & set(pending_all(ed)):
                print("The search did not map the values it was given; stopping.", flush=True)
                return 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("entities")
    ap.add_argument("--seeds", required=True)
    ap.add_argument("--build", required=True)
    ap.add_argument("--report", required=True)
    a = ap.parse_args(argv)
    sys.exit(loop(a.entities, json.loads(a.seeds), json.loads(a.build), json.loads(a.report)))


if __name__ == "__main__":
    main()
