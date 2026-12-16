"""A network run's findings on disk (H3): one JSON record per line per list in network/<run>/findings/, and a small
summary.json written last, which marks the lists complete. Pages are read by streaming, so a list of millions of
values never sits in memory. What the global blocklist hides is decided when reading, so editing the blocklist
applies to every run at once and no findings file is rewritten.

Each write uses new file names (<list>.<generation>.jsonl) that summary.json names, and replaces only summary.json:
a reader still streaming the previous lists keeps them (Windows refuses to replace or delete an open file), and the
older files are removed when nothing holds them (or at the next write). A summary without "files" (Stage 7
development layout) means <list>.jsonl.

Release 4 wrote one findings.json (H5): it is still read (whole, in the findings worker process) and convert()
turns it into the folder layout, keeping the old file as findings.json.bak."""
import json
import os
import re
import time
from pathlib import Path

from voyager import common

VERSION = 1
LISTS = ("sources", "callbacks", "targets", "credentials")      # credentials: masked only, never a secret
WHICH = ("sources", "callbacks", "hidden-sources", "hidden-callbacks")
LEGACY, FOLDER, SUMMARY = "findings.json", "findings", "summary.json"
_OWNED = re.compile(r"(?:" + "|".join(LISTS) + r")(?:\.\d+)?\.jsonl|summary\.json(?:\.\d+)?\.tmp")


def owns(name):
    return name == SUMMARY or bool(_OWNED.fullmatch(name))


_replace = common.replace_retry            # summary.json may be open for a moment in a reader


def list_path(fdir, s, k):
    """The file holding list k of the findings whose summary is s."""
    return Path(fdir) / ((s.get("files") or {}).get(k) or f"{k}.jsonl")


def write(fdir, res):
    """Write res ({list: [records]}, "categories") as the folder layout: new list files first, then summary.json
    naming them, then the older files are removed where nothing holds them open."""
    fdir = Path(fdir)
    fdir.mkdir(parents=True, exist_ok=True)
    summary = fdir / SUMMARY
    gen = time.time_ns()
    while any((fdir / f"{k}.{gen}.jsonl").exists() for k in LISTS):
        gen += 1
    counts, files = {}, {}
    for k in LISTS:
        if k not in res:
            continue
        files[k] = f"{k}.{gen}.jsonl"
        n = 0
        with open(fdir / files[k], "w", encoding="utf-8", newline="\n") as fh:
            for rec in res[k] or []:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n += 1
        counts[k] = n
    sites = list(dict.fromkeys(c.get("site") for c in res.get("credentials") or []))
    tmp = Path(str(summary) + f".{gen}.tmp")
    tmp.write_text(json.dumps({"version": VERSION, "categories": res.get("categories"), "counts": counts,
                               "credential_sites": sites, "files": files}, ensure_ascii=False), encoding="utf-8")
    _replace(tmp, summary)
    keep = set(files.values())
    for p in fdir.iterdir():
        if p.name != SUMMARY and p.name not in keep and owns(p.name):
            try:
                p.unlink()
            except OSError:
                pass                         # still open in a reader: removed at the next write


def location(nd):
    """("dir", findings folder) when its summary exists, else ("legacy", findings.json), else None."""
    nd = Path(nd)
    if (nd / FOLDER / SUMMARY).is_file():
        return "dir", nd / FOLDER
    if (nd / LEGACY).is_file():
        return "legacy", nd / LEGACY
    return None


def summary(fdir):
    s = json.loads((Path(fdir) / SUMMARY).read_text(encoding="utf-8"))
    common.check_version(s, "These findings")
    return s


def _records(path):
    try:
        fh = open(path, encoding="utf-8")
    except FileNotFoundError:
        return
    with fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def _legacy(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh) or {}


def _split_stream(recs, bl, hidden):
    """The kept (hidden=False) or hidden records, in order; hidden ones carry the rule as 'rule'."""
    for it in recs:
        r = bl.match(it.get("value"))
        if hidden and r:
            yield {**it, "rule": r}
        elif not hidden and not r:
            yield it


def _list_source(nd, which):
    kind, where = location(nd) or (None, None)
    name = which.split("-", 1)[1] if which.startswith("hidden-") else which
    if kind == "dir":
        return _records(list_path(where, summary(where), name))
    if kind == "legacy":
        return iter(_legacy(where).get(name) or [])
    return iter(())


def page(nd, bl, which, offset, limit):
    """Rows [offset, offset + limit) of a list as the blocklist leaves it now, and the list's total."""
    if which not in WHICH:
        raise ValueError("unknown list")
    offset, limit = max(0, int(offset)), max(0, int(limit))
    rows, total = [], 0
    for it in _split_stream(_list_source(nd, which), bl, which.startswith("hidden-")):
        if offset <= total < offset + limit:
            rows.append(it)
        total += 1
    return {"rows": rows, "total": total, "offset": offset}


def overview(nd, bl, n):
    """What the investigation page shows: the first n rows of each list (kept and hidden) and every total."""
    loc = location(nd)
    if loc is None:
        return None
    kind, where = loc
    out = {}
    if kind == "dir":
        s = summary(where)
        out["categories"] = s.get("categories")
        for k in ("sources", "callbacks"):
            kept, hid = [], []
            kt = ht = 0
            for it in _records(list_path(where, s, k)):
                r = bl.match(it.get("value"))
                if r:
                    if ht < n:
                        hid.append({**it, "rule": r})
                    ht += 1
                else:
                    if kt < n:
                        kept.append(it)
                    kt += 1
            out[k], out[f"{k}_total"] = kept, kt
            out.setdefault("hidden", {})[k] = hid
            out.setdefault("hidden_total", {})[k] = ht
        out["credentials_total"] = (s.get("counts") or {}).get("credentials", 0)
        out["credential_sites"] = (s.get("credential_sites") or [])[:6]
    else:
        from voyager import blocklist
        f = blocklist.filter_findings(_legacy(where), bl) or {}
        hid, creds = f.get("hidden") or {}, f.get("credentials") or []
        out["categories"] = f.get("categories")
        for k in ("sources", "callbacks"):
            out[k], out[f"{k}_total"] = (f.get(k) or [])[:n], len(f.get(k) or [])
            out.setdefault("hidden", {})[k] = (hid.get(k) or [])[:n]
            out.setdefault("hidden_total", {})[k] = len(hid.get(k) or [])
        out["credentials_total"] = len(creds)
        out["credential_sites"] = list(dict.fromkeys(c.get("site") for c in creds))[:6]
    out = {k: out[k] for k in ("categories", "sources", "sources_total", "callbacks", "callbacks_total", "hidden",
                               "hidden_total", "credentials_total", "credential_sites")}
    out["layout"] = kind
    return out


def read_all(nd):
    """The whole findings as one dict (Release 4's shape). For tests and small tools only: it loads every list."""
    loc = location(nd)
    if loc is None:
        return None
    kind, where = loc
    if kind == "legacy":
        return _legacy(where)
    s = summary(where)
    out = {k: list(_records(list_path(where, s, k))) for k in LISTS if k in (s.get("counts") or {})}
    out["categories"] = s.get("categories")
    return out


def convert(nd):
    """A Release 4 findings.json into the folder layout (H5); the old file stays as findings.json.bak."""
    nd = Path(nd)
    old = nd / LEGACY
    write(nd / FOLDER, _legacy(old))
    os.replace(old, nd / (LEGACY + ".bak"))
    return summary(nd / FOLDER)["counts"]
