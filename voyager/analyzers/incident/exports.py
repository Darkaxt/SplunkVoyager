"""The incident workbook (every finding, event, window value, logon, entity and claim) and incident_facts.json."""
import os
from pathlib import Path

from voyager.analyzers.incident.collect import _make_plog
from voyager.analyzers.incident.evidence import _event_text, mask


def _write(path, text):
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")         # concurrent writers never share it
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


def _write_iter(path, chunks):
    """Stream text chunks to `path` atomically (same encoding/newline as _write); returns total UTF-8 bytes written."""
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    total = 0
    with tmp.open("w", encoding="utf-8", newline="\n") as fh:
        for chunk in chunks:
            if chunk:
                fh.write(chunk)
                total += len(chunk.encode("utf-8"))
    tmp.replace(path)
    return total


WINDOW_COLS = ["Ref", "What", "Source", "Window from (UTC)", "Window to (UTC)", "Type", "Value", "Events in window",
               "Events outside", "Active hours outside", "First seen (UTC)", "First seen in window", "Driver"]


def _window_rows(res, wins):
    from voyager.analyzers.anomalies.report import utc
    for w in wins:
        f = w["f"]
        c = (res.get("windows") or {}).get(f["id"])
        for v in (c or {}).get("values") or []:
            yield [str(w["n"]), f["title"], f["source"], utc(f["t0"]), utc(f["t1"]), v["typ"], mask(v["value"]),
                   v["inn"], v["out"], v["out_hours"], utc(v["first"]), "yes" if v["new"] else "no",
                   "yes" if v["driver"] else "no"]


def _entity_rows(ed, cmask):
    """Spec R13: every entity the entity mapper pulled (mapper.db, the one store), summed over its pulls, the busiest
    first, with the sources it was seen in; values masked (cmask: a mapped password shows as its label)."""
    import sqlite3
    from voyager.analyzers.anomalies.report import utc
    from voyager.analyzers.incident import window
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        try:
            src = window._sources(con, ed)
            cur = con.execute("SELECT typ, min(val), sum(n), min(tmin), max(tmax), group_concat(DISTINCT run) FROM ent "
                              "GROUP BY typ, low ORDER BY sum(n) DESC, typ, low")
        except sqlite3.Error:
            return
        for typ, val, n, t0, t1, runs in cur:
            names = {(src.get(r) or ("", ""))[1] or (src.get(r) or ("", ""))[0] or r for r in (runs or "").split(",")}
            yield [typ, cmask(mask(str(val or ""))), int(n or 0), utc(t0), utc(t1), " | ".join(sorted(names))]
    finally:
        con.close()


ENTITY_COLS = ["type", "value", "events", "first_utc", "last_utc", "sources"]


def write_workbook(path, res, wins, ed, cmask=None, log=None, snap=None, logon_revision=None, *,
                   command_db=None, command_hide=None):
    """J2: one workbook: every finding, every matched event, every value of every anomalous window, every
    authentication event (streamed from the auth analyzer's store of the entities folder ed); O2: every entity the
    entity mapper pulled (spec R13) and every network run's findings; E(h): with the saved snapshot `snap`, every
    claim and the evidence that bears on it (the same W#/G# ids as the report)."""
    from voyager.analyzers.auth import store
    from voyager.analyzers.anomalies import report as an_report
    from voyager.analyzers.auth import report as auth_report
    from voyager.xlsx import write_xlsx
    from voyager.analyzers.incident import network
    plog = _make_plog(log)
    every = res.get("all_findings") or res["findings"]     # what the report leaves out is listed here
    sheets = [
        ("Findings", [*an_report.FINDING_COLS, "Relevance"], (
            [*row, f.get("relevance") or "no value selected"]
            for f, row in zip(every, an_report._finding_rows(every)))),
        ("Events", an_report.EVENT_COLS[:-1] + ["Masked event"], an_report._event_rows({**res, "findings": every}, display=_event_text)),
        ("Anomalous windows", WINDOW_COLS, _window_rows(res, wins)),
        # every authentication event with its raw text, masked (spec R4)
        ("Logon events", auth_report.EVENT_COLS + ["raw"],
         (auth_report.event_row(e) + [_event_text(e.get("raw"))]
          for e in store.events(ed, intern=False))),
        # O2: the entities the mapper pulled (spec R13) and the network runs
        ("Entities", ENTITY_COLS, _entity_rows(ed, cmask or (lambda s: s))),
        ("Network findings", network.FINDING_COLS, network.finding_rows(ed.parent)),
    ]
    if snap and snap.get("claims"):
        from voyager.analyzers.incident import claims as cl
        sheets.append(("Claims", cl.XREF_COLS, cl.xref(
            snap["claims"], snap.get("witnesses"), snap.get("gaps"), snap.get("contradictions"),
        )))
    cmd_ev = (snap.get("command_evidence") if isinstance(snap, dict) else None) or (res.get("command_evidence") if isinstance(res, dict) else None)
    if cmd_ev and cmd_ev.get("groups"):
        from voyager.analyzers.incident import command_evidence as ce
        def protect(text):
            value = mask(text)
            if cmask:
                value = cmask(value)
            return command_hide(value) if command_hide else value

        sheets.append(("Command evidence", ce.WORKBOOK_COLS, ce.workbook_rows(cmd_ev, command_db, protect)))
    from .workbook_cache import InvalidPart, LogonParts
    parts = LogonParts(ed, logon_revision, auth_report.EVENT_COLS + ['raw'], plog) if logon_revision else None
    try:
        write_xlsx(path, [(name, cols, plog.wrap_rows(name, gen)) for name, cols, gen in sheets], parts=parts)
    except InvalidPart:  # a damaged prior workbook is not evidence; regenerate from the store
        return write_workbook(path, res, wins, ed, cmask, log, snap, command_db=command_db, command_hide=command_hide)
    return parts.result if parts else None


def write_facts(out, res, lg_facts):
    """J2: both analyzers' facts in one incident_facts.json, their evidence the incident workbook. `lg_facts`: the
    logon events' facts (auth.facts_of)."""
    from voyager.analyzers import facts as fx
    from voyager.analyzers.anomalies import report as an_report
    ents, rels = {}, []
    for es, rs in (an_report._facts(res), lg_facts, *res.get("module_facts", ())):   # 4i: the modules' facts
        for e in es:
            ents.setdefault((e["kind"], e["id"]), e)
        rels += [dict(r, evidence="incident_events.xlsx") for r in rs]
    fx.write_facts(out, "incident", sorted(ents.values(), key=lambda e: (e["kind"], e["id"])), rels,
                   coverage=res.get("coverage"))
