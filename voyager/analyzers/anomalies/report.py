"""The anomalies analyzer's outputs (E7, E8): the HTML report, the workbook and the facts for the shared graph.

Every finding and every matched event goes into each of them (N): the report pages its event lists, it never
drops one.
"""
import html
import time
from datetime import datetime, timezone
from pathlib import Path

from voyager.analyzers import facts as fx
from voyager.analyzers.anomalies import rules
from voyager.htmlsafe import write_json_for_script
from voyager.xlsx import write_xlsx

TEMPLATE = Path(__file__).resolve().parents[3] / "templates" / "reports" / "anomalies_report_template.html"
FINDING_COLS = ["Finding", "Category", "Severity", "Title", "Source", "Value", "First (UTC)", "Last (UTC)", "Count",
                "Detail", "Criterion"]
EVENT_COLS = ["Time (UTC)", "Source", "Host", "Rules", "Findings", "Pull", "Raw event"]


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if t is not None else ""


def _finding_rows(findings):
    for f in findings:
        yield [f["id"], rules.CATS.get(f["cat"], f["cat"]), f["sev"], f["title"], f["source"], f.get("value", ""),
               utc(f["t0"]), utc(f["t1"]), f["count"], f.get("detail", ""), f["criterion"]]


def _event_rows(res, *, display=None):
    of = {}
    for f in res["findings"]:
        for i in f["hits"]:
            of.setdefault(i, []).append(f["id"])
    for i, h in enumerate(res["hits"]):
        yield [utc(h["t"]), f"{h['idx']} · {h['st']}", h["host"], ",".join(h["rules"]), ",".join(of.get(i, [])),
               h["run"], h["raw"] if display is None else display(h["raw"])]


def _facts(res):
    ents, rels = {}, []

    def ent(kind, eid, **attrs):
        key = f"{kind}:{eid}"
        if key not in ents:
            ents[key] = {"kind": kind, "id": key, "attributes": attrs}
        return key

    for f in res["findings"]:
        d = ent("detection", f["id"], category=f["cat"], severity=f["sev"], title=f["title"], detail=f.get("detail", ""),
                criterion=f["criterion"])
        s = ent("source", f["source"], index=f["idx"], sourcetype=f["st"])
        rels.append({"source": d, "target": s, "kind": "detected_in", "first": f["t0"], "last": f["t1"],
                     "count": int(f["count"]), "evidence": "anomalies_events.xlsx"})
        for a in f.get("addresses", []):
            rels.append({"source": d, "target": ent("ip", a), "kind": "involves", "first": f["t0"], "last": f["t1"],
                         "count": int(f["count"]), "evidence": "anomalies_events.xlsx"})
    return sorted(ents.values(), key=lambda e: e["id"]), rels


def _report(fh, res, title):
    head, tail = TEMPLATE.read_text(encoding="utf-8").split("__DATA__", 1)
    t = html.escape(title)
    data = {"title": title, "generated": utc(time.time()), "cats": rules.CATS, "findings": res["findings"],
            "hits": [{**h, "raw": h["raw"]} for h in res["hits"]], "notes": res["notes"],
            "period": res["period"], "series": res.get("series", {})}
    fh.write(head.replace("__TITLE__", t))
    write_json_for_script(fh, data, default=str)
    fh.write(tail.replace("__TITLE__", t))


def write_all(out_dir, res, title):
    """anomalies_report.html, anomalies_events.xlsx and anomalies_facts.json in out_dir; a summary back."""
    out = Path(out_dir)
    for i, f in enumerate(res["findings"]):
        f.setdefault("id", f"d{i + 1}")
    path = out / "anomalies_report.html"
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        _report(fh, res, title)
    tmp.replace(path)
    write_xlsx(out / "anomalies_events.xlsx", [("Findings", FINDING_COLS, _finding_rows(res["findings"])),
                                                ("Events", EVENT_COLS, _event_rows(res))])
    fx.write_facts(out, "anomalies", *_facts(res))
    by = {}
    for f in res["findings"]:
        by[f["cat"]] = by.get(f["cat"], 0) + 1
    return {"findings": len(res["findings"]), "by_cat": by, "events": len(res["hits"]), "report": str(path)}
