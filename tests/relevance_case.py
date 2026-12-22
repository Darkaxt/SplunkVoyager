"""Tests for incident relevance filtering (R1-R7), main vs auto-added seeds,
repetition collapse, stale-credential explanation, workbook Relevance parity,
and all required counter-cases. Invented fixtures only."""
from __future__ import annotations

import json
import sys
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import mapper_store  # noqa: E402
from voyager.analyzers import incident as inc  # noqa: E402
from voyager.analyzers.incident import workspace as ws_mod  # noqa: E402
from voyager.analyzers.incident.workspace.narrative import what_happened_narrative  # noqa: E402

T0 = 1_760_000_000


def _win_4624(t, host, acct, ip, ws, lid="0x10a0001"):
    return {
        "_time": str(t), "index": "sec", "sourcetype": "xmlwineventlog", "host": host,
        "_raw": (
            f"<Event><System><EventID>4624</EventID><Computer>{host}</Computer></System>"
            f"<EventData><Data Name='TargetUserName'>{acct}</Data>"
            f"<Data Name='TargetDomainName'>CORP</Data>"
            f"<Data Name='TargetLogonId'>{lid}</Data>"
            f"<Data Name='LogonType'>3</Data>"
            f"<Data Name='IpAddress'>{ip}</Data>"
            f"<Data Name='WorkstationName'>{ws}</Data>"
            f"<Data Name='AuthenticationPackageName'>Kerberos</Data>"
            f"</EventData></Event>"
        ),
    }


def _win_4625(t, host, acct, ip, ws, substatus="0xc0000234"):
    return {
        "_time": str(t), "index": "sec", "sourcetype": "xmlwineventlog", "host": host,
        "_raw": (
            f"<Event><System><EventID>4625</EventID><Computer>{host}</Computer></System>"
            f"<EventData><Data Name='TargetUserName'>{acct}</Data>"
            f"<Data Name='TargetDomainName'>CORP</Data>"
            f"<Data Name='LogonType'>3</Data>"
            f"<Data Name='Status'>0xc000006d</Data>"
            f"<Data Name='SubStatus'>{substatus}</Data>"
            f"<Data Name='IpAddress'>{ip}</Data>"
            f"<Data Name='WorkstationName'>{ws}</Data>"
            f"<Data Name='AuthenticationPackageName'>NTLM</Data>"
            f"</EventData></Event>"
        ),
    }


def _win_4771(t, host, acct, ip, status="0x12"):
    return {
        "_time": str(t), "index": "sec", "sourcetype": "xmlwineventlog", "host": host,
        "_raw": (
            f"<Event><System><EventID>4771</EventID><Computer>{host}</Computer></System>"
            f"<EventData><Data Name='TargetUserName'>{acct}</Data>"
            f"<Data Name='TargetDomainName'>CORP</Data>"
            f"<Data Name='Status'>{status}</Data>"
            f"<Data Name='PreAuthType'>2</Data>"
            f"<Data Name='IpAddress'>{ip}</Data>"
            f"</EventData></Event>"
        ),
    }


def _win_4740(t, host, acct, caller_ws):
    return {
        "_time": str(t), "index": "sec", "sourcetype": "xmlwineventlog", "host": host,
        "_raw": (
            f"<Event><System><EventID>4740</EventID><Computer>{host}</Computer></System>"
            f"<EventData><Data Name='TargetUserName'>{acct}</Data>"
            f"<Data Name='TargetDomainName'>CORP</Data>"
            f"<Data Name='CallerComputerName'>{caller_ws}</Data>"
            f"</EventData></Event>"
        ),
    }


def _win_4767(t, host, acct, caller="helpdesk"):
    return {
        "_time": str(t), "index": "sec", "sourcetype": "xmlwineventlog", "host": host,
        "_raw": (
            f"<Event><System><EventID>4767</EventID><Computer>{host}</Computer></System>"
            f"<EventData><Data Name='TargetUserName'>{acct}</Data>"
            f"<Data Name='TargetDomainName'>CORP</Data>"
            f"<Data Name='SubjectUserName'>{caller}</Data>"
            f"</EventData></Event>"
        ),
    }


def _win_4648(t, host, subj, target, target_srv, lid="0x10a0001"):
    return {
        "_time": str(t), "index": "sec", "sourcetype": "xmlwineventlog", "host": host,
        "_raw": (
            f"<Event><System><EventID>4648</EventID><Computer>{host}</Computer></System>"
            f"<EventData><Data Name='SubjectUserName'>{subj}</Data>"
            f"<Data Name='SubjectDomainName'>CORP</Data>"
            f"<Data Name='SubjectLogonId'>{lid}</Data>"
            f"<Data Name='TargetUserName'>{target}</Data>"
            f"<Data Name='TargetDomainName'>CORP</Data>"
            f"<Data Name='TargetServerName'>{target_srv}</Data>"
            f"<Data Name='ProcessId'>0x410</Data>"
            f"<Data Name='ProcessName'>C:\\Tools\\sync.exe</Data>"
            f"<Data Name='IpAddress'>192.0.2.10</Data>"
            f"</EventData></Event>"
        ),
    }


def _win_4688(t, host, acct, pid, ppid, lid, cmd):
    return {
        "_time": str(t), "index": "sec", "sourcetype": "xmlwineventlog", "host": host,
        "_raw": (
            f"<Event><System><EventID>4688</EventID><Computer>{host}</Computer></System>"
            f"<EventData><Data Name='SubjectUserName'>{acct}</Data>"
            f"<Data Name='SubjectDomainName'>CORP</Data>"
            f"<Data Name='SubjectLogonId'>{lid}</Data>"
            f"<Data Name='NewProcessId'>{pid}</Data>"
            f"<Data Name='ProcessId'>{ppid}</Data>"
            f"<Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data>"
            f"<Data Name='CommandLine'>{cmd}</Data>"
            f"</EventData></Event>"
        ),
    }


def _ids_alert(t, host, s_ip, d_ip, sig):
    return {
        "_time": str(t), "index": "web", "sourcetype": "corp:ids", "host": host,
        "_raw": json.dumps({
            "event_type": "alert", "src_ip": s_ip, "dest_ip": d_ip, "host": host,
            "http": {"hostname": host, "url": "/app/item", "http_method": "GET"},
            "alert": {"signature": sig, "signature_id": 910001, "category": "Attempted Information Leak", "severity": 1},
        }),
    }


def _ingest_raw(ed, run_rel, idx, st, rows, case, t0=T0 - 3600, t1=T0 + 86400 * 4):
    folder = ed / run_rel
    folder.mkdir(parents=True, exist_ok=True)
    meta = {"index": idx, "sourcetype": st}
    (folder / "node.json").write_text(json.dumps(meta), encoding="utf-8")
    (folder / "manifest.json").write_text(json.dumps({"app": "search"}), encoding="utf-8")
    sink = mapper_store.RawSink(ed, folder, meta, case=case)
    try:
        w = {"n": 1, "earliest": t0, "latest": t1}
        sink.begin(w)
        sink.on_rows(rows)
        sink.commit(w, len(rows))
    finally:
        sink.close()


def _ingest_stage1(ed, seed_slug, rows_by_src, t0=T0 - 3600, t1=T0 + 86400 * 4):
    counts = Counter()
    for r in rows_by_src:
        counts[(r["index"], r["sourcetype"], int(float(r["_time"]) // 3600 * 3600))] += 1
    folder = ed / "seeds" / seed_slug / "stage1"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "manifest.json").write_text(json.dumps({"app": "search"}), encoding="utf-8")
    s1_rows = [{"_time": str(hr), "index": idx, "sourcetype": st, "count": str(cnt)}
               for (idx, st, hr), cnt in sorted(counts.items())]
    sink = mapper_store.Stage1Sink(ed, folder)
    try:
        w = {"n": 1, "earliest": t0, "latest": t1}
        sink.begin(w)
        sink.on_rows(s1_rows)
        sink.commit(w, len(s1_rows))
    finally:
        sink.close()


def _run_pipeline(ed, title="Relevance Test"):
    res, model, wins, _ = inc.prepare(ed)
    ep = inc.episodes_of(res, model)
    snap = ws_mod.snapshot(res, model, title=title, ed=ed)
    res["behaviour"] = snap.get("behaviour")
    res["what_happened"] = what_happened_narrative(res, model, snap, ep)
    md = inc.markdown(title, res, model)
    return res, model, wins, ep, snap, md


def _read_findings_sheet(xlsx_path: Path):
    """Read Findings sheet header and rows from incident_events.xlsx."""
    ns = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(xlsx_path) as z:
        wb = ET.fromstring(z.read("xl/workbook.xml"))
        sheets = wb.findall(".//s:sheet", ns)
        idx = next(i for i, sh in enumerate(sheets, 1) if sh.attrib.get("name") == "Findings")
        root = ET.fromstring(z.read(f"xl/worksheets/sheet{idx}.xml"))
        sst = []
        if "xl/sharedStrings.xml" in z.namelist():
            sroot = ET.fromstring(z.read("xl/sharedStrings.xml"))
            for si in sroot.findall("s:si", ns):
                sst.append("".join(t.text or "" for t in si.findall(".//s:t", ns)))
        rows = []
        for row in root.findall(".//s:sheetData/s:row", ns):
            vals = []
            for c in row.findall("s:c", ns):
                t = c.attrib.get("t")
                if t == "inlineStr":
                    vals.append("".join(x.text or "" for x in c.findall(".//s:t", ns)))
                elif t == "s":
                    v = c.find("s:v", ns)
                    vals.append(sst[int(v.text)] if v is not None and v.text else "")
                else:
                    v = c.find("s:v", ns)
                    vals.append(v.text if v is not None and v.text is not None else "")
            rows.append(vals)
        return rows[0], rows[1:]
