"""Pure-Python Windows execution & logon session correlator:
- Streams Windows events from an investigation's mapper.db (anom_hit, kind_ex/sample_ev) and episodes
- Joins 4624/4648/4672 logons (TargetLogonId) -> 4688/Sysmon-1 process creations (SubjectLogonId)
  -> AppLocker script/binary records (TargetProcessId hex<->int match or TargetLogonId)
- Runs the PowerShell payload analyzer (when present) on 4688 CommandLine and 4104/4103 ScriptBlockText
- Groups recurring commands by normalized template ("forest to trees") so rare, decoded, or
  post-remote-logon payloads surface above routine scheduled chatter.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
from collections import Counter
from pathlib import Path

from voyager import families

SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}

LOGON_TYPES = {
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}

APPLOCKER_VERDICT = {
    "8002": "allowed",
    "8003": "would_block",
    "8004": "blocked",
    "8005": "allowed",
    "8006": "would_block",
    "8007": "blocked",
}

_WIN_HINTS = (
    "eventid", "eventcode", "event_id", "newprocessname", "commandline", "processcommandline",
    "scriptblocktext", "hostapplication", "fullfilepath", "policyname", "subjectlogonid",
    "targetlogonid", "taskname", "powershell", "pwsh", "4624", "4625", "4648", "4672",
    "4688", "4104", "4103", "8002", "8003", "8004", "8005", "8006", "8007",
)

_SCRIPT_EXTS = (".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".bat", ".cmd", ".wsf")
_PS_BINARIES = {"powershell", "powershell.exe", "pwsh", "pwsh.exe", "powershell_ise", "powershell_ise.exe"}
_GUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_HEX_RE = re.compile(r"\b0x[0-9a-f]{2,}\b|\b[0-9a-f]{16,}\b", re.I)
_NUM_RE = re.compile(r"\b\d{3,}\b")
_WS_RE = re.compile(r"\s+")
_TRIVIAL_LOGON_IDS = {"", "0x0", "0", "0x3e7", "0x3e4", "0x3e5"}


def _short_proc(path: str) -> str:
    s = str(path or "").strip().strip("\"'")
    if not s:
        return ""
    return s.replace("\\", "/").rsplit("/", 1)[-1]


def _norm_host(host: str) -> str:
    return str(host or "").strip().lower().rstrip(".")


def _norm_logon_id(lid: str) -> str:
    s = str(lid or "").strip().lower()
    if not s:
        return ""
    try:
        n = int(s, 16) if s.startswith("0x") else int(s, 16 if any(c in "abcdef" for c in s) else 10)
        return hex(n)
    except ValueError:
        return s


def _norm_pid(pid: str) -> str:
    s = str(pid or "").strip().lower()
    if not s:
        return ""
    try:
        n = int(s, 16) if s.startswith("0x") else int(s, 10)
        return str(n) if n > 0 else ""
    except ValueError:
        return ""


def _fallback_template(cmd: str) -> tuple[str, str]:
    s = _WS_RE.sub(" ", str(cmd or "").strip())
    t = _GUID_RE.sub("<guid>", s)
    t = _HEX_RE.sub("<hex>", t)
    t = _NUM_RE.sub("<num>", t)
    h = hashlib.sha1(t.lower().encode("utf-8", "replace")).hexdigest()[:12]
    return t, h


def _load_ps_analyzer(ps_analyzer):
    if ps_analyzer is False:
        return None
    if ps_analyzer is not None:
        return ps_analyzer
    try:
        from voyager.analyzers.anomalies import powershell as _ps
        if hasattr(_ps, "analyze"):
            return _ps
    except Exception:
        pass
    return None


def _iter_mapper_windows_events(ed, errors=None):
    """Stream (source_label, t, host, raw, ep_id) from mapper.db without silent scan caps."""
    from voyager import mapper_store
    p = mapper_store.path(ed)
    if not p.is_file():
        return
    con = None
    try:
        con = sqlite3.connect(f"file:{Path(p).as_posix()}?mode=ro", uri=True)
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        seen = set()

        if "anom_hit" in have:
            cur = con.execute("SELECT idx, st, min(t), host, raw FROM anom_hit GROUP BY h ORDER BY 3")
            for idx, st, t, host, raw in cur:
                if not raw:
                    continue
                low = raw.lower()
                if not any(h in low for h in _WIN_HINTS):
                    continue
                dg = hashlib.sha1(raw.encode("utf-8", "replace")).digest()
                if dg in seen:
                    continue
                seen.add(dg)
                src = " · ".join(x for x in (idx, st) if x) or "windows"
                yield src, t, host or "", raw, ""

        if {"sample_ev", "kind_ex"}.issubset(have):
            q = "SELECT DISTINCT k.run, e.t, e.raw FROM kind_ex k JOIN sample_ev e ON e.id = k.ev ORDER BY e.t"
            for _run, t, raw in con.execute(q):
                if not raw:
                    continue
                low = raw.lower()
                if not any(h in low for h in _WIN_HINTS):
                    continue
                dg = hashlib.sha1(raw.encode("utf-8", "replace")).digest()
                if dg in seen:
                    continue
                seen.add(dg)
                yield "windows", t, "", raw, ""
    except sqlite3.Error as exc:
        if errors is not None:
            errors.append(f"mapper.db read failed ({type(exc).__name__})")
    finally:
        if con is not None:
            con.close()


def _iter_episode_windows_events(out_eps):
    for ep in (out_eps or ()):
        ep_id = str(ep.get("id") or "")
        src = str(ep.get("source") or "windows")
        ep_host = (ep.get("hosts") or [""])[0]
        for ev in (ep.get("events") or ()):
            raw = ev[2] if len(ev) > 2 else ""
            if not raw:
                continue
            low = str(raw).lower()
            if not any(h in low for h in _WIN_HINTS):
                continue
            t = ev[0] if len(ev) > 0 else ep.get("t")
            h = ev[1] if len(ev) > 1 and ev[1] else ep_host
            yield src, t, str(h or ""), str(raw), ep_id
        for k in (ep.get("kinds") if isinstance(ep.get("kinds"), list) else ()):
            raw = k.get("raw") or ""
            if not raw:
                continue
            low = str(raw).lower()
            if not any(h in low for h in _WIN_HINTS):
                continue
            yield src, k.get("t") or ep.get("t"), str(ep_host or ""), str(raw), ep_id


def _is_remote_ip(ip: str) -> bool:
    s = str(ip or "").strip()
    return bool(s) and s not in ("-", "127.0.0.1", "::1", "0.0.0.0", "LOCAL")


def match_windows_logs(ed=None, out_eps=None, *, raw_events=None, ps_analyzer=None) -> dict:
    """Correlate Windows logons, process creations, PowerShell payloads, and AppLocker events.

    `raw_events` (optional iterable of `(source, t, host, raw, ep_id)`) lets unit tests invoke
    correlation directly without a mapper.db on disk.
    """
    from voyager.analyzers.incident import coverage
    ps_mod = _load_ps_analyzer(ps_analyzer)
    seen_raw = set()
    parsed_records = []
    read_errors = []
    cov_counts = {"eligible": 0, "scanned": 0, "skipped": 0, "failed": 0}

    def _consume(stream):
        for src, t, host, raw, ep_id in stream:
            if not raw:
                continue
            key = (hashlib.sha1(raw.encode("utf-8", "replace")).digest(), ep_id)
            if key in seen_raw:
                continue
            seen_raw.add(key)
            cov_counts["eligible"] += 1
            try:
                fam, got = families.read({"_raw": raw})
            except Exception as exc:
                cov_counts["failed"] += 1
                if not read_errors:
                    read_errors.append(f"Windows event parse failed ({type(exc).__name__})")
                continue
            cov_counts["scanned"] += 1
            if fam is None or fam.name != "windows" or not got:
                continue
            parsed_records.append((src, t, host, raw, ep_id, got))

    if raw_events is not None:
        _consume(raw_events)
    else:
        if out_eps:
            _consume(_iter_episode_windows_events(out_eps))
        if ed is not None:
            _consume(_iter_mapper_windows_events(ed, errors=read_errors))
    cov_counts["failed"] += sum(1 for e in read_errors if "mapper.db" in e)

    # Pass 1: Index logons (4624/4648/4672) and AppLocker events by (host, logon_id) & (host, pid)
    logons: dict[tuple[str, str], dict] = {}
    applocker_by_pid: dict[tuple[str, str], list[dict]] = {}
    applocker_by_lid: dict[tuple[str, str], list[dict]] = {}
    applocker_events: list[dict] = []

    for src, t, ev_host, _raw, ep_id, got in parsed_records:
        eid = str(got.get("event_id") or "")
        host = _norm_host(got.get("computer") or ev_host)
        if eid in ("4624", "4648", "4672"):
            lid = _norm_logon_id(got.get("target_logon_id") or got.get("subject_logon_id") or "")
            if not host or lid in _TRIVIAL_LOGON_IDS:
                continue
            acct = str(got.get("target_account") or got.get("subject_account") or "").strip()
            dom = str(got.get("target_domain") or got.get("subject_domain") or "").strip()
            full_acct = f"{dom}\\{acct}" if (dom and acct and "\\" not in acct) else acct
            rec = logons.get((host, lid))
            if rec is None:
                rec = {
                    "host": host, "logon_id": lid, "account": full_acct or acct,
                    "account_short": acct, "logon_type": "", "src_ip": "",
                    "workstation": "", "auth_package": "", "elevated": False,
                    "t_logon": t, "sources": set(), "episodes": set(),
                }
                logons[(host, lid)] = rec
            if src:
                rec["sources"].add(src)
            if ep_id:
                rec["episodes"].add(ep_id)
            if eid == "4672":
                rec["elevated"] = True
            if eid in ("4624", "4648"):
                if full_acct and (not rec["account"] or eid == "4624"):
                    rec["account"] = full_acct
                    rec["account_short"] = acct
                if got.get("logon_type") and not rec["logon_type"]:
                    rec["logon_type"] = str(got["logon_type"])
                if got.get("src_ip") and _is_remote_ip(got["src_ip"]) and not rec["src_ip"]:
                    rec["src_ip"] = str(got["src_ip"])
                if got.get("workstation") and not rec["workstation"]:
                    rec["workstation"] = str(got["workstation"])
                if got.get("auth_package") and not rec["auth_package"]:
                    rec["auth_package"] = str(got["auth_package"])
                if t is not None and (rec["t_logon"] is None or t < rec["t_logon"]):
                    rec["t_logon"] = t

        if eid in APPLOCKER_VERDICT or (got.get("policy_name") and got.get("file_path")):
            verdict = APPLOCKER_VERDICT.get(eid, "observed")
            al = {
                "event_id": eid, "host": host, "t": t, "source": src, "ep_id": ep_id,
                "policy": str(got.get("policy_name") or "").upper(),
                "rule": str(got.get("rule_name") or ""),
                "file_path": str(got.get("file_path") or ""),
                "file_hash": str(got.get("file_hash") or "").lower(),
                "verdict": verdict,
                "pid": _norm_pid(got.get("process_id") or ""),
                "logon_id": _norm_logon_id(got.get("target_logon_id") or got.get("subject_logon_id") or ""),
            }
            applocker_events.append(al)
            if host and al["pid"]:
                applocker_by_pid.setdefault((host, al["pid"]), []).append(al)
            if host and al["logon_id"] not in _TRIVIAL_LOGON_IDS:
                applocker_by_lid.setdefault((host, al["logon_id"]), []).append(al)

    # Pass 2: Process / PowerShell / ScriptBlock events -> analyze, join LogonId + AppLocker, group by template
    groups: dict[str, dict] = {}
    session_execs: dict[tuple[str, str], list[dict]] = {}
    cat_counts: Counter = Counter()
    process_events = 0
    ps_events = 0
    decoded_total = 0

    for src, t, ev_host, _raw, ep_id, got in parsed_records:
        eid = str(got.get("event_id") or "")
        host = _norm_host(got.get("computer") or ev_host)
        proc = str(got.get("process") or "")
        parent = str(got.get("parent_process") or "")
        cmd = str(got.get("command_line") or "")
        sblock = str(got.get("script_block") or "")
        proc_base = _short_proc(proc).lower()

        is_proc_ev = eid in ("4688", "1") or bool(cmd)
        is_ps_ev_id = eid in ("4104", "4103", "400", "800") or bool(sblock)
        if not is_proc_ev and not is_ps_ev_id:
            continue
        if is_proc_ev:
            process_events += 1

        # Analyze PowerShell via audited powershell.py when available
        analysis = None
        is_ps = proc_base in _PS_BINARIES or is_ps_ev_id
        if ps_mod is not None:
            try:
                if is_ps or ps_mod.is_powershell(cmd or sblock, proc):
                    analysis = ps_mod.analyze(
                        cmd, process=proc, parent_process=parent, script_block=sblock,
                    )
                    is_ps = bool(analysis.get("is_powershell")) or is_ps
            except Exception:
                analysis = None
        else:
            if not is_ps and cmd:
                cl = cmd.lower()
                is_ps = ("powershell" in cl or "pwsh" in cl)

        if not is_ps:
            continue
        ps_events += 1

        # Join originating logon session via SubjectLogonId (4688) or TargetLogonId
        lid = _norm_logon_id(got.get("subject_logon_id") or got.get("target_logon_id") or "")
        logon_ctx = logons.get((host, lid)) if (host and lid not in _TRIVIAL_LOGON_IDS) else None

        # Join AppLocker records via NewProcessId (hex->int) or same logon session within +/-5s
        npid = _norm_pid(got.get("new_process_id") or got.get("process_id") or "")
        al_hits = list(applocker_by_pid.get((host, npid), ())) if (host and npid) else []
        if not al_hits and host and lid not in _TRIVIAL_LOGON_IDS and t is not None:
            for cand in applocker_by_lid.get((host, lid), ()):
                if cand["t"] is not None and abs(float(cand["t"]) - float(t)) <= 5.0:
                    if cand["policy"] == "SCRIPT" or cand["file_path"].lower().endswith(_SCRIPT_EXTS):
                        al_hits.append(cand)

        al_blocked = any(a["verdict"] in ("blocked", "would_block") for a in al_hits)
        al_files = sorted({a["file_path"] for a in al_hits if a["file_path"]})
        al_hashes = sorted({a["file_hash"] for a in al_hits if a["file_hash"]})

        acct = str(got.get("subject_account") or got.get("target_account") or "").strip()
        dom = str(got.get("subject_domain") or got.get("target_domain") or "").strip()
        if not acct and logon_ctx:
            acct = logon_ctx.get("account_short") or logon_ctx.get("account") or ""
        full_acct = f"{dom}\\{acct}" if (dom and acct and "\\" not in acct) else acct

        if analysis:
            tmpl = analysis.get("template") or ""
            thash = analysis.get("template_hash") or _fallback_template(cmd or sblock)[1]
            decoded = list(analysis.get("decoded") or [])
            eff_text = str(analysis.get("effective_text") or cmd or sblock)
            cats = list(analysis.get("categories") or [])
            inds = list(analysis.get("indicators") or [])
            sev = str(analysis.get("severity") or "info")
            summary = str(analysis.get("summary") or "")
            flags = list(analysis.get("flags") or [])
            script_path = str(analysis.get("script_path") or "")
            iocs = analysis.get("iocs") or {"urls": [], "ips": [], "hosts": [], "paths": [], "accounts": []}
        else:
            tmpl, thash = _fallback_template(cmd or sblock or proc)
            decoded, eff_text, cats, inds, sev, summary, flags, script_path = (
                [], (cmd or sblock or proc), [], [], "info", "", [], ""
            )
            iocs = {"urls": [], "ips": [], "hosts": [], "paths": [], "accounts": []}

        if al_blocked and SEV_RANK.get(sev, 3) > SEV_RANK["medium"]:
            sev = "medium"
        if decoded:
            decoded_total += 1
        for c in cats:
            cat_counts[c] += 1

        if not summary:
            summary = (f"{_short_proc(proc) or 'powershell'} {script_path or ''}".strip()
                       or "PowerShell activity")

        grp = groups.get(thash)
        if grp is None:
            grp = {
                "template_hash": thash,
                "template": tmpl[:500],
                "count": 0,
                "severity": sev,
                "categories": list(cats),
                "indicators": list(inds),
                "summary": summary,
                "flags": list(flags),
                "script_path": script_path or (al_files[0] if al_files else ""),
                "sample_cmd": (cmd or sblock)[:2000],
                "effective_text": eff_text[:2000],
                "decoded": decoded,
                "iocs": {k: list(v) for k, v in iocs.items()},
                "hosts": set(),
                "accounts": set(),
                "parents": set(),
                "sources": set(),
                "episodes": set(),
                "event_ids": set(),
                "applocker_files": set(),
                "applocker_hashes": set(),
                "applocker_blocked": False,
                "logon_sessions": {},
                "remote_logon": False,
                "t0": t,
                "t1": t,
            }
            groups[thash] = grp
        grp["count"] += 1
        if SEV_RANK.get(sev, 3) < SEV_RANK.get(grp["severity"], 3):
            grp["severity"] = sev
            if summary:
                grp["summary"] = summary
        for c in cats:
            if c not in grp["categories"]:
                grp["categories"].append(c)
        if inds and not grp["indicators"]:
            grp["indicators"] = list(inds)
        if decoded and not grp["decoded"]:
            grp["decoded"] = decoded
            grp["effective_text"] = eff_text[:2000]
        for k, vals in iocs.items():
            dst_list = grp["iocs"].setdefault(k, [])
            for v in vals:
                if v not in dst_list:
                    dst_list.append(v)
        if host:
            grp["hosts"].add(host)
        if full_acct:
            grp["accounts"].add(full_acct)
        if parent:
            grp["parents"].add(_short_proc(parent))
        if src:
            grp["sources"].add(src)
        if ep_id:
            grp["episodes"].add(ep_id)
        if eid:
            grp["event_ids"].add(eid)
        grp["applocker_files"].update(al_files)
        grp["applocker_hashes"].update(al_hashes)
        if al_blocked:
            grp["applocker_blocked"] = True
        if t is not None:
            if grp["t0"] is None or t < grp["t0"]:
                grp["t0"] = t
            if grp["t1"] is None or t > grp["t1"]:
                grp["t1"] = t

        if logon_ctx is not None:
            skey = f"{host}|{lid}"
            is_rem = _is_remote_ip(logon_ctx["src_ip"]) or logon_ctx["logon_type"] in ("3", "10", "8")
            if is_rem:
                grp["remote_logon"] = True
            grp["logon_sessions"][skey] = {
                "host": host, "logon_id": lid, "account": logon_ctx["account"],
                "logon_type": logon_ctx["logon_type"],
                "logon_type_label": LOGON_TYPES.get(logon_ctx["logon_type"], logon_ctx["logon_type"]),
                "src_ip": logon_ctx["src_ip"], "workstation": logon_ctx["workstation"],
                "elevated": logon_ctx["elevated"], "t_logon": logon_ctx["t_logon"],
            }
            session_execs.setdefault((host, lid), []).append({
                "t": t, "event_id": eid, "process": _short_proc(proc), "parent": _short_proc(parent),
                "command": (cmd or sblock)[:1000], "effective_text": eff_text[:1000],
                "decoded": bool(decoded), "severity": sev, "categories": cats,
                "summary": summary, "template_hash": thash,
                "applocker_files": al_files, "applocker_blocked": al_blocked,
                "ep_id": ep_id,
            })

    # Finalize grouped payloads ("forest to trees": high-sev, decoded, remote-logon, rare first)
    ps_groups = []
    for g in groups.values():
        g_out = {
            "template_hash": g["template_hash"],
            "template": g["template"],
            "count": g["count"],
            "rare": g["count"] <= 3,
            "severity": g["severity"],
            "categories": g["categories"],
            "indicators": g["indicators"],
            "summary": g["summary"],
            "flags": g["flags"],
            "script_path": g["script_path"],
            "sample_cmd": g["sample_cmd"],
            "effective_text": g["effective_text"],
            "decoded": g["decoded"],
            "iocs": g["iocs"],
            "hosts": sorted(g["hosts"]),
            "accounts": sorted(g["accounts"]),
            "parents": sorted(g["parents"]),
            "sources": sorted(g["sources"]),
            "episodes": sorted(g["episodes"]),
            "event_ids": sorted(g["event_ids"]),
            "applocker_files": sorted(g["applocker_files"]),
            "applocker_hashes": sorted(g["applocker_hashes"]),
            "applocker_blocked": g["applocker_blocked"],
            "logon_sessions": list(g["logon_sessions"].values()),
            "remote_logon": g["remote_logon"],
            "t0": g["t0"],
            "t1": g["t1"],
        }
        ps_groups.append(g_out)

    ps_groups.sort(key=lambda x: (
        SEV_RANK.get(x["severity"], 3),
        not bool(x["decoded"]),
        not x["applocker_blocked"],
        not x["remote_logon"],
        not x["rare"],
        x["count"],
        x["t0"] is None,
        x["t0"] or 0,
    ))

    # Build Logon -> Execution chains
    logon_chains = []
    for (host, lid), execs in session_execs.items():
        lg = logons.get((host, lid))
        if not lg:
            continue
        execs_sorted = sorted(execs, key=lambda e: (SEV_RANK.get(e["severity"], 3), e["t"] is None, e["t"] or 0))
        max_sev = execs_sorted[0]["severity"] if execs_sorted else "info"
        is_rem = _is_remote_ip(lg["src_ip"]) or lg["logon_type"] in ("3", "10", "8")
        eps = sorted(lg["episodes"] | {e["ep_id"] for e in execs if e["ep_id"]})
        logon_chains.append({
            "host": host,
            "account": lg["account"],
            "logon_id": lid,
            "logon_type": lg["logon_type"],
            "logon_type_label": LOGON_TYPES.get(lg["logon_type"], lg["logon_type"]),
            "src_ip": lg["src_ip"],
            "workstation": lg["workstation"],
            "elevated": lg["elevated"],
            "remote": is_rem,
            "t_logon": lg["t_logon"],
            "execution_count": len(execs_sorted),
            "decoded_count": sum(1 for e in execs_sorted if e["decoded"]),
            "applocker_blocked": sum(1 for e in execs_sorted if e["applocker_blocked"]),
            "max_sev": max_sev,
            "episodes": eps,
            "executions": execs_sorted,
        })

    logon_chains.sort(key=lambda c: (
        SEV_RANK.get(c["max_sev"], 3),
        not c["remote"],
        -c["applocker_blocked"],
        -c["decoded_count"],
        c["t_logon"] is None,
        c["t_logon"] or 0,
    ))

    # Summarize blocked / audited AppLocker events
    al_summary = []
    al_by_key: dict[tuple[str, str, str], dict] = {}
    for al in applocker_events:
        if al["verdict"] not in ("blocked", "would_block") and al["policy"] != "SCRIPT":
            continue
        k = (al["verdict"], al["policy"], al["file_path"].lower() or al["file_hash"])
        row = al_by_key.get(k)
        if row is None:
            row = {
                "verdict": al["verdict"], "policy": al["policy"],
                "file_path": al["file_path"], "file_hash": al["file_hash"],
                "rule": al["rule"], "hosts": set(), "count": 0, "t0": al["t"], "t1": al["t"],
            }
            al_by_key[k] = row
        row["count"] += 1
        if al["host"]:
            row["hosts"].add(al["host"])
        if al["t"] is not None:
            if row["t0"] is None or al["t"] < row["t0"]:
                row["t0"] = al["t"]
            if row["t1"] is None or al["t"] > row["t1"]:
                row["t1"] = al["t"]
    for r in al_by_key.values():
        al_summary.append({**r, "hosts": sorted(r["hosts"])})
    al_summary.sort(key=lambda r: (
        0 if r["verdict"] == "blocked" else (1 if r["verdict"] == "would_block" else 2),
        -r["count"], r["file_path"].lower(),
    ))

    win_ts = [r[1] for r in parsed_records if r[1] is not None]
    stats = {
        "total_windows_events": len(parsed_records),
        "process_events": process_events,
        "ps_events": ps_events,
        "ps_groups": len(ps_groups),
        "ps_high": sum(1 for g in ps_groups if g["severity"] == "high"),
        "ps_medium": sum(1 for g in ps_groups if g["severity"] == "medium"),
        "decoded_payloads": decoded_total,
        "applocker_events": len(applocker_events),
        "applocker_blocked": sum(1 for a in applocker_events if a["verdict"] in ("blocked", "would_block")),
        "logon_sessions_joined": len(logon_chains),
        "remote_ps_sessions": sum(1 for c in logon_chains if c["remote"]),
        "categories": dict(cat_counts),
        "t0": min(win_ts) if win_ts else None,
        "t1": max(win_ts) if win_ts else None,
    }

    cov = coverage.make(
        "windows",
        eligible=cov_counts["eligible"],
        scanned=cov_counts["scanned"],
        skipped=cov_counts["skipped"],
        failed=cov_counts["failed"],
        found=len(ps_groups) + len(logon_chains) + len(al_summary),
        reason="; ".join(read_errors),
    )

    return {
        "stats": stats,
        "coverage": cov,
        "powershell_groups": ps_groups,
        "logon_chains": logon_chains,
        "applocker": al_summary,
    }
