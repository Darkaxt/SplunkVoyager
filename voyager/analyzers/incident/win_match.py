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
    from voyager.analyzers.incident import coverage
    p = mapper_store.path(ed)
    if not p.is_file():
        return
    con = None
    try:
        con = sqlite3.connect(f"file:{Path(p).as_posix()}?mode=ro", uri=True)
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        with coverage.DiskBackedDedup() as seen:
            if "anom_hit" in have:
                cur = con.execute("SELECT idx, st, min(t), host, raw FROM anom_hit GROUP BY h ORDER BY 3")
                for idx, st, t, host, raw in cur:
                    if not raw:
                        continue
                    low = raw.lower()
                    if not any(h in low for h in _WIN_HINTS):
                        continue
                    if not seen.add_bytes(raw.encode("utf-8", "replace")):
                        continue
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
                    if not seen.add_bytes(raw.encode("utf-8", "replace")):
                        continue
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
    read_errors = []
    cov_counts = {"eligible": 0, "scanned": 0, "skipped": 0, "failed": 0}
    total_win = 0
    win_t0 = win_t1 = None

    # Bounded online structures: no raw event lists retained in memory across large streams.
    applocker_by_pid: dict[tuple[str, str], list[dict]] = {}
    applocker_by_lid: dict[tuple[str, str], list[dict]] = {}
    al_by_key: dict[tuple[str, str, str], dict] = {}
    al_total_count = 0
    al_blocked_count = 0

    groups: dict[str, dict] = {}
    session_execs: dict[tuple[str, str], list[dict]] = {}
    session_exec_counts: dict[tuple[str, str], int] = {}
    cat_counts: Counter = Counter()
    process_events = 0
    ps_events = 0
    decoded_total = 0

    with coverage.DiskBackedDedup() as seen_raw, coverage.DiskBackedKV(mem_limit=20_000) as logons:
        def _consume(stream):
            nonlocal total_win, win_t0, win_t1, al_total_count, al_blocked_count
            nonlocal process_events, ps_events, decoded_total
            for src, t, host, raw, ep_id in stream:
                if not raw:
                    continue
                dkey = (ep_id + "|").encode("utf-8", "replace") + raw.encode("utf-8", "replace")
                if not seen_raw.add_bytes(dkey):
                    continue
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
                total_win += 1
                if t is not None:
                    win_t0 = t if win_t0 is None or t < win_t0 else win_t0
                    win_t1 = t if win_t1 is None or t > win_t1 else win_t1

                eid = str(got.get("event_id") or "")
                nhost = _norm_host(got.get("computer") or host)
                if eid in ("4624", "4648", "4672"):
                    lid = _norm_logon_id(got.get("target_logon_id") or got.get("subject_logon_id") or "")
                    if nhost and lid not in _TRIVIAL_LOGON_IDS:
                        acct = str(got.get("target_account") or got.get("subject_account") or "").strip()
                        dom = str(got.get("target_domain") or got.get("subject_domain") or "").strip()
                        full_acct = f"{dom}\\{acct}" if (dom and acct and "\\" not in acct) else acct
                        lkey = f"{nhost}|{lid}"
                        rec = logons.get(lkey)
                        if rec is None:
                            rec = {
                                "host": nhost, "logon_id": lid, "account": full_acct or acct,
                                "account_short": acct, "logon_type": "", "src_ip": "",
                                "workstation": "", "auth_package": "", "elevated": False,
                                "t_logon": t, "sources": [], "episodes": [],
                            }
                        if src and src not in rec["sources"] and len(rec["sources"]) < 50:
                            rec["sources"].append(src)
                        if ep_id and ep_id not in rec["episodes"] and len(rec["episodes"]) < 50:
                            rec["episodes"].append(ep_id)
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
                        logons.put(lkey, rec)

                if eid in APPLOCKER_VERDICT or (got.get("policy_name") and got.get("file_path")):
                    verdict = APPLOCKER_VERDICT.get(eid, "observed")
                    al_total_count += 1
                    is_al_block = verdict in ("blocked", "would_block")
                    if is_al_block:
                        al_blocked_count += 1
                    policy = str(got.get("policy_name") or "").upper()
                    fpath = str(got.get("file_path") or "")
                    fhash = str(got.get("file_hash") or "").lower()
                    rule_n = str(got.get("rule_name") or "")
                    al_pid = _norm_pid(got.get("process_id") or "")
                    al_lid = _norm_logon_id(got.get("target_logon_id") or got.get("subject_logon_id") or "")
                    if is_al_block or policy == "SCRIPT":
                        k = (verdict, policy, fpath.lower() or fhash)
                        row = al_by_key.get(k)
                        if row is None:
                            row = {
                                "verdict": verdict, "policy": policy,
                                "file_path": fpath, "file_hash": fhash,
                                "rule": rule_n, "hosts": set(), "count": 0, "t0": t, "t1": t,
                            }
                            al_by_key[k] = row
                        row["count"] += 1
                        if nhost and len(row["hosts"]) < 500:
                            row["hosts"].add(nhost)
                        if t is not None:
                            if row["t0"] is None or t < row["t0"]:
                                row["t0"] = t
                            if row["t1"] is None or t > row["t1"]:
                                row["t1"] = t
                    if is_al_block or policy == "SCRIPT" or fpath.lower().endswith(_SCRIPT_EXTS):
                        al = {
                            "t": t, "policy": policy, "file_path": fpath,
                            "file_hash": fhash, "verdict": verdict,
                        }
                        if nhost and al_pid:
                            pk = (nhost, al_pid)
                            if pk in applocker_by_pid or len(applocker_by_pid) < 50_000:
                                lst = applocker_by_pid.setdefault(pk, [])
                                if len(lst) < 20:
                                    lst.append(al)
                        if nhost and al_lid not in _TRIVIAL_LOGON_IDS:
                            lk = (nhost, al_lid)
                            if lk in applocker_by_lid or len(applocker_by_lid) < 50_000:
                                lst = applocker_by_lid.setdefault(lk, [])
                                if len(lst) < 20:
                                    lst.append(al)

                cmd = str(got.get("command_line") or "")
                sblock = str(got.get("script_block") or "")
                is_proc_ev = eid in ("4688", "1") or bool(cmd)
                is_ps_ev_id = eid in ("4104", "4103", "400", "800") or bool(sblock)
                if not is_proc_ev and not is_ps_ev_id:
                    continue
                if is_proc_ev:
                    process_events += 1

                proc = str(got.get("process") or "")
                parent = str(got.get("parent_process") or "")
                proc_base = _short_proc(proc).lower()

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

                lid = _norm_logon_id(got.get("subject_logon_id") or got.get("target_logon_id") or "")
                npid = _norm_pid(got.get("new_process_id") or got.get("process_id") or "")
                acct = str(got.get("subject_account") or got.get("target_account") or "").strip()
                dom = str(got.get("subject_domain") or got.get("target_domain") or "").strip()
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
                        "script_path": script_path,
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
                        "_lids": set(),
                        "_al_refs": set(),
                        "_acct_missing_lids": set(),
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
                        if v not in dst_list and len(dst_list) < 200:
                            dst_list.append(v)
                if nhost and len(grp["hosts"]) < 500:
                    grp["hosts"].add(nhost)
                if full_acct and len(grp["accounts"]) < 500:
                    grp["accounts"].add(full_acct)
                if parent and len(grp["parents"]) < 200:
                    grp["parents"].add(_short_proc(parent))
                if src and len(grp["sources"]) < 200:
                    grp["sources"].add(src)
                if ep_id and len(grp["episodes"]) < 200:
                    grp["episodes"].add(ep_id)
                if eid:
                    grp["event_ids"].add(eid)
                if t is not None:
                    if grp["t0"] is None or t < grp["t0"]:
                        grp["t0"] = t
                    if grp["t1"] is None or t > grp["t1"]:
                        grp["t1"] = t
                if nhost and lid not in _TRIVIAL_LOGON_IDS:
                    if len(grp["_lids"]) < 200:
                        grp["_lids"].add((nhost, lid))
                    if not acct and len(grp["_acct_missing_lids"]) < 200:
                        grp["_acct_missing_lids"].add((nhost, lid))
                    skey = (nhost, lid)
                    session_exec_counts[skey] = session_exec_counts.get(skey, 0) + 1
                    if skey in session_execs or len(session_execs) < 5_000:
                        slst = session_execs.setdefault(skey, [])
                        if len(slst) < 50:
                            slst.append({
                                "t": t, "event_id": eid, "process": _short_proc(proc), "parent": _short_proc(parent),
                                "command": (cmd or sblock)[:1000], "effective_text": eff_text[:1000],
                                "decoded": bool(decoded), "severity": sev, "categories": cats,
                                "summary": summary, "template_hash": thash,
                                "applocker_files": [], "applocker_blocked": False,
                                "ep_id": ep_id, "_npid": npid,
                            })
                if nhost and (npid or lid not in _TRIVIAL_LOGON_IDS) and len(grp["_al_refs"]) < 200:
                    grp["_al_refs"].add((nhost, npid, lid, t))

        if raw_events is not None:
            _consume(raw_events)
        else:
            if out_eps:
                _consume(_iter_episode_windows_events(out_eps))
            if ed is not None:
                _consume(_iter_mapper_windows_events(ed, errors=read_errors))
        cov_counts["failed"] += sum(1 for e in read_errors if "mapper.db" in e)

        def _join_applocker(nhost, npid, lid, t_ev):
            hits = list(applocker_by_pid.get((nhost, npid), ())) if (nhost and npid) else []
            if not hits and nhost and lid not in _TRIVIAL_LOGON_IDS and t_ev is not None:
                for cand in applocker_by_lid.get((nhost, lid), ()):
                    if cand["t"] is not None and abs(float(cand["t"]) - float(t_ev)) <= 5.0:
                        if cand["policy"] == "SCRIPT" or cand["file_path"].lower().endswith(_SCRIPT_EXTS):
                            hits.append(cand)
            return hits

        # Pass 2 (over compact template groups & active PS sessions only): resolve LogonId & AppLocker joins
        ps_groups = []
        for g in groups.values():
            for nhost, npid, lid, t_ev in g["_al_refs"]:
                al_hits = _join_applocker(nhost, npid, lid, t_ev)
                if not al_hits:
                    continue
                for a in al_hits:
                    if a["file_path"]:
                        g["applocker_files"].add(a["file_path"])
                    if a["file_hash"]:
                        g["applocker_hashes"].add(a["file_hash"])
                    if a["verdict"] in ("blocked", "would_block"):
                        g["applocker_blocked"] = True
            if g["applocker_blocked"] and SEV_RANK.get(g["severity"], 3) > SEV_RANK["medium"]:
                g["severity"] = "medium"
            if not g["script_path"] and g["applocker_files"]:
                g["script_path"] = sorted(g["applocker_files"])[0]

            for nhost, lid in g["_lids"]:
                lg = logons.get(f"{nhost}|{lid}")
                if lg is None:
                    continue
                if (nhost, lid) in g["_acct_missing_lids"]:
                    lacct = lg.get("account_short") or lg.get("account") or ""
                    if lacct and len(g["accounts"]) < 500:
                        g["accounts"].add(lacct)
                skey = f"{nhost}|{lid}"
                is_rem = _is_remote_ip(lg["src_ip"]) or lg["logon_type"] in ("3", "10", "8")
                if is_rem:
                    g["remote_logon"] = True
                g["logon_sessions"][skey] = {
                    "host": nhost, "logon_id": lid, "account": lg["account"],
                    "logon_type": lg["logon_type"],
                    "logon_type_label": LOGON_TYPES.get(lg["logon_type"], lg["logon_type"]),
                    "src_ip": lg["src_ip"], "workstation": lg["workstation"],
                    "elevated": lg["elevated"], "t_logon": lg["t_logon"],
                }

            ps_groups.append({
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
            })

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

        logon_chains = []
        for (nhost, lid), execs in session_execs.items():
            lg = logons.get(f"{nhost}|{lid}")
            if not lg:
                continue
            for ex in execs:
                npid = ex.pop("_npid", "")
                al_hits = _join_applocker(nhost, npid, lid, ex["t"])
                if al_hits:
                    ex["applocker_files"] = sorted({a["file_path"] for a in al_hits if a["file_path"]})
                    if any(a["verdict"] in ("blocked", "would_block") for a in al_hits):
                        ex["applocker_blocked"] = True
                        if SEV_RANK.get(ex["severity"], 3) > SEV_RANK["medium"]:
                            ex["severity"] = "medium"
            execs_sorted = sorted(execs, key=lambda e: (SEV_RANK.get(e["severity"], 3), e["t"] is None, e["t"] or 0))
            max_sev = execs_sorted[0]["severity"] if execs_sorted else "info"
            is_rem = _is_remote_ip(lg["src_ip"]) or lg["logon_type"] in ("3", "10", "8")
            eps = sorted(set(lg["episodes"]) | {e["ep_id"] for e in execs if e["ep_id"]})
            logon_chains.append({
                "host": nhost,
                "account": lg["account"],
                "logon_id": lid,
                "logon_type": lg["logon_type"],
                "logon_type_label": LOGON_TYPES.get(lg["logon_type"], lg["logon_type"]),
                "src_ip": lg["src_ip"],
                "workstation": lg["workstation"],
                "elevated": lg["elevated"],
                "remote": is_rem,
                "t_logon": lg["t_logon"],
                "execution_count": session_exec_counts.get((nhost, lid), len(execs_sorted)),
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

    al_summary = [{**r, "hosts": sorted(r["hosts"])} for r in al_by_key.values()]
    al_summary.sort(key=lambda r: (
        0 if r["verdict"] == "blocked" else (1 if r["verdict"] == "would_block" else 2),
        -r["count"], r["file_path"].lower(),
    ))

    stats = {
        "total_windows_events": total_win,
        "process_events": process_events,
        "ps_events": ps_events,
        "ps_groups": len(ps_groups),
        "ps_high": sum(1 for g in ps_groups if g["severity"] == "high"),
        "ps_medium": sum(1 for g in ps_groups if g["severity"] == "medium"),
        "decoded_payloads": decoded_total,
        "applocker_events": al_total_count,
        "applocker_blocked": al_blocked_count,
        "logon_sessions_joined": len(logon_chains),
        "remote_ps_sessions": sum(1 for c in logon_chains if c["remote"]),
        "categories": dict(cat_counts),
        "t0": win_t0,
        "t1": win_t1,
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
