"""The investigation workspace store (v2): one structured snapshot of the analysis in mapper.db feeding the
Maltego-style entity canvas, the video-editor timeline, the native focused attack report pane, and the
self-contained offline HTML export.

Security invariant (Y2/L2): no clear-text credential value is ever stored in the main snapshot ('snapshot').
Every string in 'snapshot' passes through mask(), cred_seeds.masker(), and _hider(). Clear-text credential
values live solely in the dedicated 'creds_clear' entry (rendered exclusively inside Credentials found) and
in the standalone report's Credentials found table.

Analyst marks of episodes as baseline/expected are stored per investigation in ws_baseline by a stable key
(rule|source|t0) that survives re-analysis and are reversible.
"""
import ipaddress
import json
import os
import uuid
import re
import sqlite3
import time
from collections import Counter
from pathlib import Path

VERSION = 2
SCHEMA = """
CREATE TABLE IF NOT EXISTS ws_snapshot (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS ws_baseline (key TEXT PRIMARY KEY, at REAL);
"""

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HOST_RE = re.compile(r"^(?:[a-z][a-z0-9]*[-_]\d+|[a-z]{2,8}\d{1,3}|(?:srv|web|app|db|dc|mx|fw|gw|proxy|portal|sensor|vault|mail|backup|bastion|jump|node|host|vm)[a-z0-9_-]*)$", re.I)

_CHANGE_TRIGGER = {
    "timeline.new": "New source",
    "timeline.back": "Return after silence",
    "timeline.busy": "Busy window",
    "timeline.spike": "Activity spike",
    "timeline.volume": "Volume spike",
    "timeline.offhours": "Off-hours activity",
    "timeline.http": "HTTP error burst",
    "timeline.secret": "Secret-read spike",
    "timeline.size": "Oversized responses",
}


def _db(ed):
    from voyager import mapper_store
    return mapper_store.path(ed)


def _connect(ed, create=False):
    p = _db(ed)
    if not create and not p.is_file():
        return None
    con = sqlite3.connect(p, timeout=300)
    con.execute("PRAGMA busy_timeout=300000")
    try:
        con.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    con.executescript(SCHEMA)
    return con


def _connect_ro(ed, timeout=5.0):
    """Open mapper.db strictly read-only without running DDL (never acquires a SQLite write lock)."""
    p = _db(ed)
    if not p.is_file():
        return None
    return sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True, timeout=timeout)


def episode_key(e):
    """What identifies an episode across analyses (its E number can change when an episode is added before it)."""
    f = e["obj"]["f"]
    return f"{f['rule']}|{e['source']}|{f['t0']}"


def _ent(k, shown):
    return {"typ": k[0], "value": shown}


def infer_type(value):
    """Infer a Maltego-style entity icon category for a free-text key entity value."""
    v = str(value or "").strip()
    if not v:
        return "keyword"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    low = v.lower()
    if low.startswith(("http://", "https://", "ftp://")) or ("/" in v and not v.startswith("\\")):
        return "url"
    if _EMAIL_RE.match(v):
        return "email"
    if "\\" in v:
        return "account"
    if _DOMAIN_RE.match(v):
        return "domain"
    if _HOST_RE.match(v):
        return "host"
    if " " in v or len(v) > 48:
        return "keyword"
    return "account"


def keys_named(value, low_keys):
    """The key entities a detection's value names: one value, or several joined (" | " for a finding shared by
    mapped values, " + " for a grouped pull), each compared whole."""
    return [v for v in (x.strip().lower() for x in str(value or "").replace(" + ", " | ").split(" | "))
            if v in low_keys]


_WIN_EVENTS = {
    "4624": "Windows logon succeeded",
    "4625": "Windows logon failed",
    "4634": "Windows logoff",
    "4648": "Explicit credential logon",
    "4672": "Special privileges assigned at logon",
    "4688": "Process created",
    "4697": "Service installed",
    "4698": "Scheduled task created",
    "4720": "User account created",
    "4728": "Added to global security group",
    "4732": "Added to local security group",
    "4756": "Added to universal security group",
    "4768": "Kerberos TGT requested",
    "4769": "Kerberos service ticket requested",
    "4776": "NTLM credential validation",
    "7045": "Windows service installed",
    "4103": "PowerShell module execution",
    "4104": "PowerShell script block",
    "400": "PowerShell engine started",
    "800": "PowerShell pipeline execution",
    "8002": "AppLocker EXE/DLL allowed",
    "8003": "AppLocker EXE/DLL would block",
    "8004": "AppLocker EXE/DLL blocked",
    "8005": "AppLocker script/MSI allowed",
    "8006": "AppLocker script/MSI would block",
    "8007": "AppLocker script/MSI blocked",
    "100": "Scheduled task started",
    "102": "Scheduled task completed",
    "200": "Scheduled task action started",
    "201": "Scheduled task action completed",
    "1": "Sysmon process created",
    "3": "Sysmon network connection",
}


def _short_proc(p):
    s = str(p or "").strip().strip("\"'")
    if not s:
        return ""
    return s.replace("\\", "/").rsplit("/", 1)[-1]


_LINUX_SYSCALLS = {
    "2": "open", "42": "connect", "49": "bind", "56": "clone", "59": "execve", "62": "kill",
    "82": "rename", "87": "unlink", "90": "chmod", "92": "chown", "101": "ptrace",
    "257": "openat", "263": "unlinkat", "322": "execveat",
}


def _decode_audit_hex(val):
    """Decode Linux auditd hex-encoded proctitle/argv (e.g. '2F62696E2F62617368002D6300...') to readable text."""
    s = str(val or "").strip().strip("\"'")
    if len(s) >= 4 and len(s) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", s):
        try:
            raw = bytes.fromhex(s).decode("utf-8", errors="replace")
            cleaned = re.sub(r"[\x00-\x1f]+", " ", raw).strip()
            if cleaned and sum(c.isprintable() for c in cleaned) >= len(cleaned) * 0.8:
                return cleaned
        except ValueError:
            pass
    return s


_PTR_TOKEN_RE = re.compile(r"^0x[0-9a-fA-F]{4,}$")


def _is_ptr_argv(seq):
    """True when an ARGV list consists solely of raw syscall register pointer addresses (e.g. SYSCALL.ARGV
    ['0x55bf18b1bae0', ...]) rather than actual decoded command arguments."""
    toks = [str(x).strip() for x in (seq or ()) if x is not None and str(x).strip()]
    return bool(toks) and all(_PTR_TOKEN_RE.match(t) for t in toks)


def _format_argv(seq):
    """Join decoded auditd argv tokens into a readable shell command, quoting args containing whitespace."""
    if _is_ptr_argv(seq):
        return ""
    parts = []
    for x in seq:
        if x is None:
            continue
        t = _decode_audit_hex(x)
        if not t:
            continue
        if any(ch.isspace() for ch in t) and not (len(t) >= 2 and t[0] == t[-1] and t[0] in ("'", '"')):
            parts.append('"' + t.replace('"', '\\"') + '"')
        else:
            parts.append(t)
    return " ".join(parts)


def _audit_cmd_from_execve(ex):
    """Reconstruct full argv command line from Linux auditd EXECVE or PROCTITLE records:
    supports structured audit JSON (`ARGV`, `ARGV_STR`), auditbeat/go-audit (`args`, `argv`, `cmdline`, `proctitle`),
    classic auditd (`a0`, `a1`, ..., `a0[0]`), and list-wrapped dicts."""
    if isinstance(ex, str):
        return _decode_audit_hex(ex)
    if isinstance(ex, list):
        if ex and all(isinstance(x, (str, int, float)) for x in ex):
            return _format_argv(ex)
        for item in ex:
            got = _audit_cmd_from_execve(item)
            if got:
                return got
        return ""
    if not isinstance(ex, dict):
        return ""
    for k in ("ARGV", "argv", "args", "ARGS"):
        v = ex.get(k)
        if isinstance(v, list) and v:
            got = _format_argv(v)
            if got:
                return got
        elif isinstance(v, str) and v.strip():
            return _decode_audit_hex(v)
    for k in ("ARGV_STR", "argv_str", "cmdline", "CMDLINE", "proctitle", "PROCTITLE", "command", "cmd"):
        v = ex.get(k)
        if isinstance(v, str) and v.strip():
            return _decode_audit_hex(v)
    indexed = []
    for k, v in ex.items():
        m = re.fullmatch(r"a(\d+)(?:\[(\d+)\])?", str(k))
        if m:
            indexed.append((int(m.group(1)), int(m.group(2) or 0), _decode_audit_hex(v)))
    if indexed:
        indexed.sort(key=lambda kv: (kv[0], kv[1]))
        by_arg = {}
        for idx_a, _, val in indexed:
            by_arg[idx_a] = by_arg.get(idx_a, "") + val
        return _format_argv([by_arg[i] for i in sorted(by_arg)])
    return ""


def _interpret_json_event(s, host="", headline=""):
    """Interpret structured JSON logs (Linux auditd JSON, Cloud API / OCSF JSON, generic JSON, even if truncated)
    into a concise human-readable 1-liner + canonical field chips instead of dumping raw JSON."""
    idx = s.find("{")
    if idx < 0:
        return None
    blob = s[idx:]
    obj = None
    try:
        # strict=False allows literal newlines/tabs inside multi-line `-d "{...}"` JSON payloads in auditd/Splunk logs
        parsed = json.loads(blob, strict=False)
        if isinstance(parsed, dict):
            obj = parsed
    except ValueError:
        obj = None

    # 0. Suricata EVE Alert JSON
    if isinstance(obj, dict) and obj.get("event_type") == "alert":
        from voyager.analyzers.anomalies import rules as _rules
        a = _rules.ids_alert(s) or {}
        sig = a.get("signature") or "(no signature)"
        cat = a.get("category") or ""
        src_ip = a.get("src") or ""
        dst_ip = a.get("dst") or ""
        http_host = a.get("http_host") or ""
        http_url = a.get("http_url") or ""
        http_method = a.get("http_method") or ""
        ua = a.get("user_agent") or ""
        parts = [f"Suricata: {sig}" + (f" ({cat})" if cat else "")]
        if src_ip or dst_ip:
            parts.append(f"{src_ip or '?'} → {dst_ip or '?'}" + (f":{a['dest_port']}" if a.get("dest_port") else ""))
        if http_host or http_url:
            m_s = f"{http_method} " if http_method else ""
            parts.append(f"{m_s}{http_host}{http_url}")
        if ua:
            parts.append(f"UA={ua[:80]}")
        fields = {}
        for k, v in (("signature", sig[:120]), ("category", cat[:80]), ("src_ip", src_ip), ("dst_ip", dst_ip),
                     ("http_host", http_host[:100]), ("http_url", http_url[:200]), ("method", http_method),
                     ("user_agent", ua[:100])):
            if v:
                fields[k] = v
        return " · ".join(parts), fields

    # 1. Linux auditd JSON (complete or truncated: {"ID":..., "SYSCALL":{...}, "EXECVE":{...}, "PROCTITLE":{...}})
    is_audit = (isinstance(obj, dict) and any(k in obj for k in ("SYSCALL", "EXECVE", "PROCTITLE", "CWD"))) or (
        obj is None and ('"SYSCALL"' in blob or '"EXECVE"' in blob or '"PROCTITLE"' in blob)
    )
    if is_audit:
        fields = {}

        def _unwrap_dict(val):
            if isinstance(val, dict):
                return val
            if isinstance(val, list) and val and isinstance(val[0], dict):
                return val[0]
            return {}

        sc = _unwrap_dict(obj.get("SYSCALL")) if isinstance(obj, dict) else {}
        ex = obj.get("EXECVE") if isinstance(obj, dict) else None
        pt = obj.get("PROCTITLE") if isinstance(obj, dict) else None
        cw = _unwrap_dict(obj.get("CWD")) if isinstance(obj, dict) else {}

        def grab_raw(key):
            m = re.search(rf'"{key}"\s*:\s*"?([^",}}\]]+)"?', blob)
            return m.group(1).strip() if m else ""

        def grab_section_argv(sec_name):
            m_sec = re.search(rf'"{sec_name}"\s*:\s*\{{', blob)
            if not m_sec:
                return ""
            tail = blob[m_sec.end():]
            m_arr = re.search(r'"(?:ARGV|argv|args)"\s*:\s*\[', tail)
            if not m_arr:
                return ""
            # Scan JSON string elements inside [...] (allowing unescaped newlines) until closing ]
            pos = m_arr.end()
            toks = []
            while pos < len(tail):
                while pos < len(tail) and tail[pos] in " \t\r\n,":
                    pos += 1
                if pos >= len(tail) or tail[pos] == "]":
                    break
                if tail[pos] != '"':
                    break
                pos += 1
                buf = []
                while pos < len(tail):
                    ch = tail[pos]
                    if ch == "\\" and pos + 1 < len(tail):
                        nxt = tail[pos + 1]
                        buf.append({"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "/": "/"}.get(nxt, nxt))
                        pos += 2
                        continue
                    if ch == '"':
                        pos += 1
                        break
                    buf.append(ch)
                    pos += 1
                toks.append("".join(buf))
            return _format_argv(toks) if toks else ""

        sc_num = str(sc.get("syscall") or grab_raw("syscall") or "")
        sc_name = _LINUX_SYSCALLS.get(sc_num, f"syscall {sc_num}" if sc_num else "syscall")
        exe = str(sc.get("exe") or grab_raw("exe") or "").strip("\"'")
        comm = str(sc.get("comm") or grab_raw("comm") or "").strip("\"'")
        # ALWAYS prefer EXECVE (full args) -> PROCTITLE; NEVER read SYSCALL.ARGV pointer registers!
        cmd = _audit_cmd_from_execve(ex) or _audit_cmd_from_execve(pt)
        if not cmd and obj is None:
            cmd = grab_section_argv("EXECVE") or grab_section_argv("PROCTITLE")
            if not cmd:
                a_hits = sorted(((int(m.group(1)), _decode_audit_hex(m.group(2)))
                                 for m in re.finditer(r'"a(\d+)"\s*:\s*"([^"]*)"', blob)), key=lambda kv: kv[0])
                if a_hits:
                    cmd = _format_argv([v for _, v in a_hits if v])
            if not cmd and grab_raw("proctitle"):
                cmd = _decode_audit_hex(grab_raw("proctitle"))
        # Human username (structured auditd uppercase AUID/UID like 'svc_ops') + numeric uid/auid + SPAWNED_BY parent script
        user_name = ""
        for uk in ("AUID", "UID", "EUID", "acct"):
            uv = str(sc.get(uk) or "").strip()
            if uv and uv.lower() not in ("unset", "none", "unknown", "-1", "4294967295"):
                user_name = uv
                break
        if not user_name:
            for uk in ("AUID", "UID"):
                uv = grab_raw(uk).strip("\"'")
                if uv and uv.lower() not in ("unset", "none", "unknown", "-1", "4294967295") and not uv.isdigit():
                    user_name = uv
                    break
        spawn = sc.get("SPAWNED_BY") if isinstance(sc.get("SPAWNED_BY"), dict) else {}
        parent_comm = str(spawn.get("comm") or "").strip("\"'")
        parent_exe = str(spawn.get("exe") or "").strip("\"'")
        if not parent_comm:
            m_sp = re.search(r'"SPAWNED_BY"\s*:\s*\{[^}]*"comm"\s*:\s*"([^"]+)"', blob)
            if m_sp:
                parent_comm = m_sp.group(1).strip()
        uid = str(sc.get("uid") if sc.get("uid") is not None else grab_raw("uid"))
        auid = str(sc.get("auid") if sc.get("auid") is not None else grab_raw("auid"))
        pid = str(sc.get("pid") if sc.get("pid") is not None else grab_raw("pid"))
        ppid = str(sc.get("ppid") if sc.get("ppid") is not None else grab_raw("ppid"))
        cwd = str(cw.get("cwd") or grab_raw("cwd") or "").strip("\"'")
        ok = str(sc.get("success") or grab_raw("success") or "")

        is_exec = sc_name in ("execve", "execveat") or bool(cmd)
        title = f"Process executed ({sc_name})" if is_exec else f"Linux audit ({sc_name})"
        parts = [title]
        if cmd:
            parts.append(cmd[:4000])
        elif exe:
            parts.append(exe)
        elif comm:
            parts.append(comm)
        if exe and (not cmd or _short_proc(exe) not in cmd[:80]):
            parts.append(f"exe={_short_proc(exe)}")
        if user_name:
            parts.append(f"user={user_name}")
        elif uid or auid:
            u_txt = f"uid={uid}" if uid else ""
            if auid and auid not in ("4294967295", "-1", uid):
                u_txt = f"{u_txt} (auid={auid})".strip()
            if u_txt:
                parts.append(u_txt)
        if parent_comm:
            parts.append(f"parent={parent_comm}")
        if cwd:
            parts.append(f"cwd={cwd[:120]}")
        for k, v in (("command", cmd[:4000]), ("user", user_name[:60]), ("parent", parent_comm[:80]),
                     ("parent_exe", parent_exe[:100]), ("syscall", sc_name), ("exe", exe[:140]), ("comm", comm[:60]),
                     ("uid", uid), ("auid", "" if auid in ("4294967295", "-1") else auid),
                     ("pid", pid), ("ppid", ppid), ("cwd", cwd[:120]), ("success", ok)):
            if v:
                fields[k] = v
        return " · ".join(parts), fields

    # 2. Cloud API / OCSF audit JSON (complete OR truncated!)
    is_cloud_api = (
        isinstance(obj, dict) and (
            obj.get("eventName") or obj.get("eventSource") or obj.get("userIdentity")
            or (isinstance(obj.get("api"), dict) and (obj["api"].get("operation") or obj["api"].get("request")))
        )
    ) or (
        obj is None and any(k in blob for k in ('"eventName"', '"eventSource"', '"userIdentity', '"category_name"', '"api":{"request"', '"operation":"'))
    )
    if is_cloud_api:
        from voyager.analyzers import incident as _inc
        fields = {}

        def _grab_cloud(k):
            m = re.search(rf'"{k}"\s*:\s*"([^"]+)"', blob)
            return m.group(1).strip() if m else ""

        def _grab_escaped(k):
            # Matches keys inside double-encoded JSON strings like api.request.data: \"command\":\"/bin/bash -c ...\"
            m = re.search(rf'\\"{k}\\"\s*:\s*\\"((?:[^\\"]|\\\\|\\[^"])*)\\"', blob)
            if not m:
                return ""
            val = m.group(1)
            return val.replace('\\"', '"').replace('\\\\', '\\').replace('\\n', '\n').replace('\\t', '\t').strip()

        api = (obj.get("api") if isinstance(obj, dict) and isinstance(obj.get("api"), dict) else {}) or {}
        ev_name = str((obj.get("eventName") if isinstance(obj, dict) else "") or api.get("operation") or _grab_cloud("eventName") or _grab_cloud("operation") or "").strip()
        svc_obj = api.get("service") if isinstance(api.get("service"), dict) else {}
        ev_src = str((obj.get("eventSource") if isinstance(obj, dict) else "") or svc_obj.get("name") or _grab_cloud("eventSource") or "").strip()
        if not ev_src:
            m_svc = re.search(r'"service"\s*:\s*\{[^}]*"name"\s*:\s*"([^"]+)"', blob)
            if m_svc:
                ev_src = m_svc.group(1)
        svc_short = ev_src.split(".", 1)[0] if ev_src else ""
        ui = (obj.get("userIdentity") if isinstance(obj, dict) and isinstance(obj.get("userIdentity"), dict) else {}) or {}
        actor = (obj.get("actor") if isinstance(obj, dict) and isinstance(obj.get("actor"), dict) else {}) or {}
        actor_u = (actor.get("user") if isinstance(actor.get("user"), dict) else {}) or {}
        unmapped = {}
        if isinstance(obj, dict) and isinstance(obj.get("unmapped"), dict):
            for uk, uv in obj["unmapped"].items():
                if uv not in (None, ""):
                    unmapped[str(uk)] = str(uv)
        elif isinstance(obj, dict) and isinstance(obj.get("unmapped"), list):
            for it in obj["unmapped"]:
                if isinstance(it, dict) and it.get("key") and it.get("value") not in (None, ""):
                    unmapped[str(it["key"])] = str(it["value"])
        elif obj is None:
            for m_u in re.finditer(r'"key"\s*:\s*"([^"]+)"\s*,\s*"value"\s*:\s*"([^"]+)"', blob):
                unmapped.setdefault(m_u.group(1), m_u.group(2))
            for uk in ("userIdentity.sessionContext.sessionIssuer.userName", "userIdentity.userName", "userIdentity.principalId"):
                if uk not in unmapped:
                    val_u = _grab_cloud(re.escape(uk))
                    if val_u:
                        unmapped[uk] = val_u
        user = str(
            ui.get("userName") or actor_u.get("name")
            or unmapped.get("userIdentity.sessionContext.sessionIssuer.userName")
            or unmapped.get("userIdentity.userName")
            or unmapped.get("userIdentity.principalId")
            or ui.get("principalId") or ""
        ).strip()
        if not user and isinstance(ui, dict):
            for k_ui, v_ui in ui.items():
                if isinstance(v_ui, str) and "::" in v_ui and "/" in v_ui:
                    user = v_ui
                    break
        if "::" in user and "/" in user:
            user = user.rsplit("/", 1)[-1]

        # Unwrap double-encoded api.request.data or requestParameters (e.g. container ExecuteCommand)
        req_data = {}
        req_obj = api.get("request") if isinstance(api.get("request"), dict) else {}
        raw_req = req_obj.get("data") if req_obj else (obj.get("requestParameters") if isinstance(obj, dict) else None)
        if isinstance(raw_req, dict):
            req_data = raw_req
        elif isinstance(raw_req, str) and "{" in raw_req:
            try:
                p_req = json.loads(raw_req, strict=False)
                if isinstance(p_req, dict):
                    req_data = p_req
            except ValueError:
                pass
        cmd_raw = str(req_data.get("command") or _grab_escaped("command") or "").strip()
        cmd = _inc.mask(cmd_raw)[:4000] if cmd_raw else ""
        container = str(req_data.get("container") or _grab_escaped("container") or "").strip()
        cluster = str(req_data.get("cluster") or _grab_escaped("cluster") or "").strip()
        if "::" in cluster and "/" in cluster:
            cluster = cluster.rsplit("/", 1)[-1]
        src_ep = (obj.get("src_endpoint") if isinstance(obj, dict) and isinstance(obj.get("src_endpoint"), dict) else {}) or {}
        src_ip = str((obj.get("sourceIPAddress") if isinstance(obj, dict) else "") or src_ep.get("ip") or _grab_cloud("sourceIPAddress") or "").strip()
        cloud_obj = (obj.get("cloud") if isinstance(obj, dict) and isinstance(obj.get("cloud"), dict) else {}) or {}
        reg_val = ""
        if isinstance(obj, dict):
            reg_val = next((v for k, v in obj.items() if k.lower().endswith("region") and isinstance(v, str) and v), "")
        region = str(reg_val or cloud_obj.get("region") or _grab_cloud(r"[A-Za-z]*[Rr]egion") or "").strip()
        err = str((obj.get("errorCode") if isinstance(obj, dict) else "") or (obj.get("status_code") if isinstance(obj, dict) else "") or "").strip()

        parts = [f"Cloud API {ev_name or 'Event'}" + (f" ({svc_short})" if svc_short else "")]
        if container:
            parts.append(f"container={container}")
        if cluster:
            parts.append(f"cluster={cluster[:60]}")
        if user:
            parts.append(f"user {user[:70]}")
        if src_ip:
            parts.append(f"from {src_ip}")
        if region:
            parts.append(region)
        if err:
            parts.append(f"error={err}")
        for k, v in (("command", cmd), ("event", ev_name), ("service", svc_short),
                     ("container", container[:60]), ("cluster", cluster[:80]), ("user", user[:80]),
                     ("src_ip", src_ip), ("region", region), ("error", err[:60])):
            if v:
                fields[k] = v
        return " · ".join(parts), fields

    if not isinstance(obj, dict):
        return None

    # 3. Generic JSON log: extract semantic keys instead of dumping raw JSON braces
    flat = {}
    for k, v in obj.items():
        if isinstance(v, (str, int, float, bool)) and str(v).strip():
            flat[str(k).lower()] = str(v).strip()
        elif isinstance(v, dict):
            for sk, sv in v.items():
                if isinstance(sv, (str, int, float, bool)) and str(sv).strip():
                    flat.setdefault(str(sk).lower(), str(sv).strip())
    pick = lambda *ks: next((flat[k] for k in ks if flat.get(k)), "")
    cmd = pick("command", "cmd", "cmdline", "command_line", "commandline", "exe")
    msg = pick("message", "msg", "summary", "description", "detail")
    act = pick("action", "event", "operation", "event_type", "eventname", "type", "method")
    uri = pick("uri", "url", "path", "endpoint", "target")
    user = pick("user", "username", "user_name", "account", "actor", "principal")
    ip = pick("src_ip", "client_ip", "remote_addr", "source_ip", "ip")
    status = pick("status", "status_code", "http_status", "result", "level", "severity")
    parts, fields = [], {}
    if act and uri:
        parts.append(f"{act} {uri[:110]}")
    elif act:
        parts.append(act[:80])
    elif headline:
        parts.append(headline)
    if cmd:
        parts.append(f"cmd: {cmd[:130]}{'…' if len(cmd) > 130 else ''}")
    elif msg:
        parts.append(f"{msg[:130]}{'…' if len(msg) > 130 else ''}")
    if user:
        parts.append(f"user {user[:60]}")
    if ip:
        parts.append(f"from {ip}")
    if status:
        parts.append(f"status={status[:30]}")
    for k, v in (("action", act), ("command", cmd[:90]), ("uri", uri[:90]), ("user", user[:70]),
                 ("src_ip", ip), ("status", status[:30])):
        if v:
            fields[k] = v
    if parts:
        return " · ".join(parts), fields
    return None


_SHELL_B64_RE = re.compile(
    r"(?i)(?:echo(?:\s+-[neE]+)*|printf)\s+['\"]?([A-Za-z0-9+/_-]{12,}={0,2})['\"]?\s*\|\s*(?:openssl\s+(?:enc\s+-)?base64|base64)\s+(?:-[dD]|--decode)\b"
    r"|b64decode\s*\(\s*b?['\"]([A-Za-z0-9+/_-]{12,}={0,2})['\"]\s*\)"
)


def _decode_shell_b64(cmd):
    """Safely decode bounded Base64 payloads embedded in shell/Python commands (echo ... | base64 -d, b64decode)."""
    s = str(cmd or "")
    if not s or ("base64" not in s.lower() and "b64decode" not in s.lower()):
        return ""
    import base64 as _b64
    out = []
    for m in _SHELL_B64_RE.finditer(s):
        blob = (m.group(1) or m.group(2) or "").strip()
        if not blob or len(blob) > 87384:
            continue
        try:
            norm = blob.replace("-", "+").replace("_", "/")
            raw_b = _b64.b64decode(norm + "=" * (-len(norm) % 4), validate=True)
            txt = raw_b[:65536].decode("utf-8")
        except Exception:
            continue
        if txt and "\x00" not in txt and any(c.isalpha() for c in txt):
            printable = sum(1 for c in txt if c.isprintable() or c in "\r\n\t")
            if printable / len(txt) >= 0.9 and txt not in out:
                out.append(txt.strip())
    return " | ".join(out)


def _interpret_event(raw, host="", headline=""):
    """Turn a raw log record into a human-readable 1-line interpreted summary plus top canonical fields,
    using voyager.families and structured JSON interpreters so analysts never have to decipher raw XML/JSON first."""
    from voyager import families
    s = str(raw or "").strip()
    if not s:
        return str(headline or ""), {}
    if "{" in s:
        jres = _interpret_json_event(s, host=host, headline=headline)
        if jres is not None:
            return jres
    try:
        fam, got = families.read({"_raw": s})
    except Exception:
        fam, got = None, {}
    got = {k: str(v).strip() for k, v in (got or {}).items()
           if v not in (None, "", "-", "N/A", "0x0") and str(v).strip()}
    name = fam.name if fam is not None else ""
    fields = {}

    if name == "windows":
        eid = got.get("event_id", "")
        title = _WIN_EVENTS.get(eid, f"Windows Event {eid}" if eid else (headline or "Windows event"))
        subj = got.get("subject_account", "")
        if subj and got.get("subject_domain"):
            subj = f"{got['subject_domain']}\\{subj}"
        tgt = got.get("target_account", "")
        if tgt and got.get("target_domain"):
            tgt = f"{got['target_domain']}\\{tgt}"
        parts = [f"{title} (Event {eid})" if eid else title]
        if subj and tgt and subj.lower() != tgt.lower():
            parts.append(f"{subj} → {tgt}")
        elif tgt or subj:
            parts.append(f"account {tgt or subj}")
        if got.get("process"):
            proc = _short_proc(got["process"])
            parent = _short_proc(got.get("parent_process"))
            parts.append(f"via {parent} → {proc}" if parent else f"via {proc}")
        if got.get("command_line"):
            cmd = got["command_line"]
            parts.append(f"cmd: {cmd[:2000]}")
            fields["command"] = cmd[:2000]
        if got.get("script_block"):
            sb = got["script_block"]
            parts.append(f"script: {sb[:2000]}")
            fields["script_block"] = sb[:2000]
            if not fields.get("command"):
                fields["command"] = sb[:2000]
        if got.get("command_line") or got.get("script_block"):
            try:
                from voyager.analyzers.anomalies import powershell as _ps_mod
                if hasattr(_ps_mod, "is_powershell") and _ps_mod.is_powershell(
                    got.get("command_line") or got.get("script_block") or "", got.get("process") or ""
                ):
                    pa = _ps_mod.analyze(
                        got.get("command_line") or "",
                        process=got.get("process") or "",
                        parent_process=got.get("parent_process") or "",
                        script_block=got.get("script_block") or "",
                    )
                    if pa.get("summary"):
                        parts.append(f"PS: {pa['summary'][:300]}")
                        fields["ps_summary"] = pa["summary"][:300]
                    if pa.get("decoded"):
                        dec_txt = " | ".join(d.get("decoded") or "" for d in pa["decoded"] if d.get("decoded"))
                        if dec_txt:
                            parts.append(f"decoded: {dec_txt[:1500]}")
                            fields["ps_decoded"] = dec_txt[:1500]
                    if pa.get("severity") and pa["severity"] != "info":
                        fields["ps_severity"] = pa["severity"]
                    if pa.get("categories"):
                        fields["ps_categories"] = ", ".join(pa["categories"])
            except Exception:
                pass
        if got.get("file_path"):
            fp = got["file_path"]
            pol = got.get("policy_name") or ""
            parts.append(f"{pol + ' ' if pol else ''}file {fp[:180]}")
            fields["file_path"] = fp[:240]
            if got.get("rule_name"):
                fields["rule_name"] = got["rule_name"][:120]
            if got.get("file_hash"):
                fields["file_hash"] = got["file_hash"][:80]
        if got.get("task_name"):
            tn = got["task_name"]
            an = got.get("action_name") or ""
            parts.append(f"task {tn[:120]}" + (f" ({an[:100]})" if an else ""))
            fields["task_name"] = tn[:120]
            if an:
                fields["action_name"] = an[:120]
        if got.get("service"):
            parts.append(f"service {got['service']}")
        if got.get("src_ip"):
            parts.append(f"from {got['src_ip']}")
        if got.get("workstation"):
            parts.append(f"workstation {got['workstation']}")
        if got.get("object"):
            parts.append(f"object {got['object'][:80]}")
        for k in ("event_id", "subject_account", "target_account", "subject_logon_id", "target_logon_id",
                  "logon_type", "src_ip", "process", "parent_process", "service", "ticket_encryption", "workstation"):
            if got.get(k):
                fields[k] = _short_proc(got[k]) if k in ("process", "parent_process") else got[k][:90]
        return " · ".join(parts), fields

    if name == "http":
        method = got.get("method", "HTTP")
        uri = got.get("uri", "/")
        q = got.get("query", "")
        full_uri = f"{uri}?{q}" if q else uri
        status = got.get("status", "")
        parts = [f"{method} {full_uri[:140]}{'…' if len(full_uri) > 140 else ''}"]
        if status:
            parts.append(f"HTTP {status}")
        if got.get("client_ip"):
            parts.append(f"from {got['client_ip']}")
        if got.get("user"):
            parts.append(f"user {got['user']}")
        if got.get("host"):
            parts.append(f"host {got['host']}")
        if got.get("bytes_out"):
            parts.append(f"{got['bytes_out']} B")
        for k in ("method", "status", "client_ip", "host", "user", "bytes_out", "action"):
            if got.get(k):
                fields[k] = got[k][:90]
        return " · ".join(parts), fields

    if name == "unix":
        prog = got.get("program", "unix")
        act = got.get("action", "")
        parts = [f"{prog} {act}".strip()]
        if got.get("user") or got.get("target_user"):
            u = got.get("user", "")
            tu = got.get("target_user", "")
            parts.append(f"{u} → {tu}" if (u and tu and u != tu) else (u or tu))
        if got.get("command"):
            cmd = got["command"]
            parts.append(f"cmd: {cmd[:2000]}")
            dec = _decode_shell_b64(cmd)
            if dec:
                parts.append(f"decoded: {dec[:1500]}")
                fields["decoded_command"] = dec[:1500]
        if got.get("src_ip"):
            parts.append(f"from {got['src_ip']}")
        for k in ("program", "action", "user", "target_user", "src_ip", "command"):
            if got.get(k):
                fields[k] = got[k][:2000] if k == "command" else got[k][:100]
        return " · ".join(parts), fields

    if got:
        act = got.get("action") or got.get("operation") or got.get("op") or headline or name or "Event"
        parts = [str(act)]
        for k in ("user", "target_account", "subject_account", "src_ip", "dst_ip", "host", "url", "object",
                  "process", "command", "status", "signature", "category"):
            if got.get(k):
                v = got[k][:100]
                fields[k] = v
                if len(parts) < 5:
                    parts.append(f"{k}={v}")
        return " · ".join(parts), fields

    # Fallback when no family matched: headline + concise snippet
    clean = re.sub(r"\s+", " ", s)
    if headline and headline.lower() not in clean.lower():
        return f"{headline} · {clean[:150]}{'…' if len(clean) > 150 else ''}", {}
    return clean[:180] + ("…" if len(clean) > 180 else ""), {}


def _ep_headline(e, res):
    """A concise, plain-English headline telling the analyst what actually happened in episode e."""
    from voyager.analyzers.incident import episodes
    f = e["obj"]["f"]
    steps = episodes.steps_of(e)
    hosts = sorted({h for s in steps for h in s["hosts"]})
    if e["kind"] == "detection":
        title = f.get("title") or f.get("rule") or "Detection"
        if f.get("rule") == "ids.alert":
            sigs = [sig for sig in (e["obj"].get("sigs") or {}) if sig and sig != "(unreadable)"]
            sig = sigs[0] if sigs else (f.get("signature") or "")
            if sig:
                return f"IDS alert: {sig}"
        if e["creds"]:
            parts = []
            for r in e["creds"][:2]:
                acc = (r.get("account") or "").strip()
                parts.append(f"{r['n']} ({acc})" if acc else r["n"])
            more = f" +{len(e['creds']) - 2}" if len(e["creds"]) > 2 else ""
            return f"{title} — {', '.join(parts)}{more}"
        if hosts:
            more = f" +{len(hosts) - 1}" if len(hosts) > 1 else ""
            return f"{title} on {hosts[0]}{more}"
        return title

    trigger = _CHANGE_TRIGGER.get(f.get("rule"), f.get("title") or "Behaviour change")
    if f.get("rule") == "timeline.new" and "spike" in (f.get("title") or "").lower():
        trigger = "New source + spike"
    if e["inside"]:
        det_titles = list(dict.fromkeys(s["f"]["title"] for s in e["inside"]))
        shown = ", ".join(det_titles[:2]) + (f" +{len(det_titles) - 2}" if len(det_titles) > 2 else "")
        return f"{trigger} + {shown}"
    if isinstance(e.get("kinds"), list) and e["kinds"]:
        top = e["kinds"][0]
        fam = " · ".join(x for x in (top.get("fam"), top.get("action")) if x)
        if fam:
            return f"{trigger}: {fam}"
    c = (res.get("windows") or {}).get(f.get("id"))
    if c and c.get("drivers"):
        top_drv = c["drivers"][0]["value"]
        more = f" (+{len(c['drivers']) - 1})" if len(c["drivers"]) > 1 else ""
        return f"{trigger} driven by {top_drv}{more}"
    return f"{trigger} in {e['source']}"


_NUM_ARRAY_RE = re.compile(r"\[(?:\s*-?\d+(?:\.\d+)?\s*,){12,}[^\]]*\]")
_SUMMARY_FIELD_PRIO = (
    "command", "user", "parent", "event_id", "method", "uri", "url", "status", "host",
    "client_ip", "src_ip", "target_account", "subject_account", "process", "object",
    "component", "level", "message",
)


def _compact_field_val(k, v):
    s = re.sub(r"\s+", " ", str(v or "")).strip()
    if not s:
        return ""
    s = _NUM_ARRAY_RE.sub("[…numeric array…]", s)
    limit = 260 if k == "command" else 140
    return (s[:limit - 1] + "…") if len(s) > limit else s


def _clean_who_text(who):
    """Strip synthetic K## references from narrative 'who' phrases (e.g. 'password K121' -> 'mapped password')."""
    s = re.sub(r"\bpassword\s+of\s+([^,(]+?)\s*\(\s*K\d+\s*\)", r"password of \1", str(who or ""), flags=re.I)
    s = re.sub(r"\bpassword\s+K\d+\b", "mapped password", s, flags=re.I)
    return s


def _ep_summary(e, res, amount_text):
    """A crisp plain-English sentence contextualizing what occurred in episode e (never dumping multi-KB debug blobs)."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import episodes, story
    f = e["obj"]["f"]
    steps = episodes.steps_of(e)
    hosts = sorted({h for s in steps for h in s["hosts"]})
    if e["kind"] == "change":
        who = _clean_who_text(story._who(f))
        c = (res.get("windows") or {}).get(f.get("id"))
        bits = [f"{amount_text} for {who} in {e['source']}"]
        if f.get("rule") == "timeline.new":
            bits[0] += " (first time seen in this source)"
        elif f.get("rule") == "timeline.back":
            bits[0] += " (returned after silence)"
        elif f.get("rule") == "timeline.offhours":
            bits[0] += " (unusual hours of day)"
        elif f.get("rule") in ("timeline.spike", "timeline.volume"):
            bits[0] += " (sharp activity peak)"
        if isinstance(e.get("kinds"), list) and e["kinds"]:
            top = e["kinds"][0]
            fam_name = str(top.get("fam") or "").lower()
            fam = " · ".join(x for x in (top.get("fam"), top.get("action")) if x)
            top_fields = dict(top.get("fields") or {})
            # Upgrade older PROCTITLE-truncated commands in auditd JSON kinds from the raw EXECVE record
            if top.get("raw") and ('"EXECVE"' in str(top["raw"]) or '"SYSCALL"' in str(top["raw"])):
                j_res = _interpret_json_event(str(top["raw"]))
                if j_res and j_res[1].get("command"):
                    top_fields["command"] = j_res[1]["command"]
                    if j_res[1].get("user"):
                        top_fields.setdefault("user", j_res[1]["user"])
                    if j_res[1].get("parent"):
                        top_fields.setdefault("parent", j_res[1]["parent"])
            if fam_name == "windows" or top_fields.get("event_id"):
                ev_bits = []
                for k_item in e["kinds"][:3]:
                    kf = k_item.get("fields") or {}
                    eid = str(kf.get("event_id") or k_item.get("action") or "").strip()
                    if not eid:
                        continue
                    ename = _WIN_EVENTS.get(eid, f"Event {eid}")
                    ev_bits.append(f"Event {eid} {ename} ({int(k_item.get('n') or 0):,}×)")
                if ev_bits:
                    bits.append("top Windows events: " + ", ".join(ev_bits))
            elif fam_name == "http":
                meth = top_fields.get("method") or top.get("action") or "HTTP"
                uri = top_fields.get("uri") or top_fields.get("url") or ""
                st = top_fields.get("status") or ""
                ip = top_fields.get("client_ip") or top_fields.get("src_ip") or ""
                h_bits = [f"{meth} {_compact_field_val('uri', uri)}".strip()]
                if st:
                    h_bits.append(f"HTTP {st}")
                if ip:
                    h_bits.append(f"from {ip}")
                bits.append("top activity " + " · ".join(x for x in h_bits if x))
            else:
                prio_keys = [k for k in _SUMMARY_FIELD_PRIO if top_fields.get(k)]
                other_keys = [k for k in sorted(top_fields) if k not in prio_keys and k not in ("bytes_in", "bytes_out") and top_fields.get(k)]
                chosen = (prio_keys + other_keys)[:4]
                flds = ", ".join(f"{k}={_compact_field_val(k, top_fields[k])}" for k in chosen if _compact_field_val(k, top_fields[k]))
                if fam:
                    bits.append(f"top activity {fam}" + (f" ({flds})" if flds else ""))
        lg_in = inc._logons_in(res, f)
        if lg_in:
            bits.append(f"logons in window: {lg_in}")
        if c and c.get("drivers"):
            drvs = ", ".join(f"{d['value']} ({d['inn']} in window)" for d in c["drivers"][:3])
            bits.append(f"driven by {drvs}")
        if e["inside"]:
            bits.append("includes " + ", ".join(dict.fromkeys(s["f"]["title"] for s in e["inside"])))
        return "; ".join(bits) + "."

    parts = [f"{amount_text} in {e['source']}"]
    if hosts:
        parts.append("on " + ", ".join(hosts[:3]) + (f" (+{len(hosts) - 3})" if len(hosts) > 3 else ""))
    if e["obj"]["patterns"]:
        g = e["obj"]["patterns"][0]
        n = g.get("distinct", len(g["items"]))
        sample = g["items"][0][0] if n == 1 else g["pattern"]
        where = f" {g['where']}" if g.get("where") else ""
        parts.append(f"matched {sample}{where}")
    elif f.get("detail"):
        parts.append(str(f["detail"]))
    return " · ".join(parts)


def _structured_kinds(e):
    """Structured semantic event kinds for an episode (or {'old': ...} for legacy pulls)."""
    if not e.get("kinds"):
        return []
    if isinstance(e["kinds"], dict):
        return {"old": [[t, raw] for t, raw in (e["kinds"].get("old") or [])]}
    out = []
    for k in e["kinds"]:
        early = k.get("t") is not None and e.get("t") is not None and k["t"] < e["t"]
        out.append({
            "n": int(k.get("n") or 0),
            "first": k.get("first"),
            "last": k.get("last"),
            "sig": str(k.get("sig") or ""),
            "fam": str(k.get("fam") or ""),
            "action": str(k.get("action") or ""),
            "role": str(k.get("role") or ""),
            "fields": {str(fk): str(fv) for fk, fv in sorted((k.get("fields") or {}).items())},
            "raw": str(k.get("raw") or ""),
            "t": k.get("t"),
            "early": bool(early),
        })
    return out


def _structured_detections(e):
    """Structured detections inside an episode (deduplicated recurring rules, keeping full pattern evidence)."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import episodes
    steps = episodes.steps_of(e)
    seen = {}
    for s in steps:
        seen.setdefault((s["f"]["rule"], s["f"]["source"]), []).append(s)
    out = []
    for same in seen.values():
        s0 = same[0]
        f = s0["f"]
        pats = []
        for g in s0["patterns"]:
            n = g.get("distinct", len(g["items"]))
            pats.append({
                "pattern": g["pattern"],
                "where": g.get("where") or "",
                "count": int(g["count"]),
                "first": g.get("first"),
                "distinct": int(n),
                "example": bool(g.get("example")),
                "items": [[p, int(c), t] for p, c, t in g["items"]],
            })
        rec = None
        if len(same) > 1:
            rec = {
                "more": len(same) - 1,
                "t0": same[1]["f"]["t0"],
                "t1": max(x["f"]["t1"] or x["f"]["t0"] for x in same),
                "events": sum(int(x["f"]["count"]) for x in same[1:]),
            }
        out.append({
            "id": f.get("id") or "",
            "rule": f["rule"],
            "title": f["title"],
            "phase": s0["phase"],
            "phase_label": inc._phase(s0),
            "sev": f.get("sev") or "low",
            "amount": inc._amount(f),
            "t0": f.get("t0"),
            "t1": f.get("t1"),
            "hosts": list(s0["hosts"]),
            "detail": str(f.get("detail") or ""),
            "map_href": inc._map_href(f) if inc._has_map(s0) else "",
            "payloads_count": int(s0.get("payloads") or 0),
            "patterns": pats,
            "recurring": rec,
        })
    return out


def _all_indicators(res, model, ep):
    """Indicators from BOTH detections and change episodes (drivers & first-seen values), grouped by
    (episodes, type), so change-only pivots (like vault · audit) are never omitted."""
    from voyager.analyzers import incident as inc
    by = {}

    def add(typ, val, ep_id, t0, t1):
        k = (typ, str(val))
        d = by.setdefault(k, {"eps": set(), "ts": []})
        d["eps"].add(ep_id)
        for t in (t0, t1):
            if t is not None:
                d["ts"].append(t)

    for s in model["steps"]:
        en = s.get("n")
        if not en:
            continue
        for (typ, val), ts in s["ents"].items():
            for t in ts or [s["f"].get("t0")]:
                add(typ, val, en, t, None)
    for e in ep["all"]:
        if e["kind"] != "change":
            continue
        for k, shown in e["ents"].items():
            if k in e["linkable"] or k in e["drivers"]:
                add(k[0], shown, e["n"], e["t"], e["t1"])

    groups = {}
    for (typ, v), d in by.items():
        eps = tuple(sorted(d["eps"], key=inc._natural))
        g = groups.setdefault((eps, typ), [None, None, []])
        for t in d["ts"]:
            g[0] = t if g[0] is None or t < g[0] else g[0]
            g[1] = t if g[1] is None or t > g[1] else g[1]
        g[2].append(v)
    rows = []
    for (eps, typ), (a, b, vs) in groups.items():
        rows.append({
            "episodes": list(eps),
            "typ": typ,
            "first": a,
            "last": b,
            "values": sorted(vs, key=inc._natural),
        })
    return sorted(rows, key=lambda r: (r["first"] is None, r["first"] or 0, r["episodes"], r["typ"]))


def _structured_actions(model):
    """Kill-chain ordered recommended actions with explicit episode IDs and hosts so the UI can filter out
    baseline/marked noise dynamically."""
    from voyager.analyzers import incident as inc
    out = []
    for p in model["phases"]:
        eps = list(dict.fromkeys(str(s["n"]) for s in p["steps"] if "n" in s))
        hosts = sorted({h for s in p["steps"] for h in s["hosts"]})
        out.append({
            "phase": p["key"],
            "label": p["label"],
            "tech": p["tech"],
            "episodes": eps,
            "hosts": hosts,
            "text": p["action"],
        })
    if model["context"]:
        eps = list(dict.fromkeys(str(s["n"]) for s in model["context"] if "n" in s))
        out.append({
            "phase": "follow",
            "label": inc.PHASE["follow"][1],
            "tech": "",
            "episodes": eps,
            "hosts": [],
            "text": (inc.PHASE["follow"][3].replace("the steps above", "the detections above")
                     if model["steps"] else "Confirm whether they are expected changes."),
        })
    return out


def _short_list(items, limit=3):
    items = [str(x) for x in (items or ()) if x]
    if not items:
        return ""
    head = ", ".join(items[:limit])
    return f"{head} (+{len(items) - limit} more)" if len(items) > limit else head


def _fmt_utc_short(t):
    if t is None:
        return ""
    from voyager.analyzers.anomalies.report import utc
    return str(utc(t))[:16] + " UTC"


def _structured_answers(res, model, ep, account_profiles=None, cmd_ids_links=None, assessment=None):
    """Structured Forest-level executive answers (Compromise vs. Log Leaks, How it started, Commands, Credentials,
    Logons, Exfil, IDS): carries both the legacy plain-text summary (`text`) and scannable card fields
    (`headline`, `metrics`, `bullets`, `episodes`, `extra_episodes`) so analysts never face walls of FQDNs."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr
    steps = model["steps"]
    lg = res.get("logons")
    ids = [x for x in steps if x["f"]["rule"] == "ids.alert"]
    found = [x for x in steps if x not in ids]
    cmds = [x for x in found if inc.is_command_step(x)]
    sys_changes = [x for x in found if x["phase"] in ("execution", "persistence") and not inc.is_command_step(x)]
    creds = [x for x in found if inc.is_cred_disclosure_step(x)]
    if "creds" in model and not any(r.get("verdict") == cr.CLEAR for r in (model.get("creds") or [])):
        creds = []
    exfil = [x for x in found if x["phase"] == "exfil"]

    ep_map = {
        "How it started": [ep["start"]["n"]] if ep.get("start") else [],
        "Commands": list(dict.fromkeys(s["n"] for s in cmds if "n" in s)),
        "System / directory changes": list(dict.fromkeys(s["n"] for s in sys_changes if "n" in s)),
        "Credentials in clear": list(dict.fromkeys(s["n"] for s in creds if "n" in s)),
        "Logons": list(dict.fromkeys(s["n"] for s in steps if s["f"].get("cat") == "logon" and "n" in s)),
        "Data taken out": list(dict.fromkeys(s["n"] for s in exfil if "n" in s)),
        "IDS alerts": list(dict.fromkeys(s["n"] for s in ids if "n" in s)),
    }
    sev_map = {
        "How it started": "info",
        "Commands": "high",
        "System / directory changes": "high" if any(s["f"].get("sev") == "high" for s in sys_changes) else "warn",
        "Credentials in clear": "high",
        "Logons": "warn" if (lg and lg.get("after")) else "info",
        "Data taken out": "high",
        "IDS alerts": "warn",
        "Not fully checked": "warn",
        "Not seen": "muted",
        "Result": "muted",
    }

    def build_card(label, text):
        if label == "How it started":
            s = ep.get("start")
            if s is None:
                rest = [e for e in ep["all"] if e["t"] is not None and e["state"] != "base"] or \
                    [e for e in ep["all"] if e["t"] is not None]
                if not rest:
                    return {"headline": "Initial access not established", "metrics": [], "bullets": [{"k": "Status", "v": "No timestamped episodes"}]}
                r0 = rest[0]
                return {
                    "headline": f"Earliest signal: {r0['n']} — {_ep_headline(r0, res)}",
                    "metrics": [_fmt_utc_short(r0["t"]), "Unlinked", r0.get("source") or ""],
                    "bullets": [{"k": "Initial access", "v": "Not established — no episodes share a linking entity"}],
                }
            info = inc.entry_assessment(ep)
            after = info["after"]
            entry = info["mechanism"]
            metrics = [x for x in (_fmt_utc_short(s["t"]), s.get("source") or "") if x]
            bullets = []
            if entry is not None and info["verified"]:
                metrics.append(f"Probable entry · +{len(after)} follow-up")
                if entry is not s["obj"]:
                    bullets.append({"k": "Entry detection", "v": f"{inc.mask(entry['f']['title'])} at {_fmt_utc_short(entry['f']['t0'])}"})
            elif entry is not None:
                metrics.append("Initial access: Unverified mechanism")
                bullets.append({"k": "Suspected mechanism", "v": f"{inc.mask(entry['f']['title'])} (success not established by independent evidence)"})
            else:
                metrics.append("Initial access: Not established")
                if "kerb.kerberoast" in info["open_rules"]:
                    bullets.append({"k": "Initial access", "v": "The first linked activity was a burst of service-ticket requests; the logs do not establish how access was obtained."})
                else:
                    bullets.append({"k": "Initial access", "v": f"No proven entry detection opens {s['n']}"})
            drvs = [s["ents"][k] for k in sorted(s.get("drivers") or ()) if k in s.get("ents", {})]
            if not drvs:
                drvs = [v for k, v in sorted(s.get("ents", {}).items()) if k in s.get("linkable", ())]
            if drvs:
                bullets.append({"k": f"Key drivers ({len(drvs)})", "v": _short_list(drvs, 3)})
            extra = [e["n"] for e in (ep.get("threads") or ())]
            if extra:
                metrics.append(f"{len(extra)} other chain(s)")
            return {
                "headline": f"First signal: {s['n']} — {_ep_headline(s, res)}",
                "metrics": metrics,
                "bullets": bullets,
                "extra_episodes": extra,
            }

        if label == "Commands" and cmds:
            hosts = sorted({h for s in cmds for h in s["hosts"]})
            titles = ", ".join(dict.fromkeys(s["f"]["title"] for s in cmds))
            t0, t1 = inc._span(cmds)
            by_ch = {"run": [], "req": [], "log": []}
            for s in cmds:
                for g in s["patterns"]:
                    w = g.get("where") or ""
                    ch = "run" if w == "run as a process" else ("req" if w.startswith(("in ", "outside ")) else "log")
                    by_ch[ch].append(g)
            metrics, bullets = [], []
            for ch, lbl in (("run", "Executed"), ("req", "In HTTP requests"), ("log", "In logs")):
                gs = by_ch[ch]
                if not gs:
                    continue
                tot = sum(g["count"] for g in gs)
                metrics.append(f"{tot:,} {lbl.lower()}")
                top = max(gs, key=lambda g: g["count"])
                pat = top["items"][0][0] if top.get("distinct", len(top["items"])) == 1 else top["pattern"]
                if not inc._is_raw_event_template(pat):
                    pat_s = pat if len(pat) <= 95 else (pat[:94] + "…")
                    more = f" (+{len(gs) - 1} other patterns)" if len(gs) > 1 else ""
                    where_s = f" [{top['where']}]" if ch == "req" and top.get("where") else ""
                    bullets.append({"k": f"{lbl} ({tot:,})", "v": f"{pat_s}{where_s}{more}"})
            if t0 is not None:
                metrics.append(_fmt_utc_short(t0)[:10] + (f" → {_fmt_utc_short(t1)[:10]}" if t1 and _fmt_utc_short(t1)[:10] != _fmt_utc_short(t0)[:10] else ""))
            if hosts:
                bullets.append({"k": f"Hosts ({len(hosts)})", "v": _short_list(hosts, 3)})
            if cmd_ids_links:
                c_bits = [f"{lk['cmd_ep']} ({lk['binary']}) ↔ {lk['ids_ep']} ({lk['via']})" for lk in cmd_ids_links[:3]]
                if len(cmd_ids_links) > 3:
                    c_bits.append(f"+{len(cmd_ids_links) - 3} more")
                bullets.append({"k": "Correlated with Suricata", "v": "; ".join(c_bits)})
            scope = f"on {hosts[0]}" if len(hosts) == 1 else (f"across {len(hosts)} hosts" if hosts else "")
            return {"headline": f"{titles} {scope}".strip(), "metrics": metrics, "bullets": bullets}

        if label == "System / directory changes" and sys_changes:
            hosts = sorted({h for s in sys_changes for h in s["hosts"]})
            by_title = {}
            for s in sys_changes:
                ttl = s["f"]["title"]
                cnt = int(s["f"].get("count") or len(s.get("events") or ()) or 1)
                by_title[ttl] = by_title.get(ttl, 0) + cnt
            t0, t1 = inc._span(sys_changes)
            tot_ev = sum(by_title.values())
            metrics = [f"{tot_ev:,} event(s)"]
            if t0 is not None:
                metrics.append(_fmt_utc_short(t0)[:10] + (f" → {_fmt_utc_short(t1)[:10]}" if t1 and _fmt_utc_short(t1)[:10] != _fmt_utc_short(t0)[:10] else ""))
            bullets = [{"k": ttl, "v": f"{cnt:,} event(s)"} for ttl, cnt in by_title.items()]
            if hosts:
                bullets.append({"k": f"Hosts ({len(hosts)})", "v": _short_list(hosts, 4)})
            det_head = ", ".join(f"{ttl} ×{cnt:,}" for ttl, cnt in by_title.items())
            scope = f"on {hosts[0]}" if len(hosts) == 1 else (f"across {len(hosts)} hosts" if hosts else "")
            return {"headline": f"{det_head} {scope}".strip(), "metrics": metrics, "bullets": bullets}

        if label == "Credentials in clear" and creds:
            rows = model.get("creds") or []
            clear_rows = [r for r in rows if r["verdict"] == cr.CLEAR]
            if "creds" in model and not clear_rows:
                return None
            non_clear = {}
            for r in rows:
                if r["verdict"] != cr.CLEAR:
                    non_clear[r["verdict"]] = non_clear.get(r["verdict"], 0) + 1
            hosts = sorted({h for r in clear_rows for h in r["hosts"]}) or sorted({h for s in creds for h in s["hosts"]})
            accts = list(dict.fromkeys(r["account"] for r in clear_rows if r.get("account")))
            metrics = [f"{len(clear_rows)} in clear"]
            for v, n in sorted(non_clear.items(), key=lambda kv: -kv[1])[:3]:
                metrics.append(f"{n} {v}")
            bullets = []
            if accts:
                bullets.append({"k": f"Accounts ({len(accts)})", "v": _short_list(accts, 4)})
            if hosts:
                bullets.append({"k": f"Hosts ({len(hosts)})", "v": _short_list(hosts, 3)})
            t0, _ = inc._span(creds)
            if t0 is not None:
                bullets.append({"k": "First seen", "v": _fmt_utc_short(t0)})
            return {"headline": f"{len(clear_rows)} clear credential(s) disclosed", "metrics": metrics, "bullets": bullets}

        if label == "Logons" and lg and lg["analysis"]["logons"]:
            an = lg["analysis"]
            tot = an["logons"]
            ok = (an.get("totals") or {}).get("success", 0)
            fail = max(0, tot - ok)
            accts_list = an.get("accounts") or []
            locked_accts = sorted({a["account"] for a in accts_list if a.get("locked")})
            locked_hosts = sorted({(a.get("target_host") or a.get("target") or "") for a in accts_list
                                   if a.get("locked") and (a.get("target_host") or a.get("target"))})
            locked_ev_cnt = sum(int(a.get("locked") or 0) for a in accts_list)
            after_list = lg.get("after") or []
            metrics = [f"{tot:,} total", f"{ok:,} OK", f"{fail:,} failed"]
            if locked_accts:
                metrics.append(f"{len(locked_accts)} locked account" + ("" if len(locked_accts) == 1 else "s"))
            if after_list:
                metrics.append(f"{len(after_list)} logon(s) after failure")
            bullets = []
            if locked_accts:
                lk_detail = _short_list(locked_accts, 3)
                if locked_hosts:
                    lk_detail += f" ({locked_ev_cnt:,} lockout event(s) on {_short_list(locked_hosts, 3)})"
                elif locked_ev_cnt:
                    lk_detail += f" ({locked_ev_cnt:,} lockout event(s))"
                bullets.append({"k": "Locked", "v": lk_detail})
            if after_list:
                a0 = after_list[0]
                more_a = f" (+{len(after_list) - 1} more)" if len(after_list) > 1 else ""
                bullets.append({
                    "k": "Succeeded after failure",
                    "v": f"{a0['account']} on {a0.get('host') or 'unknown'} from {a0.get('src') or '?'} "
                         f"after {a0.get('failed', 0):,} failed ({_fmt_utc_short(a0.get('t'))}){more_a}",
                })
            # Top failing (account @ host) rows with failure codes & auth protocol for fast digging
            from voyager.analyzers.incident import logons as _lg_mod
            failing = sorted((a for a in accts_list if _lg_mod.failed(a) > 0),
                             key=lambda a: (-(1 if a.get("locked") else 0), -_lg_mod.failed(a)))
            if failing:
                top_bits = []
                for a in failing[:3]:
                    h = a.get("target_host") or a.get("target") or "?"
                    codes = _lg_mod._failure_codes(a)
                    code_s = f" [{codes[0][0]}]" if codes else ""
                    top_bits.append(f"{a['account']}@{h}: {_lg_mod.failed(a):,} failed{code_s}")
                if len(failing) > 3:
                    top_bits.append(f"+{len(failing) - 3} more")
                bullets.append({"k": "Top failure targets", "v": "; ".join(top_bits)})
            # Highlight what the compromised / busiest account actually logged into & checked
            profs = account_profiles if account_profiles is not None else _account_profiles(res, model, ed=None)
            focus = next((p for p in profs if p.get("is_compromised") and p.get("total")), None) or (profs[0] if profs else None)
            if focus and focus.get("total"):
                t_bits = [f"{t['label']} ({t['ok']:,} OK" + (f", {t['bad']:,} fail" if t["bad"] else "") + ")"
                          for t in (focus.get("targets") or [])[:3]]
                if len(focus.get("targets") or []) > 3:
                    t_bits.append(f"+{len(focus['targets']) - 3} more")
                acc_parts = []
                if t_bits:
                    acc_parts.append(f"{focus['ok']:,} OK across {len(focus.get('targets') or [])} target(s): " + ", ".join(t_bits))
                src_bits = [f"{s} ({n:,})" for s, n in (focus.get("top_sources") or [])[:2]]
                if src_bits:
                    acc_parts.append("from " + ", ".join(src_bits))
                prog_bits = [p for p, _ in (focus.get("top_programs") or [])[:2]]
                if prog_bits:
                    acc_parts.append("via " + ", ".join(prog_bits))
                hs = focus.get("hourly_summary") or {}
                if hs.get("peak_total") and hs.get("active_hours"):
                    acc_parts.append(f"peak {hs['peak_total']:,}/hr (avg {hs['avg_per_hour']:,}/hr over {hs['active_hours']}h)")
                if acc_parts:
                    bullets.append({"k": f"What {focus['account']} accessed", "v": " · ".join(acc_parts)})
                act_bits = []
                for a in (focus.get("actions") or [])[:4]:
                    lbl_a = a.get("action") or a.get("fam") or a.get("sig") or "event"
                    obj_s = f" [{a['objects'][0]}]" if a.get("objects") else ""
                    act_bits.append(f"{a['source']}: {lbl_a}{obj_s} ({a['count']:,})")
                if not act_bits:
                    for s in (focus.get("activity_sources") or [])[:4]:
                        act_bits.append(f"{s['source']} ({s['events']:,})")
                if act_bits:
                    bullets.append({"k": "Cross-log activity", "v": "; ".join(act_bits)})
            if not bullets:
                bullets.append({"k": "Summary", "v": text[:220] + ("…" if len(text) > 220 else "")})
            return {"headline": f"{tot:,} authentication events ({fail:,} failed)", "metrics": metrics, "bullets": bullets}

        if label == "IDS alerts" and ids:
            sigs = {}
            for x in ids:
                for sig, c in x["sigs"].items():
                    sigs[sig] = sigs.get(sig, 0) + c
            ranked = sorted(sigs.items(), key=lambda kv: -kv[1])
            tot = sum(sigs.values())
            bullets = [{"k": f"{c:,}x", "v": sig} for sig, c in ranked[:4]]
            if len(ranked) > 4:
                bullets.append({"k": "More", "v": f"+{len(ranked) - 4} other signatures"})
            if cmd_ids_links:
                c_bits = [f"{lk['ids_ep']} ↔ {lk['cmd_ep']} ({lk['binary']} via {lk['via']})" for lk in cmd_ids_links[:3]]
                if len(cmd_ids_links) > 3:
                    c_bits.append(f"+{len(cmd_ids_links) - 3} more")
                bullets.append({"k": "Matched process commands", "v": "; ".join(c_bits)})
            return {"headline": f"{tot:,} IDS alert(s) across {len(ranked)} signature(s)",
                    "metrics": [f"{tot:,} alerts", f"{len(ranked)} signatures"], "bullets": bullets}

        return {"headline": "", "metrics": [], "bullets": []}

    out = []
    # 0. Lead Executive Card: Compromise vs. Passive Log Leaks & Blast Radius (Release 18.23)
    if assessment and (assessment.get("summary") or {}).get("has_findings"):
        sm = assessment["summary"]
        n_comp = int(sm.get("compromise_count") or 0)
        n_risk = int(sm.get("at_risk_count") or 0)
        n_leak = int(sm.get("log_leak_count") or 0)
        n_br = len(assessment.get("blast_radius") or [])
        a_sev = "high" if n_comp else ("medium" if n_risk else "info")
        if n_comp:
            a_head = (
                f"{n_comp} likely compromise indicator(s)"
                + (f" · {n_risk} at-risk" if n_risk else "")
                + (f" · {n_leak} passive log leak(s)" if n_leak else "")
            )
        elif n_risk:
            a_head = (
                f"No confirmed compromise · {n_risk} at-risk exposure(s) to verify"
                + (f" · {n_leak} passive log leak(s)" if n_leak else "")
            )
        else:
            a_head = f"No active compromise seen · {n_leak} passive log hygiene leak(s)"
        a_metrics = []
        if n_comp:
            a_metrics.append(f"{n_comp} likely compromise")
        if n_risk:
            a_metrics.append(f"{n_risk} at-risk")
        if n_leak:
            a_metrics.append(f"{n_leak} log hygiene leak(s)")
        if n_br:
            a_metrics.append(f"{n_br} asset(s) in blast radius")
        a_bullets = []
        comp_items = [b for b in (assessment.get("blast_radius") or []) if b.get("tier") == "compromise"]
        risk_items = [b for b in (assessment.get("blast_radius") or []) if b.get("tier") == "at_risk"]
        if comp_items:
            a_bullets.append({
                "k": "Likely compromised",
                "v": _short_list([
                    f"{b['asset']} ({b['kind']}: {b['reasons'][0]})" if b.get("reasons") else b["asset"]
                    for b in comp_items
                ], 3),
            })
        if risk_items:
            a_bullets.append({
                "k": "At risk (verify)",
                "v": _short_list([
                    f"{b['asset']} ({b['reasons'][0]})" if b.get("reasons") else b["asset"]
                    for b in risk_items
                ], 3),
            })
        if n_leak:
            leak_srcs = list(dict.fromkeys(
                s for c in (assessment.get("credentials") or [])
                if c.get("tier") == "log_leak" for s in (c.get("sources") or [])
            ))
            a_bullets.append({
                "k": "Log hygiene only",
                "v": f"{n_leak} secret(s)/token(s) in internal telemetry with no observed abuse"
                     + (f" ({_short_list(leak_srcs, 2)})" if leak_srcs else ""),
            })
        gaps = assessment.get("blind_spots") or []
        if gaps:
            a_bullets.append({"k": "Verification gap", "v": gaps[0]})
        a_eps = list(dict.fromkeys(
            e for b in (assessment.get("blast_radius") or []) for e in (b.get("episodes") or [])
        ))[:8]
        out.append({
            "key": "assessment",
            "label": "Compromise vs. Log Leaks",
            "sev": a_sev,
            "text": a_head,
            "headline": a_head,
            "metrics": a_metrics,
            "bullets": a_bullets,
            "episodes": a_eps,
            "extra_episodes": [],
        })
    for label, text in inc.summary(res, model):
        card = build_card(label, text)
        if card is None:
            continue
        out.append({
            "key": label.lower().replace(" ", "_"),
            "label": label,
            "text": text,
            "headline": card.get("headline") or "",
            "metrics": card.get("metrics") or [],
            "bullets": card.get("bullets") or [],
            "extra_episodes": card.get("extra_episodes") or [],
            "episodes": ep_map.get(label, []),
            "sev": sev_map.get(label, "info"),
        })
    return out


_LOGON_ONLY_ACTIONS = frozenset({
    "logon", "logoff", "connect", "disconnect", "4624", "4625", "4634", "4647", "4776", "4771",
})
_OBJECT_FIELDS = (
    "object", "url", "uri", "path", "command_line", "process", "service", "query",
    "table", "database", "share", "operation", "dst_host", "dst_ip", "target_host", "component",
)


_GENERIC_BARE_ACCTS = frozenset({
    "admin", "administrator", "root", "user", "guest", "system", "service", "test", "default",
    "support", "info", "mail", "noreply", "sa", "postgres", "mysql", "oracle", "ubuntu", "ec2-user",
})


def _bare_acct(name):
    s = str(name or "").strip().lower()
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if "@" in s:
        s = s.split("@", 1)[0]
    return s


def _same_acct(a, b):
    """True when two account spellings refer to the same identity (exact match, or same user with/without
    DOMAIN\\ or @domain prefix/suffix, never cross-matching two different domains or generic system names)."""
    sa = str(a or "").strip().lower()
    sb = str(b or "").strip().lower()
    if not sa or not sb or sa == "not named" or sb == "not named":
        return False
    if sa == sb:
        return True
    ba, bb = _bare_acct(sa), _bare_acct(sb)
    if not ba or ba != bb or len(ba) < 3 or ba in _GENERIC_BARE_ACCTS:
        return False
    # Never match two distinct qualified domains (DOM1\u vs DOM2\u or u@a.com vs u@b.com);
    # allow NetBIOS DOMAIN\u <-> UPN u@domain.example when domain root matches.
    da = sa.rsplit("\\", 1)[0] if "\\" in sa else (sa.split("@", 1)[1] if "@" in sa else "")
    db = sb.rsplit("\\", 1)[0] if "\\" in sb else (sb.split("@", 1)[1] if "@" in sb else "")
    if da and db and da != db:
        if ("." in da and "." in db) or da.split(".", 1)[0] != db.split(".", 1)[0]:
            return False
    return True


def _mask_excerpt(raw, limit=360):
    from voyager.analyzers import incident as inc
    from voyager.analyzers.anomalies import rules
    s = re.sub(r"\s+", " ", inc.mask(rules._text(str(raw or "")))).strip()
    return (s[:limit - 1] + "…") if len(s) > limit else s


def _query_account_activity(ed, profiles_by_low):
    """Enrich per-account profiles with cross-log activity from mapper.db:
      - activity_sources: every pulled log source mentioning the account + masked sample raw logs
      - actions: parsed kind/kind_fam actions & objects accessed (prioritizing non-logon activity)
      - co_entities: top co-occurring hosts/IPs/URLs/domains when the account is a mapped seed
    Read-only with short timeout so an active writer never stalls report generation."""
    if not ed or not profiles_by_low:
        return
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return
    from voyager.analyzers.incident import window

    # Map any account that is itself a mapped seed in case.json -> its (run_prefix, tag) scopes
    seed_scopes = {}
    case_path = Path(ed) / "case.json"
    if case_path.is_file():
        try:
            case_obj = json.loads(case_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            case_obj = {}
        bare_to_keys = {}
        for k in profiles_by_low:
            bare_to_keys.setdefault(k, set()).add(k)
            b = _bare_acct(k)
            if len(b) >= 3:
                bare_to_keys.setdefault(b, set()).add(k)
        for sd in case_obj.get("seeds") or []:
            sv = str(sd.get("value") or "").strip().lower()
            matched_keys = bare_to_keys.get(sv) or bare_to_keys.get(_bare_acct(sv))
            if not matched_keys:
                continue
            grp, gi, slug = sd.get("group"), sd.get("gi"), sd.get("slug")
            extra_g = [(eg.get("group"), eg.get("gi")) for eg in (sd.get("extra_groups") or ())
                       if isinstance(eg, dict) and eg.get("group") and eg.get("gi") is not None]
            for mk in matched_keys:
                if grp and gi is not None:
                    seed_scopes.setdefault(mk, []).append((f"groups/{grp}/raw/", str(gi)))
                elif slug:
                    seed_scopes.setdefault(mk, []).append((f"seeds/{slug}/raw/", ""))
                for eg_id, eg_i in extra_g:
                    seed_scopes.setdefault(mk, []).append((f"groups/{eg_id}/raw/", str(eg_i)))

    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not have:
            return
        run_src = window._sources(con, ed) if "ent" in have else {}

        def src_label(run):
            idx, st = run_src.get(run) or ("", "")
            if idx and st:
                return f"{idx} · {st}"
            return st or idx or run.rsplit("/", 1)[-1]

        # Build lookup aliases for each account (full lowercase + bare username if >=3 chars)
        acct_aliases = {}
        for k in profiles_by_low:
            als = {k}
            b = _bare_acct(k)
            if len(b) >= 3:
                als.add(b)
            acct_aliases[k] = sorted(als)

        for k, prof in profiles_by_low.items():
            als = acct_aliases[k]
            # 1. Cross-log sources & sample raw events from ent + ent_sample + sample_ev
            if "ent" in have:
                src_agg = {}
                ph = ",".join("?" * len(als))
                try:
                    rows = con.execute(
                        f"SELECT run, tag, typ, low, sum(n), min(tmin), max(tmax) "
                        f"FROM ent WHERE low IN ({ph}) GROUP BY run, tag, typ, low",
                        als,
                    ).fetchall()
                except sqlite3.Error:
                    rows = []
                # Also include seed's own runs from pt when the account is a mapped seed
                for pref, tg in seed_scopes.get(k) or ():
                    if "pt" in have:
                        try:
                            pt_rows = con.execute(
                                "SELECT run, nev, tmin, tmax FROM pt WHERE run LIKE ? AND tag = ?",
                                (pref + "%", tg),
                            ).fetchall()
                        except sqlite3.Error:
                            pt_rows = []
                        for run, nev, t0, t1 in pt_rows:
                            sl = src_label(run)
                            d = src_agg.setdefault(sl, {"source": sl, "events": 0, "t0": None, "t1": None,
                                                        "runs": set(), "ent_keys": set(), "samples": []})
                            d["events"] = max(d["events"], int(nev or 0))
                            if t0 is not None and (d["t0"] is None or t0 < d["t0"]):
                                d["t0"] = t0
                            if t1 is not None and (d["t1"] is None or t1 > d["t1"]):
                                d["t1"] = t1
                            d["runs"].add(run)
                for run, tg, typ, low, n, t0, t1 in rows:
                    sl = src_label(run)
                    d = src_agg.setdefault(sl, {"source": sl, "events": 0, "t0": None, "t1": None,
                                                "runs": set(), "ent_keys": set(), "samples": []})
                    d["events"] += int(n or 0)
                    if t0 is not None and (d["t0"] is None or t0 < d["t0"]):
                        d["t0"] = t0
                    if t1 is not None and (d["t1"] is None or t1 > d["t1"]):
                        d["t1"] = t1
                    d["runs"].add(run)
                    d["ent_keys"].add((run, tg, typ, low))

                ranked_srcs = sorted(src_agg.values(), key=lambda x: (-x["events"], x["source"]))[:15]
                if {"ent_sample", "sample_ev"} <= have:
                    for d in ranked_srcs:
                        seen_snip = set()
                        for run, tg, typ, low in list(d["ent_keys"])[:6]:
                            if len(d["samples"]) >= 3:
                                break
                            try:
                                srows = con.execute(
                                    "SELECT e.t, e.raw FROM ent_sample s JOIN sample_ev e ON e.id = s.ev "
                                    "WHERE s.run = ? AND s.tag = ? AND s.typ = ? AND s.low = ? ORDER BY e.t LIMIT 3",
                                    (run, tg, typ, low),
                                ).fetchall()
                            except sqlite3.Error:
                                srows = []
                            for st_t, sraw in srows:
                                if len(d["samples"]) >= 3:
                                    break
                                masked = _mask_excerpt(sraw, 360)
                                if not masked or masked in seen_snip:
                                    continue
                                seen_snip.add(masked)
                                sum_txt, _ = _interpret_event(masked)
                                d["samples"].append([st_t, sum_txt or "", masked])
                prof["activity_sources"] = [
                    {"source": d["source"], "events": d["events"], "t0": d["t0"], "t1": d["t1"], "samples": d["samples"]}
                    for d in ranked_srcs
                ]

            # 2. Parsed event kinds & actions from kind + kind_fam + sample_ev
            actions_by = {}

            def add_action(run, sig, n, t0, t1, fam, role, action, fl_json, sample_raw):
                sl = src_label(run)
                act = str(action or "").strip()
                fm = str(fam or "").strip()
                key = (sl, fm, act or sig)
                cur = actions_by.get(key)
                if cur is None:
                    cur = actions_by[key] = {
                        "source": sl, "fam": fm, "action": act, "role": str(role or ""),
                        "sig": str(sig or "")[:120], "count": 0, "t0": t0, "t1": t1,
                        "objects": [], "_obj_seen": set(), "summary": "", "sample_raw": "",
                    }
                cur["count"] += int(n or 0)
                if t0 is not None and (cur["t0"] is None or t0 < cur["t0"]):
                    cur["t0"] = t0
                if t1 is not None and (cur["t1"] is None or t1 > cur["t1"]):
                    cur["t1"] = t1
                try:
                    fl = json.loads(fl_json) if isinstance(fl_json, str) and fl_json else {}
                except ValueError:
                    fl = {}
                if isinstance(fl, dict):
                    for of in _OBJECT_FIELDS:
                        ov = str(fl.get(of) or "").strip()
                        if ov and ov.lower() not in cur["_obj_seen"] and len(cur["objects"]) < 5:
                            cur["_obj_seen"].add(ov.lower())
                            cur["objects"].append(f"{of}={ov[:90]}")
                if sample_raw and not cur["sample_raw"]:
                    masked = _mask_excerpt(sample_raw, 360)
                    cur["sample_raw"] = masked
                    sum_txt, _ = _interpret_event(masked)
                    cur["summary"] = sum_txt or ""

            if {"kind", "sample_ev"} <= have:
                # 2a. Seed's own runs: exact event kinds & actions for this account
                for pref, tg in seed_scopes.get(k) or ():
                    try:
                        if "kind_fam" in have:
                            krows = con.execute(
                                "SELECT k.run, k.sig, k.n, k.tmin, k.tmax, "
                                "COALESCE(f.fam,''), COALESCE(f.role,''), COALESCE(f.action,''), COALESCE(f.fields,''), "
                                "COALESCE(e.raw,'') "
                                "FROM kind k "
                                "LEFT JOIN kind_fam f ON f.run = k.run AND f.tag = k.tag AND f.sig = k.sig "
                                "LEFT JOIN sample_ev e ON e.id = k.ev "
                                "WHERE k.run LIKE ? AND k.tag = ? ORDER BY k.n DESC LIMIT 40",
                                (pref + "%", tg),
                            ).fetchall()
                        else:
                            krows = con.execute(
                                "SELECT k.run, k.sig, k.n, k.tmin, k.tmax, '', '', '', '', COALESCE(e.raw,'') "
                                "FROM kind k LEFT JOIN sample_ev e ON e.id = k.ev "
                                "WHERE k.run LIKE ? AND k.tag = ? ORDER BY k.n DESC LIMIT 40",
                                (pref + "%", tg),
                            ).fetchall()
                    except sqlite3.Error:
                        krows = []
                    for r_t in krows:
                        add_action(*r_t)

                # 2b. Any kind_fam row across all runs whose parsed fields name this account
                if "kind_fam" in have:
                    for al in als:
                        if len(al) < 3:
                            continue
                        try:
                            frows = con.execute(
                                "SELECT f.run, f.sig, COALESCE(k.n, 1), k.tmin, k.tmax, "
                                "COALESCE(f.fam,''), COALESCE(f.role,''), COALESCE(f.action,''), COALESCE(f.fields,''), "
                                "COALESCE(e.raw,'') "
                                "FROM kind_fam f "
                                "LEFT JOIN kind k ON k.run = f.run AND k.tag = f.tag AND k.sig = f.sig "
                                "LEFT JOIN sample_ev e ON e.id = k.ev "
                                "WHERE LOWER(f.fields) LIKE ? ORDER BY COALESCE(k.n, 1) DESC LIMIT 40",
                                (f'%"{al}"%',),
                            ).fetchall()
                        except sqlite3.Error:
                            frows = []
                        for r_t in frows:
                            add_action(*r_t)

            # Prioritize non-logon actions first so "what the account checked/did" is immediately visible!
            ranked_acts = sorted(
                actions_by.values(),
                key=lambda x: (
                    (x["action"].lower() in _LOGON_ONLY_ACTIONS),
                    -x["count"],
                    x["source"],
                ),
            )[:20]
            for a in ranked_acts:
                a.pop("_obj_seen", None)
            prof["actions"] = ranked_acts

            # 3. Co-occurring entities in this account's seed runs
            if "ent" in have and seed_scopes.get(k):
                co_agg = {}
                for pref, tg in seed_scopes[k]:
                    try:
                        crows = con.execute(
                            "SELECT typ, min(val), sum(n) FROM ent "
                            "WHERE run LIKE ? AND tag = ? AND typ IN ('host','ip','domain','url','path','email') "
                            "GROUP BY typ, low ORDER BY sum(n) DESC LIMIT 25",
                            (pref + "%", tg),
                        ).fetchall()
                    except sqlite3.Error:
                        crows = []
                    for typ, val, n in crows:
                        vl = str(val or "").strip()
                        if not vl or vl.lower() in als:
                            continue
                        ck = (typ, vl.lower())
                        cur = co_agg.get(ck)
                        if cur is None:
                            co_agg[ck] = {"typ": typ, "value": vl, "count": int(n or 0)}
                        else:
                            cur["count"] += int(n or 0)
                prof["co_entities"] = sorted(co_agg.values(), key=lambda x: (-x["count"], x["typ"], x["value"]))
    except sqlite3.Error:
        pass
    finally:
        con.close()


def _account_profiles(res, model, ed=None):
    """Build ONE unified forensic profile per unique account combining:
      - All authentication targets/hosts/DBs, sources, programs, OS users, privileges, auth methods, and grouped raw samples
      - Hourly logon baseline vs peak rate
      - Correlated listener/connection records
      - Cross-log actions & non-auth sources from mapper.db (what the account checked / accessed)."""
    from voyager.analyzers.incident import creds as cr, logons as _lg_mod
    lg = res.get("logons") or {}
    an = lg.get("analysis") or {}
    accts_raw = an.get("accounts") or []
    after_raw = lg.get("after") or []
    conns_raw = an.get("connections") or []

    clear_accts = {str(r.get("account") or "").strip().lower()
                   for r in (model.get("creds") or []) if r.get("verdict") == cr.CLEAR and r.get("account")}
    clear_bare = {_bare_acct(a) for a in clear_accts if len(_bare_acct(a)) >= 3}

    by = {}
    _lock_state = {}
    for a in accts_raw:
        acc = str(a.get("account") or "").strip()
        if not acc:
            continue
        low = acc.lower()
        p = by.get(low)
        if p is None:
            p = by[low] = {
                "account": acc,
                "is_compromised": False,
                "compromise_reasons": [],
                "ok": 0, "bad": 0, "locked": 0, "total": 0, "after_lock": False,
                "unlocked_after_lock": False,
                "first_t": None, "last_t": None,
                "targets": [],
                "_sources": Counter(), "_programs": Counter(), "_os_users": Counter(),
                "_via": Counter(), "_auth": Counter(), "_privileges": Counter(),
                "_sourcetypes": Counter(), "_hourly": {},
                "after_failures": [],
                "connections": [],
                "activity_sources": [],
                "actions": [],
                "co_entities": [],
            }
            _lock_state[low] = {"unmitigated": False, "unlocked": False}
        ok = int(a.get("success") or 0)
        bad = int(_lg_mod.failed(a))
        lk = int(a.get("locked") or 0)
        tot = int(a.get("attempts") or (ok + bad))
        p["ok"] += ok
        p["bad"] += bad
        p["locked"] += lk
        p["total"] += tot
        if a.get("success_after_lock"):
            p["after_lock"] = True
        if lk > 0:
            if a.get("unlocked_after_lock"):
                _lock_state[low]["unlocked"] = True
            else:
                _lock_state[low]["unmitigated"] = True
        ts = [t for t in (a.get("first_failure"), a.get("first_success"), a.get("last_failure"), a.get("last_success"))
              if t is not None]
        t0, t1 = (min(ts) if ts else None), (max(ts) if ts else None)
        if t0 is not None and (p["first_t"] is None or t0 < p["first_t"]):
            p["first_t"] = t0
        if t1 is not None and (p["last_t"] is None or t1 > p["last_t"]):
            p["last_t"] = t1

        for k_src, n in (a.get("sources") or []):
            p["_sources"][k_src] += int(n)
        for k_os, n in (a.get("os_users") or []):
            p["_os_users"][k_os] += int(n)
        for k_v, n in (a.get("via") or []):
            p["_via"][k_v] += int(n)
        # Programs, auth packages, privileges, and sourcetypes live on every grouped event record in a["groups"]
        t_progs, t_auth, t_priv, t_st = Counter(), Counter(), Counter(), Counter()
        for g in (a.get("groups") or []):
            gn = int(g.get("count") or 0)
            if not gn:
                continue
            if g.get("program"):
                t_progs[g["program"]] += gn
                p["_programs"][g["program"]] += gn
            if g.get("auth"):
                t_auth[g["auth"]] += gn
                p["_auth"][g["auth"]] += gn
            if g.get("privilege"):
                t_priv[g["privilege"]] += gn
                p["_privileges"][g["privilege"]] += gn
            if g.get("sourcetype"):
                t_st[g["sourcetype"]] += gn
                p["_sourcetypes"][g["sourcetype"]] += gn

        host = str(a.get("target_host") or "").strip()
        tgt = str(a.get("target") or "").strip()
        if host and tgt and tgt.lower() != host.lower():
            lbl = f"{host} / {tgt}"
        else:
            lbl = host or tgt or "(unnamed target)"
        codes = _lg_mod._failure_codes(a)
        groups_out = []
        sorted_grps = sorted(
            (a.get("groups") or []),
            key=lambda g: (g.get("result") == "success", -int(g.get("count") or 0)),
        )[:10]
        for g in sorted_grps:
            groups_out.append({
                "result": g.get("result") or "",
                "code": g.get("code") or "",
                "meaning": g.get("meaning") or "",
                "src_ip": g.get("src_ip") or "",
                "src_host": g.get("src_host") or "",
                "os_user": g.get("os_user") or "",
                "program": g.get("program") or "",
                "privilege": g.get("privilege") or "",
                "auth": g.get("auth") or "",
                "via": g.get("via") or "",
                "sourcetype": g.get("sourcetype") or "",
                "count": int(g.get("count") or 0),
                "first": g.get("first"),
                "last": g.get("last"),
                "raw": _mask_excerpt(g.get("raw") or "", 360),
            })
        p["targets"].append({
            "host": host, "target": tgt, "label": lbl,
            "ok": ok, "bad": bad, "locked": lk, "after_lock": bool(a.get("success_after_lock")),
            "via": _lg_mod._counted(a.get("via") or []),
            "os_users": _lg_mod._counted(a.get("os_users") or []),
            "programs": _lg_mod._counted(t_progs.most_common()),
            "auth": _lg_mod._counted(t_auth.most_common()),
            "privileges": _lg_mod._counted(t_priv.most_common()),
            "codes": _lg_mod._counted(codes),
            "sources": _lg_mod._counted((a.get("sources") or [])[:6]),
            "t0": t0, "t1": t1,
            "groups": groups_out,
        })

    # Attach per-account hourly counts from res["logons"]["acct_hourly"] (or an["hourly"] when single-account)
    acct_hourly = lg.get("acct_hourly") or {}
    for low, p in by.items():
        rows_h = acct_hourly.get(low) or []
        if rows_h:
            for h, ok_c, bad_c, lk_c in rows_h:
                p["_hourly"][int(h)] = [int(ok_c), int(bad_c), int(lk_c)]
        elif len(by) == 1 and an.get("hourly"):
            for h, counts in an.get("hourly") or []:
                hc = p["_hourly"].setdefault(int(h), [0, 0, 0])
                for res_k, cnt in (counts or {}).items():
                    if res_k == "success":
                        hc[0] += int(cnt)
                    elif res_k == "locked":
                        hc[1] += int(cnt)
                        hc[2] += int(cnt)
                    else:
                        hc[1] += int(cnt)

    # Attach after-failure successes & mark compromised flags
    for af in after_raw:
        low = str(af.get("account") or "").strip().lower()
        if low in by:
            by[low]["after_failures"].append({
                "host": af.get("host") or "", "src": af.get("src") or "",
                "failed": int(af.get("failed") or 0), "t": af.get("t"),
            })

    for low, p in by.items():
        lst = _lock_state.get(low) or {}
        p["unlocked_after_lock"] = bool(
            p["locked"] and lst.get("unlocked") and not lst.get("unmitigated") and not p["after_lock"]
        )
        reasons = []
        if low in clear_accts or _bare_acct(low) in clear_bare:
            reasons.append("clear credential")
        if p["after_lock"]:
            reasons.append("logon after lockout")
        elif p["after_failures"]:
            reasons.append("logon after failure")
        if p["locked"] and not p["unlocked_after_lock"]:
            reasons.append("account locked")
        p["is_compromised"] = bool(reasons)
        p["compromise_reasons"] = reasons
        p["targets"].sort(key=lambda t: (not t["after_lock"], -t["locked"], -t["bad"], -t["ok"], t["label"]))
        t_total = len(p["targets"])
        p["targets"] = p["targets"][:25]
        t_omit = max(0, t_total - len(p["targets"]))
        p["targets_total"] = t_total
        p["targets_omitted"] = t_omit
        p["targets_more_label"] = f"+{t_omit} more" if t_omit else ""
        src_ctr = p.pop("_sources")
        s_total = len(src_ctr)
        p["top_sources"] = [[k, n] for k, n in src_ctr.most_common(10)]
        s_omit = max(0, s_total - len(p["top_sources"]))
        p["sources_total"] = s_total
        p["sources_omitted"] = s_omit
        p["sources_more_label"] = f"+{s_omit} more" if s_omit else ""
        p["top_programs"] = [[k, n] for k, n in p.pop("_programs").most_common(8)]
        p["top_os_users"] = [[k, n] for k, n in p.pop("_os_users").most_common(8)]
        p["top_via"] = [[k, n] for k, n in p.pop("_via").most_common(8)]
        p["top_auth"] = [[k, n] for k, n in p.pop("_auth").most_common(8)]
        p["top_privileges"] = [[k, n] for k, n in p.pop("_privileges").most_common(8)]
        p["top_sourcetypes"] = [[k, n] for k, n in p.pop("_sourcetypes").most_common(8)]

        hr_map = p.pop("_hourly")
        if hr_map:
            ranked_h = sorted(hr_map.items(), key=lambda kv: (-(kv[1][0] + kv[1][1]), kv[0]))
            pk_h, pk_c = ranked_h[0]
            act_h = len(hr_map)
            p["hourly_summary"] = {
                "active_hours": act_h,
                "avg_per_hour": round(p["total"] / max(1, act_h)),
                "peak_hour": pk_h,
                "peak_total": pk_c[0] + pk_c[1],
                "peak_ok": pk_c[0],
                "peak_bad": pk_c[1],
                "peak_locked": pk_c[2],
                "top_hours": [[h, c[0], c[1], c[2]] for h, c in ranked_h[:8]],
            }
        else:
            p["hourly_summary"] = {}

        # Correlate listener connections by account/os_user or matching source IPs
        src_ips = {s.split(" ", 1)[0].lower() for s, _ in p["top_sources"]}
        os_lows = {u.lower() for u, _ in p["top_os_users"]} | {low, _bare_acct(low)}
        matched_c = []
        for c in conns_raw:
            cu = str(c.get("user") or "").strip().lower()
            cip = str(c.get("src_ip") or "").strip().lower()
            if (cu and cu in os_lows) or (cip and cip in src_ips):
                matched_c.append({
                    "service": c.get("service") or "", "listener": c.get("listener") or "",
                    "program": c.get("program") or "", "user": c.get("user") or "",
                    "src_ip": c.get("src_ip") or "", "src_host": c.get("src_host") or "",
                    "count": int(c.get("count") or 0),
                    "results": _lg_mod._counted((c.get("results") or [])[:3]),
                })
                if len(matched_c) >= 10:
                    break
        p["connections"] = matched_c

    _query_account_activity(ed, by)

    return sorted(
        by.values(),
        key=lambda p: (not p["is_compromised"], not p["after_lock"], -p["locked"], -p["total"], p["account"].lower()),
    )


def _cred_excerpt(raw, value, limit=280):
    """Focused single-line snippet centered around value in raw so analysts can verify why it was matched."""
    s = re.sub(r"\s+", " ", str(raw or "")).strip()
    if len(s) <= limit:
        return s
    pos = s.find(value) if value else -1
    if pos < 0 and value:
        pos = s.lower().find(value.lower())
    if pos < 0:
        return s[:limit - 1] + "…"
    half = max(40, (limit - len(value)) // 2)
    a = max(0, pos - half)
    b = min(len(s), pos + len(value) + half)
    return ("…" if a > 0 else "") + s[a:b] + ("…" if b < len(s) else "")


_TIER_LABELS = {
    "compromise": "Likely Compromise",
    "at_risk": "At Risk — Verify",
    "log_leak": "Log Leak (Hygiene)",
    "non_secret": "Verification Only",
}
_HOST_COMPROMISE_RULES = frozenset({
    "web.cmd", "web.shell", "web.sqli", "web.traversal", "web.injection",
    "unix.revshell", "unix.tmpexec", "win.webshell", "leak.tool", "ocsf.finding",
    "ps.encoded", "ps.cradle", "ps.evasion", "ps.creds", "ps.lateral", "ps.persistence",
    "net.access", "net.execution",
})
_HOST_AT_RISK_RULES = frozenset({
    "win.account", "win.group", "win.task", "win.service",
    "win.rc4", "win.kerb.asrep", "win.kerb.delegation", "win.kerb.ntlmv1", "leak.kerb_hash",
})
_ACTIVE_ATTACK_RULES = _HOST_COMPROMISE_RULES | _HOST_AT_RISK_RULES
# a word of the source name (not inside another word: "ad" is no part of "download")
_AUTH_SRC_HINT = re.compile(r"(?i)(?<![a-z0-9])(?:win|ldap|idp|okta|entra|azuread|sso|cloud_audit|ocsf|auth|pam|ssh"
                            r"|kerberos|radius|vpn|(?:dc|ad)(?![a-z0-9]))")
_AUTO_PARENT_HINT = re.compile(r"(?i)(?:deploy|ansible|jenkins|gitlab|github|runner|puppet|chef|cron|systemd|terraform|packer|backup)")


def _is_external_ip(val):
    import ipaddress
    s = str(val or "").strip().split(" ", 1)[0].split(":", 1)[0]
    if not s or not any(ch.isdigit() for ch in s):
        return False
    try:
        ip = ipaddress.ip_address(s)
        return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return False


def _assess_exposure_and_compromise(res, model, out_eps, account_profiles, http_analysis, cmd_ids_links, unpulled):
    """Release 18.23: Separate passive information leaks in logs (hygiene) from suspected/active compromise
    and build a concrete, auditable Blast-Radius ledger ("what could have been compromised").

    Security invariant (Y2/L2): NEVER puts clear-text credential values into this structure — only refs (K##),
    credential types, accounts, hosts, sources, episodes, and evidence reasons."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr

    hits = (res or {}).get("hits") or []
    read_sources = sorted(inc._sources_read(
        res or {},
        {"steps": (model or {}).get("steps") or [], "context": (model or {}).get("context") or []},
    ))
    has_auth_logs = bool((res or {}).get("logons", {}).get("analysis", {}).get("logons")) or any(
        _AUTH_SRC_HINT.search(s) for s in read_sources
    )
    unpulled_auth = [s for s in (unpulled or []) if _AUTH_SRC_HINT.search(str(s))]

    # Index account profiles by exact lowercase and bare username (list to avoid domain cross-matching)
    prof_by_low = {}
    prof_by_bare = {}
    for p in (account_profiles or []):
        low = str(p.get("account") or "").strip().lower()
        if low:
            prof_by_low[low] = p
            prof_by_bare.setdefault(_bare_acct(low), []).append(p)

    def _match_prof(acct_name):
        low = str(acct_name or "").strip().lower()
        if not low or low == "not named":
            return None
        exact = prof_by_low.get(low)
        if exact is not None:
            return exact
        cands = [p for p in prof_by_bare.get(_bare_acct(low), ()) if _same_acct(low, p.get("account"))]
        return cands[0] if len(cands) == 1 else None

    # Index active-attack / IDS / HTTP-exploit evidence by host and episode ID
    exploit_hosts = {}      # host_low -> [reason, ...]
    exploit_host_eps = {}   # host_low -> set(ep_ids)
    for it in (http_analysis or {}).get("items") or []:
        stage = str(it.get("stage") or "").lower()
        if stage in ("exploitation", "extraction"):
            site = str(it.get("site") or "").strip().lower()
            if site and site != "(unknown host)":
                cat_l = it.get("category_label") or it.get("category") or "HTTP attack"
                exploit_hosts.setdefault(site, []).append(f"HTTP {stage}: {cat_l}")
                exploit_host_eps.setdefault(site, set()).update(it.get("episodes") or [])

    ids_eps = set()
    ids_hosts = {}          # host_low -> set(ep_ids)
    for lk in (cmd_ids_links or []):
        for k in ("cmd_ep", "ids_ep"):
            if lk.get(k):
                ids_eps.add(lk[k])
    attack_hosts = {}       # host_low -> [title, ...] (direct host execution / exploitation)
    attack_host_eps = {}    # host_low -> set(ep_ids)
    admin_hosts = {}        # host_low -> [title, ...] (directory / service / ticket audit events -> at_risk only)
    admin_host_eps = {}     # host_low -> set(ep_ids)
    domain_ents = {
        str(x.get("value") or "").strip().lower()
        for e in (out_eps or [])
        for x in (e.get("ents") or [])
        if x.get("typ") == "domain" and str(x.get("value") or "").strip()
    }
    for e in (out_eps or []):
        if e.get("state") == "base":
            continue
        eid = e["id"]
        ehosts = [str(h).strip().lower() for h in (e.get("hosts") or []) if str(h or "").strip()]
        dets = e.get("det_items") or []
        is_ids = any(d.get("rule") == "ids.alert" for d in dets) or bool(e.get("ids_matches")) or bool(e.get("cmd_matches"))
        if is_ids:
            ids_eps.add(eid)
            for h in ehosts:
                ids_hosts.setdefault(h, set()).add(eid)
        for d in dets:
            rule = str(d.get("rule") or "")
            if rule in _HOST_COMPROMISE_RULES:
                for h in ehosts:
                    attack_hosts.setdefault(h, []).append(d.get("title") or rule)
                    attack_host_eps.setdefault(h, set()).add(eid)
            elif rule in _HOST_AT_RISK_RULES:
                for h in ehosts:
                    if h in domain_ents:
                        continue
                    admin_hosts.setdefault(h, []).append(d.get("title") or rule)
                    admin_host_eps.setdefault(h, set()).add(eid)

    cred_assessments = []
    by_ref = {}
    blast_by_key = {}       # (kind, asset_low) -> dict

    def upsert_blast(kind, asset, tier, exposure_vector, reason, touched=(), episodes=(), sources=(), post_use="", direct_abuse=False):
        from voyager import pivot_graph
        asset_s = str(asset or "").strip()
        if not asset_s or asset_s.lower() in ("not named", "(unknown host)", "—"):
            return
        if kind == "Account" and not pivot_graph.valid_entity("account", asset_s):
            return
        if kind in ("Host", "Host / Service", "Host / Web App") and not pivot_graph.valid_entity("host", asset_s):
            return
        tier_rank = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
        canon_kind = "account" if "account" in kind.lower() else "host"
        k = (canon_kind, asset_s.lower())
        cur = blast_by_key.get(k)
        if cur is None:
            cur = blast_by_key[k] = {
                "kind": kind,
                "asset": asset_s,
                "tier": tier,
                "tier_label": _TIER_LABELS.get(tier, tier),
                "exposure_vector": exposure_vector,
                "reasons": [],
                "touched": [],
                "episodes": [],
                "sources": [],
                "post_use": post_use,
                "direct_abuse": bool(direct_abuse),
            }
        else:
            if tier_rank.get(tier, 3) < tier_rank.get(cur["tier"], 3):
                cur["tier"] = tier
                cur["tier_label"] = _TIER_LABELS.get(tier, tier)
                cur["kind"] = kind
            if direct_abuse:
                cur["direct_abuse"] = True
            if exposure_vector and not cur["exposure_vector"]:
                cur["exposure_vector"] = exposure_vector
            if post_use and not cur["post_use"]:
                cur["post_use"] = post_use
        if reason and reason not in cur["reasons"]:
            cur["reasons"].append(reason)
        for t_item in (touched or ()):
            ts = str(t_item or "").strip()
            if ts and ts not in cur["touched"]:
                cur["touched"].append(ts)
        for eid in (episodes or ()):
            if eid and eid not in cur["episodes"]:
                cur["episodes"].append(eid)
        for src in (sources or ()):
            if src and src not in cur["sources"]:
                cur["sources"].append(src)

    # 1. Assess every credential row
    raw_creds = list((model or {}).get("creds") or [])
    for r in raw_creds:
        ref = r["n"]
        verd = str(r.get("verdict") or "")
        ctype = cr.cred_type(r.get("value") or "", r.get("fields") or (), verd)
        pq = cr.password_quality(r.get("value") or "", verd=verd, ctype=ctype)
        acc = str(r.get("account") or "").strip()
        has_acc = bool(acc and acc.lower() != "not named")
        hosts = sorted(r.get("hosts") or ())
        hosts_low = [h.lower() for h in hosts]
        srcs = list(r.get("sources") or ())
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or []) if "n" in s))
        channels = [inc._DISCLOSED_CELL[c] for c in (r.get("channels") or ())]
        t_leak = r.get("t0")

        # Inspect sample raw records for DEBUG / automation / SSO / ExecuteCommand context
        raw_samples = []
        for idx in sorted(r.get("hits") or ())[:5]:
            if 0 <= idx < len(hits):
                raw_samples.append(str(hits[idx].get("raw") or ""))
        joined_raw = " ".join(raw_samples)
        is_debug_log = bool(re.search(r'(?i)(?:\blevel[=:]\s*["\']?debug\b|"level"\s*:\s*"debug"|\bdebug\b.*\bprompt_token_ids\b)', joined_raw))
        is_auto_script = bool(_AUTO_PARENT_HINT.search(joined_raw))
        is_cloud_exec = "ExecuteCommand" in joined_raw
        is_cloud_sso = "ReservedSSO_" in joined_raw

        # Determine Exposure Vector & Who Could Have Seen It
        ch_low = " ".join(channels).lower()
        fld_low = " ".join(str(f).lower() for f in (r.get("fields") or ()))
        is_network_exposed = any(k in ch_low for k in ("request url", "url user", "http", "network", "header")) or "url" in fld_low
        is_cmdline_exposed = any(k in ch_low for k in ("command", "-u", "process")) or "-u" in fld_low or is_cloud_exec
        if is_network_exposed:
            exp_vec = "Transmitted in HTTP URL / network request"
            who_see = "Network path, proxies, remote server, and log readers"
        elif is_cmdline_exposed:
            exp_vec = "Passed on command line / container exec"
            who_see = "Host/container process table, audit logs, and Splunk log readers"
        else:
            exp_vec = "Logged in internal application / telemetry log"
            who_see = "Internal log storage and Splunk readers only"

        # Non-secret verification rows (hashes, redacted masks, placeholders, bare key IDs)
        if verd in (cr.HASHED, cr.REDACTED, cr.PLACEHOLDER, cr.KEY_ID):
            item = {
                "ref": ref, "cred_type": ctype, "verdict": verd, "account": acc or "not named",
                "hosts": hosts, "sources": srcs, "episodes": eps,
                "tier": "non_secret", "tier_label": _TIER_LABELS["non_secret"],
                "quality": "", "quality_label": "", "quality_detail": "",
                "exposure_vector": exp_vec, "who_could_see": who_see,
                "risk_reasons": [], "mitigating": [f"Value is {verd} ({r.get('why') or 'not a usable clear secret'})"],
                "blast_radius": [], "blind_spots": [],
            }
            cred_assessments.append(item)
            by_ref[ref] = item
            continue

        # Live secret (clear password, private key, API key, session token, JWT)
        is_reusable = ctype in ("Password", "Private Key", "API Key") or verd == cr.PRIVATE_KEY
        is_ephemeral = ctype in ("Session Token", "JWT", "Token", "UUID / ID")

        risk_reasons = []
        mitigating = []
        blind_spots = []
        touched = []
        post_use = ""

        # Check Account Profile correlation (abuse / post-exposure logons / blast radius)
        prof = _match_prof(acc) if has_acc else None
        direct_abuse = False
        active_compromise_signal = False
        medium_risk_signal = False

        if prof:
            if prof.get("after_lock"):
                direct_abuse = True
                active_compromise_signal = True
                risk_reasons.append("Succeeded logging on AFTER lockout")
            elif prof.get("after_failures"):
                direct_abuse = True
                active_compromise_signal = True
                risk_reasons.append("Succeeded logging on after repeated failures")
            ext_ips = [s.split(" ", 1)[0] for s, _ in (prof.get("top_sources") or []) if _is_external_ip(s)]
            if ext_ips:
                direct_abuse = True
                active_compromise_signal = True
                risk_reasons.append(f"Logged on from external IP(s): {', '.join(ext_ips[:3])}")
            if prof.get("locked") and not prof.get("after_lock") and not prof.get("unlocked_after_lock"):
                medium_risk_signal = True
                risk_reasons.append(f"Had {prof['locked']} lockout event(s)")
            # Post-exposure target / activity check
            if t_leak is not None:
                post_targets = [t["label"] for t in (prof.get("targets") or []) if t.get("t0") is not None and t["t0"] >= t_leak]
                seen_after = any((t.get("t1") or 0) >= t_leak for t in (prof.get("targets") or []))
                if post_targets:
                    tgt_list_s = ", ".join(post_targets) if len(post_targets) <= 10 else f"{len(post_targets)} target hosts"
                    post_use = f"{len(post_targets)} new target(s) accessed at/after exposure ({tgt_list_s})"
                    medium_risk_signal = True
                    risk_reasons.append(f"New target(s) accessed after first exposure: {tgt_list_s}")
                elif seen_after:
                    post_use = f"Ongoing logons after exposure ({prof['ok']:,} OK across {len(prof.get('targets') or [])} target(s))"
            for t in (prof.get("targets") or [])[:6]:
                touched.append(f"Target: {t['label']} ({t['ok']:,} OK)")
            for act in (prof.get("actions") or [])[:4]:
                obj_s = ", ".join((act.get("objects") or [])[:2])
                touched.append(f"{act.get('action') or 'action'}: {obj_s or act.get('summary') or act.get('source')}")
        else:
            if has_acc and is_reusable:
                if not has_auth_logs:
                    blind_spots.append(f"No logon/auth logs pulled to verify whether {acc} was used after exposure")
                elif unpulled_auth:
                    blind_spots.append(f"Unpulled auth source(s) ({_short_list(unpulled_auth, 2)}) may hold usage of {acc}")
            elif not has_acc and is_reusable:
                blind_spots.append(f"{ref} ({ctype}) has no named account in the log — check which service/user owns it")

        # Check Host & Episode active-attack correlation:
        # Only direct HTTP exploitation/extraction or direct episode-level IDS correlation marks compromise on its own;
        # host-only IDS/detection proximity (e.g. generic curl Suricata alert on same host) is At-Risk until
        # confirmed by a time-consistent compromise chain from the Main Anchor!
        for h in hosts_low:
            if h in exploit_hosts:
                active_compromise_signal = True
                risk_reasons.append(f"Host {h} had active {exploit_hosts[h][0]}")
            if h in attack_hosts:
                medium_risk_signal = True
                risk_reasons.append(f"Host {h} had attack detection ({attack_hosts[h][0]})")
            if h in ids_hosts:
                medium_risk_signal = True
                risk_reasons.append(f"Suricata/IDS alert on same host {h} ({', '.join(sorted(ids_hosts[h])[:3])})")
        if any(eid in ids_eps for eid in eps):
            medium_risk_signal = True
            risk_reasons.append("Directly correlated with Suricata/IDS alert episode")
        if is_network_exposed and is_reusable:
            risk_reasons.append("Reusable secret transmitted over HTTP URL / network channel")
            medium_risk_signal = True
        if is_cloud_exec:
            medium_risk_signal = True
            risk_reasons.append("Temporary cloud session credentials injected via interactive container ExecuteCommand shell")

        # Mitigating / passive log-hygiene factors
        if pq["code"] == "identifier_like":
            mitigating.append("Lowercase word + digits pattern — verify whether real password or non-secret identifier")
        if is_debug_log:
            mitigating.append("Logged inside DEBUG application output")
        if is_auto_script and not active_compromise_signal:
            mitigating.append("Appeared inside an internal automation/deployment script")
        if is_ephemeral:
            mitigating.append(f"Short-lived / non-human {ctype} (not a reusable user password)")
        if is_cloud_sso and not active_compromise_signal:
            mitigating.append("Initiated by a federated SSO role session (verify if authorized admin work)")
        if not is_network_exposed and not active_compromise_signal:
            mitigating.append("Observed in internal logs only (no external exposure or attack correlation seen)")
        if prof and not prof.get("after_lock") and not prof.get("after_failures") and (not prof.get("locked") or prof.get("unlocked_after_lock")) and not active_compromise_signal:
            mitigating.append(f"No failed-then-OK, lockout, or external-IP logon anomalies seen for {prof['account']}")

        # Final deterministic Tier assignment (will be reconciled with Time-Consistent Chains next!)
        if active_compromise_signal:
            tier = "compromise"
        elif is_ephemeral or verd == cr.TOKEN:
            # Tokens/JWTs/session tokens are a verdict of their own and are not expanded or promoted to
            # At Risk on host-proximity alone; keep in passive log_leak unless direct abuse/exploit occurred.
            tier = "log_leak"
        elif is_reusable and (medium_risk_signal or not is_debug_log):
            if (is_debug_log or is_auto_script or pq["code"] == "identifier_like") and not medium_risk_signal and not is_network_exposed:
                tier = "log_leak"
            else:
                tier = "at_risk"
                if not risk_reasons:
                    risk_reasons.append(f"Reusable {ctype} exposed in clear text; verify account activity and rotate")
        elif medium_risk_signal:
            tier = "at_risk"
        else:
            tier = "log_leak"

        if not touched:
            touched = [f"Host: {h}" for h in hosts[:5]] or [f"Source: {s}" for s in srcs[:3]]

        item = {
            "ref": ref, "cred_type": ctype, "verdict": verd, "account": acc or "not named",
            "hosts": hosts, "sources": srcs, "episodes": eps,
            "tier": tier, "tier_label": _TIER_LABELS[tier],
            "quality": pq["code"], "quality_label": pq["label"], "quality_detail": pq["detail"],
            "direct_abuse": bool(direct_abuse),
            "is_hygiene_ctx": bool(is_debug_log or is_auto_script or is_ephemeral or (pq["code"] == "identifier_like" and not direct_abuse)),
            "exposure_vector": exp_vec, "who_could_see": who_see,
            "risk_reasons": list(dict.fromkeys(risk_reasons))[:5],
            "mitigating": list(dict.fromkeys(mitigating))[:4],
            "blast_radius": touched[:8],
            "blind_spots": blind_spots[:3],
        }
        cred_assessments.append(item)
        by_ref[ref] = item

        if tier in ("compromise", "at_risk"):
            if has_acc:
                blast_acct = (prof.get("account") or acc) if prof else acc
                upsert_blast(
                    "Account", blast_acct, tier, exp_vec,
                    (risk_reasons[0] if risk_reasons else f"{ctype} exposed ({ref})"),
                    touched=touched, episodes=eps, sources=srcs, post_use=post_use,
                    direct_abuse=direct_abuse,
                )
            elif hosts:
                upsert_blast(
                    "Host / Service", hosts[0], tier, exp_vec,
                    (risk_reasons[0] if risk_reasons else f"Unnamed {ctype} exposed ({ref})"),
                    touched=touched, episodes=eps, sources=srcs, post_use=post_use,
                    direct_abuse=direct_abuse,
                )

    # 2. Add non-credential compromised/at-risk Accounts (from logon anomalies even without a clear password)
    for p in (account_profiles or []):
        acct = p.get("account") or ""
        if not acct:
            continue
        ext_ips = [s.split(" ", 1)[0] for s, _ in (p.get("top_sources") or []) if _is_external_ip(s)]
        acc_reasons = []
        acc_tier = "baseline"
        if p.get("after_lock"):
            acc_tier = "compromise"
            acc_reasons.append("Successful logon after account lockout")
        elif p.get("after_failures"):
            acc_tier = "compromise"
            acc_reasons.append(f"Successful logon after repeated failures ({p['bad']:,} failed)")
        elif ext_ips:
            acc_tier = "compromise"
            acc_reasons.append(f"Logons from external IP(s): {', '.join(ext_ips[:3])}")
        elif p.get("locked") and not p.get("unlocked_after_lock"):
            acc_tier = "at_risk"
            acc_reasons.append(f"Account locked out ({p['locked']:,} event(s))")
        acct_creds = [c for c in cred_assessments if _same_acct(c["account"], acct)]
        if any(c["tier"] == "compromise" for c in acct_creds):
            acc_tier = "compromise"
        elif acc_tier == "baseline" and any(c["tier"] == "at_risk" for c in acct_creds):
            acc_tier = "at_risk"
        elif acc_tier == "baseline" and any(c["tier"] == "log_leak" for c in acct_creds):
            acc_tier = "log_leak"
        p["compromise_tier"] = acc_tier
        p["is_compromised"] = acc_tier in ("compromise", "at_risk")
        if acc_tier in ("compromise", "at_risk") and acc_reasons:
            touched = [f"Target: {t['label']} ({t['ok']:,} OK)" for t in (p.get("targets") or [])[:6]]
            for act in (p.get("actions") or [])[:4]:
                obj_s = ", ".join((act.get("objects") or [])[:2])
                touched.append(f"{act.get('action') or 'action'}: {obj_s or act.get('summary') or act.get('source')}")
            upsert_blast(
                "Account", acct, acc_tier, "Authentication / logon telemetry",
                acc_reasons[0], touched=touched,
                sources=[s for s, _ in (p.get("top_sourcetypes") or [])[:3]],
                direct_abuse=(acc_tier == "compromise"),
            )

    # 3. Add compromised/at-risk Hosts from HTTP exploitation, attack detections, or correlated IDS
    for h_low, rlist in exploit_hosts.items():
        upsert_blast(
            "Host / Web App", h_low, "compromise", "External / HTTP attack traffic",
            rlist[0], touched=[f"Exploited endpoint on {h_low}"],
            episodes=sorted(exploit_host_eps.get(h_low, ())),
            direct_abuse=True,
        )
    for h_low, rlist in attack_hosts.items():
        upsert_blast(
            "Host", h_low, "compromise", "Host execution / persistence / exfil detection",
            rlist[0], touched=[f"Compromised/targeted host: {h_low}"],
            episodes=sorted(attack_host_eps.get(h_low, ())),
            direct_abuse=True,
        )
    for h_low, rlist in admin_hosts.items():
        if h_low not in exploit_hosts and h_low not in attack_hosts:
            upsert_blast(
                "Host", h_low, "at_risk", "Directory / admin audit event",
                rlist[0], touched=[f"Audited host: {h_low}"],
                episodes=sorted(admin_host_eps.get(h_low, ())),
                direct_abuse=False,
            )
    for h_low, eids in ids_hosts.items():
        if h_low not in exploit_hosts and h_low not in attack_hosts:
            upsert_blast(
                "Host", h_low, "at_risk", "Suricata / IDS network alert",
                f"Correlated IDS alert(s) on {h_low}", touched=[f"Flagged host: {h_low}"],
                episodes=sorted(eids),
            )

    # Aggregate overall verification blind spots
    global_blind_spots = []
    if unpulled_auth:
        global_blind_spots.append(
            f"Unpulled auth/identity log source(s) could confirm or rule out credential abuse: {_short_list(unpulled_auth, 4)}"
        )
    if any(c["tier"] in ("compromise", "at_risk") for c in cred_assessments) and not has_auth_logs:
        global_blind_spots.append(
            "No Windows/Linux/IdP logon telemetry was found in pulled sources — check authentication logs for exposed accounts."
        )
    unnamed_reusable = sum(
        1 for c in cred_assessments if c["account"] == "not named" and c["tier"] in ("compromise", "at_risk")
    )
    if unnamed_reusable:
        global_blind_spots.append(
            f"{unnamed_reusable} exposed reusable secret(s) have no account name in the log line — verify owning service/user."
        )

    tier_ord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
    blast_radius = sorted(blast_by_key.values(), key=lambda b: (tier_ord.get(b["tier"], 3), b["kind"], b["asset"].lower()))
    cred_assessments.sort(key=lambda c: (tier_ord.get(c["tier"], 3), c["ref"]))

    n_comp_creds = sum(1 for c in cred_assessments if c["tier"] == "compromise")
    n_risk_creds = sum(1 for c in cred_assessments if c["tier"] == "at_risk")
    n_leak_creds = sum(1 for c in cred_assessments if c["tier"] == "log_leak")
    n_comp_total = max(n_comp_creds, sum(1 for b in blast_radius if b["tier"] == "compromise"))
    n_risk_total = max(n_risk_creds, sum(1 for b in blast_radius if b["tier"] == "at_risk"))

    return {
        "summary": {
            "has_findings": bool(n_comp_total or n_risk_total or n_leak_creds),
            "compromise_count": n_comp_total,
            "at_risk_count": n_risk_total,
            "log_leak_count": n_leak_creds,
            "compromise_creds": n_comp_creds,
            "at_risk_creds": n_risk_creds,
            "non_secret_creds": sum(1 for c in cred_assessments if c["tier"] == "non_secret"),
            "quality_counts": {
                "strong": sum(1 for c in cred_assessments if c.get("quality") == "strong"),
                "moderate": sum(1 for c in cred_assessments if c.get("quality") == "moderate"),
                "weak": sum(1 for c in cred_assessments if c.get("quality") == "weak"),
                "identifier_like": sum(1 for c in cred_assessments if c.get("quality") == "identifier_like"),
            },
        },
        "blast_radius": blast_radius,
        "credentials": cred_assessments,
        "by_ref": by_ref,
        "blind_spots": global_blind_spots,
    }


def _chain_status_label(status, blocked=""):
    """Plain-words analyst status label (no percentages, probabilities, or numeric scores)."""
    from voyager.analyzers.incident import temporal
    st = str(status or "unlinked").strip().lower()
    if st == "anchor":
        return "anchor", temporal.STATUS_TEXT["anchor"]
    if st == "confirmed":
        return "high", temporal.STATUS_TEXT["confirmed"]
    if st == "plausible":
        return "possible", temporal.STATUS_TEXT["plausible"]
    if st == "used_after_reset":
        return "used_after_reset", temporal.STATUS_TEXT["used_after_reset"]
    if st == "ambiguous":
        return "ambiguous", temporal.STATUS_TEXT["ambiguous"]
    if st == "impossible_revoked":
        return "unlinked", temporal.STATUS_TEXT["impossible_revoked"]
    if st == "impossible_before":
        return "unlinked", temporal.STATUS_TEXT["impossible_before"]
    if st == "independent":
        return "independent", temporal.STATUS_TEXT["independent"]
    if st == "search_incomplete":
        return "search_incomplete", temporal.STATUS_TEXT["search_incomplete"]
    if blocked:
        low = str(blocked).lower()
        if "happened before" in low or low.startswith("out of time order"):
            return "unlinked", temporal.STATUS_TEXT["impossible_before"]
        if "reset" in low or "expired" in low:
            return "unlinked", temporal.STATUS_TEXT["impossible_revoked"]
    return "unlinked", temporal.STATUS_TEXT["unlinked"]


def _compute_compromise_chains(
    res, model, relations, account_profiles, assessment, keys,
    cred_key_map=None, anchor_override=None, *,
    ed=None, http_analysis=None, windows_analysis=None, kerberos_analysis=None, ev_out=None, auth_projection=None,
):
    """Stage C (ONE engine): Delegates directly to `temporal.extract_production_evidence` +
    `temporal.build_temporal_model` so report chains, canvas projection, and persisted `ev_*`
    tables ALL come from one unified temporal evidence evaluation (zero duplicate search).

    Security invariant (Y2/L2): clear password / cred_key strings NEVER appear in chain nodes or labels."""
    from voyager.analyzers.incident import temporal

    ev_in = temporal.extract_production_evidence(
        ed, res, model, relations, account_profiles, assessment, keys,
        cred_key_map=cred_key_map, anchor_override=anchor_override,
        http_analysis=http_analysis, windows_analysis=windows_analysis,
        kerberos_analysis=kerberos_analysis, auth_projection=auth_projection,
    )
    anchor_node = ev_in["anchor_node"]
    nodes = ev_in["nodes"]
    candidates = ev_in["candidates"]
    nid_by_low = ev_in["nid_by_low"]
    nid_by_bare_acct = ev_in["nid_by_bare_acct"]
    nids_by_principal = ev_in.get("nids_by_principal") or {}
    ev_cov = ev_in.get("coverage")

    ev_model = temporal.build_temporal_model(
        ev_in["anchor_obs_id"],
        ev_in["observations"],
        links=ev_in["links"],
        aliases=ev_in["aliases"],
        compromised_hosts=ev_in["compromised_hosts"],
        witness_resolver=ev_in.get("witness_resolver"),
        unlocked_post_lockout=ev_in.get("unlocked_post_lockout"),
    )
    w_errs = list(((ev_model.get("inference") or {}).get("witness_errors") or ()))
    if w_errs:
        from voyager.analyzers.incident import coverage as _cov
        ev_cov = _cov.make(
            "temporal_evidence",
            eligible=max(1, int((ev_cov or {}).get("eligible") or 1)),
            scanned=int((ev_cov or {}).get("scanned") or 0),
            failed=max(1, int((ev_cov or {}).get("failed") or 0) + len(w_errs)),
            status="failed",
            reason="stored evidence could not be fully read",
        )
        if isinstance(res, dict):
            res.setdefault("coverage", {})["temporal_evidence"] = ev_cov
    if ev_cov is not None:
        ev_model["coverage"] = ev_cov
    if isinstance(ev_out, dict):
        ev_out["ev_model"] = ev_model
        ev_out["compromised_hosts"] = dict(ev_in.get("compromised_hosts") or {})
        ev_out["obs_entity_meta"] = dict(ev_in.get("obs_entity_meta") or {})
        if ev_cov is not None:
            ev_out["coverage"] = ev_cov

    if anchor_node is None:
        return {"anchor": None, "candidates": [], "candidates_omitted": 0, "candidates_more_label": "", "paths": [], "post_reset_alerts": []}

    anchor_id = anchor_node["id"]
    anchor_t0 = anchor_node.get("t0")
    hyps = (ev_model.get("inference") or {}).get("hypotheses") or {}
    obs_by_id = {o["obs_id"]: o for o in (ev_model.get("observations") or ())}
    obs_by_entity = ev_in["obs_by_entity"]
    obs_entity_meta = ev_in["obs_entity_meta"]

    _hyp_prio = {
        "confirmed": 0, "plausible": 1, "used_after_reset": 2, "ambiguous": 3, "impossible_revoked": 4,
        "impossible_before": 5, "search_incomplete": 6, "unlinked": 7,
    }

    def _obs_path_to_entity_hops(win_oid: str, hyp: dict) -> list[dict]:
        """Convert winning observation-level causal path into entity-level hops for UI/PDF display."""
        obs_chain_ids = []
        for h in (hyp.get("hops") or ()):
            f_oid = h.get("from_obs")
            t_oid = h.get("to_obs")
            if f_oid and f_oid != ev_in["anchor_obs_id"] and (not obs_chain_ids or obs_chain_ids[-1] != f_oid):
                obs_chain_ids.append(f_oid)
            if t_oid and t_oid != ev_in["anchor_obs_id"] and (not obs_chain_ids or obs_chain_ids[-1] != t_oid):
                obs_chain_ids.append(t_oid)
        if not obs_chain_ids and win_oid != ev_in["anchor_obs_id"]:
            obs_chain_ids = [win_oid]
        # Map each observation in the chain to its entity hop (from_nid -> to_nid)
        edge_by_to = {h.get("to_obs"): h.get("edge_kind") or "enables" for h in (hyp.get("hops") or ())}
        ent_hops = []
        for oid in obs_chain_ids:
            o = obs_by_id.get(oid)
            m = obs_entity_meta.get(oid) or {}
            fn, tn = m.get("from_nid"), m.get("to_nid")
            if not fn or not tn or fn == tn or fn not in nodes or tn not in nodes:
                continue
            ot0 = o.get("t0") if o else None
            ot1 = o.get("t1") if o else ot0
            ent_hops.append({
                "from_id": fn, "from": nodes[fn]["label"], "from_typ": nodes[fn]["typ"],
                "to_id": tn, "to": nodes[tn]["label"], "to_typ": nodes[tn]["typ"],
                "label": m.get("label") or (o.get("summary") if o else "linked"),
                "edge_kind": edge_by_to.get(oid, "enables"),
                "t0": int(ot0) if ot0 is not None else None,
                "t1": int(ot1) if ot1 is not None else None,
                "episodes": list(m.get("episodes") or ()),
            })
        return ent_hops

    def resolve_nid(asset_name, kind=""):
        low = str(asset_name or "").strip().lower()
        if not low:
            return None
        if low in nid_by_low:
            return nid_by_low[low]
        if kind.lower() == "account" and _bare_acct(low) in nid_by_bare_acct:
            return nid_by_bare_acct[_bare_acct(low)]
        return None

    # Finding 4 (18.87): Scope post-reset alerts strictly to canonical account principals (NEVER by host!),
    # and always name the affected account explicitly in every badge/alert so one account's post-reset use
    # on a shared host can NEVER bleed onto another account's chain or credential row.
    post_reset_by_principal = {}    # canonical_principal_low -> display account label
    post_reset_by_label = {}        # raw_account_low -> display account label
    post_reset_alerts = []

    def _reg_post_reset(prin_val: str, disp_val: str):
        pl = str(prin_val or "").strip().lower()
        dl = str(disp_val or prin_val or "").strip()
        if pl and pl not in post_reset_by_principal:
            post_reset_by_principal[pl] = dl or pl
        if dl:
            post_reset_by_label.setdefault(dl.lower(), dl)
            if dl not in post_reset_alerts:
                post_reset_alerts.append(dl)

    for pru in ((ev_model.get("inference") or {}).get("post_reset_uses") or ()):
        _reg_post_reset(pru.get("principal") or "", pru.get("account") or pru.get("principal") or "")
    for oid_h, h_val in hyps.items():
        if h_val.get("status") == "used_after_reset":
            o_h = obs_by_id.get(oid_h) or {}
            m_h = obs_entity_meta.get(oid_h) or {}
            for k_nid in (m_h.get("from_nid"), m_h.get("to_nid")):
                nd_k = nodes.get(k_nid) or {}
                if nd_k.get("typ") == "account":
                    _reg_post_reset(nd_k.get("principal") or nd_k.get("label") or "", nd_k.get("label") or "")
            if str(o_h.get("subject_typ") or "").lower() in ("account", "user") and o_h.get("subject_val"):
                _reg_post_reset(str(o_h["subject_val"]), str(o_h["subject_val"]))
            if str(o_h.get("target_typ") or "").lower() in ("account", "user") and o_h.get("target_val"):
                _reg_post_reset(str(o_h["target_val"]), str(o_h["target_val"]))
    if post_reset_alerts and isinstance(res, dict):
        res["post_reset_alerts"] = list(post_reset_alerts)

    def _post_reset_label_for_node(nid: str | None) -> str:
        if not nid or not post_reset_alerts:
            return ""
        nd = nodes.get(nid) or {}
        if nd.get("typ") != "account":
            return ""
        prin_l = str(nd.get("principal") or "").strip().lower()
        if prin_l and prin_l in post_reset_by_principal:
            return post_reset_by_principal[prin_l]
        lbl_l = str(nd.get("label") or "").strip().lower()
        if lbl_l and lbl_l in post_reset_by_label:
            return post_reset_by_label[lbl_l]
        return ""

    def _chain_post_reset_accounts(target_nid: str, hops_list: list[dict], win_oid: str) -> list[str]:
        """Return ONLY the post-reset account(s) that ARE the target principal or are actually traversed
        by this winning chain (`hops_list` / `win_oid`). Never matches unrelated accounts on a shared host."""
        if not post_reset_alerts:
            return []
        found: list[str] = []

        def _add_nid(nid: str | None):
            lbl = _post_reset_label_for_node(nid)
            if lbl and lbl not in found:
                found.append(lbl)

        _add_nid(target_nid)
        for hp in (hops_list or ()):
            _add_nid(hp.get("from_id"))
            _add_nid(hp.get("to_id"))
        if win_oid:
            m_w = obs_entity_meta.get(win_oid) or {}
            _add_nid(m_w.get("from_nid"))
            _add_nid(m_w.get("to_nid"))
        return found

    def _format_post_reset_badge(accts: list[str]) -> str:
        uar_txt = temporal.STATUS_TEXT["used_after_reset"]
        clean = [a for a in (accts or ()) if a]
        if clean:
            return f"{', '.join(clean)}: {uar_txt}"
        return uar_txt

    # Project `ev_model["inference"]["hypotheses"]` directly to each evaluated target entity
    paths_by_target = {}

    def eval_target(target_nid, target_label, target_kind, cred_ref=None):
        if not target_nid:
            return None
        if target_nid == anchor_id:
            return {
                "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                "cred_refs": [cred_ref] if cred_ref else [],
                "status": "anchor", "status_text": temporal.STATUS_TEXT["anchor"],
                "likelihood": "anchor", "likelihood_label": "Main Anchor",
                "hop_count": 0, "t_start": anchor_t0, "t_end": anchor_t0, "time_span_s": 0,
                "hops": [], "blocked_reason": "",
            }
        rec = paths_by_target.get(target_nid)
        if rec is None:
            cand_nids = [target_nid]
            t_node = nodes.get(target_nid) or {}
            if t_node.get("typ") == "account" and t_node.get("principal"):
                for alt_nid in nids_by_principal.get(t_node["principal"], ()):
                    if alt_nid not in cand_nids:
                        cand_nids.append(alt_nid)
            cand_oids = []
            seen_oid = set()
            for cn in cand_nids:
                for oid in (obs_by_entity.get(cn) or ()):
                    if oid in hyps and oid not in seen_oid:
                        seen_oid.add(oid)
                        cand_oids.append(oid)
            # Pick best hypothesis from the single temporal model result
            best_pair = None
            for oid in cand_oids:
                h = hyps[oid]
                st = str(h.get("status") or "unlinked")
                key = (_hyp_prio.get(st, 9), int(h.get("hop_count") or 0), oid)
                if best_pair is None or key < best_pair[0]:
                    best_pair = (key, oid, h)
            if best_pair is not None:
                _, win_oid, h = best_pair
                st_key = str(h.get("status") or "unlinked")
                if st_key in ("confirmed", "plausible", "used_after_reset"):
                    hops_list = _obs_path_to_entity_hops(win_oid, h)
                    t_start = hops_list[0]["t0"] if hops_list and hops_list[0]["t0"] is not None else anchor_t0
                    t_end = hops_list[-1]["t0"] if hops_list and hops_list[-1]["t0"] is not None else t_start
                    t_span = int(max(0, (t_end - t_start))) if (t_end is not None and t_start is not None) else None
                    lk, lk_lbl = _chain_status_label(st_key)
                    pru_accts = _chain_post_reset_accounts(target_nid, hops_list, win_oid)
                    has_pru = (st_key == "used_after_reset") or bool(pru_accts)
                    uar_txt = _format_post_reset_badge(pru_accts) if has_pru else ""
                    if has_pru and uar_txt:
                        if st_key == "used_after_reset":
                            lk_lbl = uar_txt
                        elif temporal.STATUS_TEXT["used_after_reset"] not in lk_lbl:
                            lk_lbl = f"{lk_lbl} · {uar_txt}"
                    rec = {
                        "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                        "cred_refs": [],
                        "status": st_key, "status_text": temporal.STATUS_TEXT[st_key],
                        "likelihood": lk, "likelihood_label": lk_lbl,
                        "used_after_reset": bool(has_pru),
                        "post_reset_accounts": list(pru_accts),
                        "post_reset_note": uar_txt if has_pru else "",
                        "hop_count": len(hops_list),
                        "t_start": int(t_start) if t_start is not None else None,
                        "t_end": int(t_end) if t_end is not None else None,
                        "time_span_s": t_span,
                        "hops": hops_list,
                        "blocked_reason": uar_txt if st_key == "used_after_reset" else "",
                    }
                else:
                    if st_key == "impossible_before":
                        blocked = f"{temporal.STATUS_TEXT[st_key]} (ended before {anchor_node['label']})"
                    elif st_key == "unlinked":
                        blocked = f"{temporal.STATUS_TEXT[st_key]} (no path from {anchor_node['label']})"
                    else:
                        blocked = temporal.STATUS_TEXT.get(st_key, temporal.STATUS_TEXT["unlinked"])
                    lk, lk_lbl = _chain_status_label(st_key, blocked=blocked)
                    rec = {
                        "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                        "cred_refs": [],
                        "status": st_key, "status_text": temporal.STATUS_TEXT.get(st_key, temporal.STATUS_TEXT["unlinked"]),
                        "likelihood": lk, "likelihood_label": lk_lbl,
                        "hop_count": 0, "t_start": None, "t_end": None, "time_span_s": None,
                        "hops": [], "blocked_reason": blocked,
                    }
            else:
                st_key = "unlinked"
                blocked = f"{temporal.STATUS_TEXT[st_key]} (no path from {anchor_node['label']})"
                lk, lk_lbl = _chain_status_label(st_key, blocked=blocked)
                rec = {
                    "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                    "cred_refs": [],
                    "status": st_key, "status_text": temporal.STATUS_TEXT[st_key],
                    "likelihood": lk, "likelihood_label": lk_lbl,
                    "hop_count": 0, "t_start": None, "t_end": None, "time_span_s": None,
                    "hops": [], "blocked_reason": blocked,
                }
            paths_by_target[target_nid] = rec
        if cred_ref and cred_ref not in rec["cred_refs"]:
            rec["cred_refs"].append(cred_ref)
        return rec

    def _mark_independent(rec, item):
        ind_lbl = temporal.STATUS_TEXT["independent"]
        ind_reason = f"Direct activity on target (not via {anchor_node['label']})"
        rec["status"] = "independent"
        rec["status_text"] = ind_lbl
        rec["likelihood"] = "independent"
        rec["likelihood_label"] = ind_lbl
        rec["hops"] = []
        rec["hop_count"] = 0
        rec["blocked_reason"] = ind_reason
        if item is not None:
            item["chain_status"] = "independent"
            item["chain_status_text"] = ind_lbl
            item["chain_likelihood"] = "independent"
            item["chain_label"] = ind_lbl
            item["chain_hops"] = []
            item["chain_blocked"] = ind_reason

    def _is_before_blocked(rec_or_item):
        st = str(rec_or_item.get("status") or rec_or_item.get("chain_status") or "").lower()
        br = str(rec_or_item.get("blocked_reason") or rec_or_item.get("chain_blocked") or "").lower()
        return st in ("impossible_before", "impossible_revoked") or "happened before" in br or br.startswith("out of time order")

    changed_any = False
    cred_target_nids = []
    for c in (assessment or {}).get("credentials") or []:
        if c.get("tier") == "non_secret":
            c.update(chain_status="none", chain_status_text="", chain_likelihood="none",
                     chain_label="", chain_hops=[], chain_blocked="")
            continue
        acc = c.get("account") or ""
        t_nid = None
        if acc and acc.lower() != "not named":
            t_nid = resolve_nid(acc, "account")
        if not t_nid and c.get("hosts"):
            t_nid = resolve_nid(c["hosts"][0], "host")
        rec = eval_target(t_nid, acc if (acc and acc.lower() != "not named") else ((c.get("hosts") or [""])[0]),
                          "Account" if (acc and acc.lower() != "not named") else "Host", cred_ref=c["ref"])
        cred_target_nids.append((c, t_nid))
        direct_ab = bool(c.get("direct_abuse"))
        hygiene_ctx = bool(c.get("is_hygiene_ctx"))
        cred_pru_lbl = ""
        if acc and acc.lower() != "not named":
            cred_pru_lbl = (
                post_reset_by_label.get(acc.lower())
                or post_reset_by_principal.get(acc.lower())
                or _post_reset_label_for_node(t_nid)
            )
        if cred_pru_lbl:
            uar_msg = _format_post_reset_badge([cred_pru_lbl])
            c["used_after_reset"] = True
            if uar_msg not in c["risk_reasons"]:
                c["risk_reasons"].insert(0, uar_msg)
        if rec:
            c["chain_status"] = rec["status"]
            c["chain_status_text"] = rec["status_text"]
            c["chain_likelihood"] = rec["likelihood"]
            c["chain_label"] = rec["likelihood_label"]
            c["chain_hops"] = rec["hops"]
            c["chain_blocked"] = rec["blocked_reason"]
            if rec.get("used_after_reset") or rec["status"] == "used_after_reset":
                c["used_after_reset"] = True
                uar_msg = rec.get("post_reset_note") or _format_post_reset_badge(rec.get("post_reset_accounts") or ([cred_pru_lbl] if cred_pru_lbl else []))
                if uar_msg not in c["risk_reasons"]:
                    c["risk_reasons"].insert(0, uar_msg)
            if rec["status"] == "confirmed" and c["tier"] == "at_risk":
                c["tier"] = "compromise"
                c["tier_label"] = _TIER_LABELS["compromise"]
                msg = (f"Forward-in-time chain from {anchor_node['label']} "
                       f"({rec['hop_count']} hop{'s' if rec['hop_count'] != 1 else ''}, {rec['status_text']})")
                if msg not in c["risk_reasons"]:
                    c["risk_reasons"].insert(0, msg)
                changed_any = True
            elif c["tier"] == "compromise" and rec["likelihood"] in ("unlinked", "weak", "independent", "ambiguous"):
                if direct_ab or rec["likelihood"] == "independent":
                    _mark_independent(rec, c)
                else:
                    is_ooo = _is_before_blocked(rec)
                    new_tier = "log_leak" if (hygiene_ctx or is_ooo) else "at_risk"
                    c["tier"] = new_tier
                    c["tier_label"] = _TIER_LABELS[new_tier]
                    why_d = rec["blocked_reason"] or f"{rec['status_text']} from {anchor_node['label']}"
                    note = f"Not rated Likely Compromise: no direct account abuse and {why_d}"
                    if note not in c["mitigating"]:
                        c["mitigating"].insert(0, note)
                    changed_any = True
            elif c["tier"] == "at_risk" and not direct_ab and _is_before_blocked(rec):
                if hygiene_ctx:
                    c["tier"] = "log_leak"
                    c["tier_label"] = _TIER_LABELS["log_leak"]
                    changed_any = True
                if rec["blocked_reason"] not in c["mitigating"]:
                    c["mitigating"].append(rec["blocked_reason"])
            elif rec["likelihood"] == "unlinked" and rec["blocked_reason"]:
                if rec["blocked_reason"] not in c["mitigating"]:
                    c["mitigating"].append(rec["blocked_reason"])
            _tord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
            if _tord.get(c["tier"], 3) < _tord.get(rec.get("tier", "non_secret"), 3):
                rec["tier"] = c["tier"]
                rec["tier_label"] = c["tier_label"]
        else:
            unlk = temporal.STATUS_TEXT["unlinked"]
            c.update(chain_status="unlinked", chain_status_text=unlk, chain_likelihood="unlinked",
                     chain_label=unlk, chain_hops=[], chain_blocked=f"{unlk} (no path from {anchor_node['label']})")
            if c["tier"] == "compromise" and not direct_ab:
                new_tier = "log_leak" if hygiene_ctx else "at_risk"
                c["tier"] = new_tier
                c["tier_label"] = _TIER_LABELS[new_tier]
                changed_any = True

    kept_blast = []
    blast_target_nids = []
    for b in (assessment or {}).get("blast_radius") or []:
        t_nid = resolve_nid(b.get("asset"), b.get("kind") or "")
        rec = eval_target(t_nid, b.get("asset"), b.get("kind") or "Asset")
        direct_ab = bool(b.get("direct_abuse"))
        if rec:
            b["chain_status"] = rec["status"]
            b["chain_status_text"] = rec["status_text"]
            b["chain_likelihood"] = rec["likelihood"]
            b["chain_label"] = rec["likelihood_label"]
            b["chain_hops"] = rec["hops"]
            b["chain_blocked"] = rec["blocked_reason"]
            if rec.get("used_after_reset") or rec["status"] == "used_after_reset":
                b["used_after_reset"] = True
                uar_msg = rec.get("post_reset_note") or _format_post_reset_badge(rec.get("post_reset_accounts") or [])
                if uar_msg not in b["reasons"]:
                    b["reasons"].insert(0, uar_msg)
                if not b.get("post_use"):
                    b["post_use"] = uar_msg
            if rec["status"] == "confirmed" and b["tier"] == "at_risk":
                b["tier"] = "compromise"
                b["tier_label"] = _TIER_LABELS["compromise"]
                msg = (f"Forward-in-time chain from {anchor_node['label']} "
                       f"({rec['hop_count']} hop{'s' if rec['hop_count'] != 1 else ''}, {rec['status_text']})")
                if msg not in b["reasons"]:
                    b["reasons"].insert(0, msg)
                changed_any = True
            elif b["tier"] == "compromise" and rec["likelihood"] in ("unlinked", "weak", "independent", "ambiguous"):
                if direct_ab or rec["likelihood"] == "independent":
                    _mark_independent(rec, b)
                else:
                    if _is_before_blocked(rec):
                        b["tier"] = "log_leak"
                        b["tier_label"] = _TIER_LABELS["log_leak"]
                        rec["tier"] = "log_leak"
                        rec["tier_label"] = _TIER_LABELS["log_leak"]
                        changed_any = True
                        continue
                    b["tier"] = "at_risk"
                    b["tier_label"] = _TIER_LABELS["at_risk"]
                    changed_any = True
            elif b["tier"] == "compromise" and rec["likelihood"] == "possible" and (
                not direct_ab or nodes.get(t_nid, {}).get("typ") == "domain"
            ):
                b["tier"] = "at_risk"
                b["tier_label"] = _TIER_LABELS["at_risk"]
                changed_any = True
            elif b["tier"] == "at_risk" and not direct_ab and _is_before_blocked(rec):
                if rec.get("tier") == "log_leak":
                    b["tier"] = "log_leak"
                    b["tier_label"] = _TIER_LABELS["log_leak"]
                    changed_any = True
                    continue
            _tord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
            if _tord.get(b["tier"], 3) < _tord.get(rec.get("tier", "non_secret"), 3):
                rec["tier"] = b["tier"]
                rec["tier_label"] = b["tier_label"]
        else:
            unlk = temporal.STATUS_TEXT["unlinked"]
            b.update(chain_status="unlinked", chain_status_text=unlk, chain_likelihood="unlinked",
                     chain_label=unlk, chain_hops=[], chain_blocked=f"{unlk} (no path from {anchor_node['label']})")
            if b["tier"] == "compromise" and not direct_ab:
                b["tier"] = "at_risk"
                b["tier_label"] = _TIER_LABELS["at_risk"]
                changed_any = True
        kept_blast.append(b)
        blast_target_nids.append((b, t_nid))
    if assessment is not None:
        assessment["blast_radius"] = kept_blast

    # Final consistency pass: zero contradictions between Tier, Status, and Trail
    _tord_final = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
    for rec in paths_by_target.values():
        if rec.get("likelihood") == "independent":
            rec["hops"] = []
            rec["hop_count"] = 0
            if not rec.get("blocked_reason") or _is_before_blocked(rec):
                rec["blocked_reason"] = f"Direct activity on target (not via {anchor_node['label']})"
        elif rec.get("tier") == "compromise" and _is_before_blocked(rec):
            rec["tier"] = "log_leak"
            rec["tier_label"] = _TIER_LABELS["log_leak"]
            changed_any = True
    for item, t_nid in (*cred_target_nids, *blast_target_nids):
        rec = paths_by_target.get(t_nid) if t_nid else None
        if rec is None:
            continue
        if rec.get("likelihood") == "independent":
            item["chain_status"] = "independent"
            item["chain_status_text"] = rec["status_text"]
            item["chain_likelihood"] = "independent"
            item["chain_label"] = rec["likelihood_label"]
            item["chain_hops"] = []
            item["chain_blocked"] = rec["blocked_reason"]
        elif item.get("tier") == "compromise" and _is_before_blocked(item):
            if item.get("direct_abuse"):
                _mark_independent(rec, item)
            else:
                item["tier"] = "log_leak"
                item["tier_label"] = _TIER_LABELS["log_leak"]
                changed_any = True
    target_best_tier = {}
    for item, t_nid in (*cred_target_nids, *blast_target_nids):
        if not t_nid:
            continue
        t_val = item.get("tier")
        if t_val in _tord_final:
            prev = target_best_tier.get(t_nid)
            if prev is None or _tord_final[t_val] < _tord_final[prev]:
                target_best_tier[t_nid] = t_val
    for t_nid, best_t in target_best_tier.items():
        rec = paths_by_target.get(t_nid)
        if rec is not None and rec.get("tier") != best_t:
            rec["tier"] = best_t
            rec["tier_label"] = _TIER_LABELS.get(best_t, best_t)
    direct_by_nid = {t_nid for item, t_nid in (*cred_target_nids, *blast_target_nids) if t_nid and item.get("direct_abuse")}
    for t_nid, rec in paths_by_target.items():
        if rec.get("tier") == "compromise" and rec.get("status") not in ("confirmed", "anchor", "independent", "used_after_reset"):
            if t_nid not in direct_by_nid or nodes.get(t_nid, {}).get("typ") == "domain":
                rec["tier"] = "at_risk"
                rec["tier_label"] = _TIER_LABELS["at_risk"]
                changed_any = True

    _st_ord = {"confirmed": 0, "plausible": 1, "used_after_reset": 2, "independent": 3, "ambiguous": 4,
               "impossible_revoked": 5, "impossible_before": 6, "search_incomplete": 7, "unlinked": 8}
    if changed_any and assessment:
        creds_list = assessment.get("credentials") or []
        br_list = assessment.get("blast_radius") or []
        sm = assessment["summary"]
        sm["compromise_creds"] = sum(1 for c in creds_list if c["tier"] == "compromise")
        sm["at_risk_creds"] = sum(1 for c in creds_list if c["tier"] == "at_risk")
        sm["log_leak_count"] = sum(1 for c in creds_list if c["tier"] == "log_leak")
        sm["compromise_count"] = max(sm["compromise_creds"], sum(1 for b in br_list if b["tier"] == "compromise"))
        sm["at_risk_count"] = max(sm["at_risk_creds"], sum(1 for b in br_list if b["tier"] == "at_risk"))
        tier_ord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
        br_list.sort(key=lambda x: (tier_ord.get(x["tier"], 3), _st_ord.get(x.get("chain_status"), 7), x["asset"].lower()))
        creds_list.sort(key=lambda x: (tier_ord.get(x["tier"], 3), _st_ord.get(x.get("chain_status"), 7), x["ref"]))

    paths_out = sorted(
        (p for p in paths_by_target.values() if p["target_id"] != anchor_id),
        key=lambda p: (_st_ord.get(p.get("status"), 7), p["hop_count"], p["target"].lower()),
    )
    # Selection by stated criteria (compromise > at_risk > key entity > earliest first seen); show "+N more" if trimmed.
    _cand_display_cap = 12
    cand_shown = candidates[:_cand_display_cap]
    cand_omitted = max(0, len(candidates) - len(cand_shown))
    cand_out = [
        {"id": n["id"], "label": n["label"], "typ": n["typ"],
         "t0": int(n["t0"]) if n.get("t0") is not None else None}
        for _, _, _, n in cand_shown
    ]
    return {
        "anchor": {
            "id": anchor_node["id"], "label": anchor_node["label"], "typ": anchor_node["typ"],
            "t0": int(anchor_t0) if anchor_t0 is not None else None,
        },
        "candidates": cand_out,
        "candidates_omitted": cand_omitted,
        "candidates_more_label": f"+{cand_omitted} more" if cand_omitted else "",
        "paths": paths_out,
        "post_reset_alerts": post_reset_alerts,
    }


def creds_payload(model, res=None, assessment=None):
    """Structured Credentials found rows (the ONLY payload that carries clear-text credential values)."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr
    hits = (res or {}).get("hits") or []
    by_ref = (assessment or {}).get("by_ref") or {}
    out = []
    for r in model.get("creds") or []:
        raw_ref = "; ".join(x for x in [inc._rows_text(r["hits"])] +
                            [f"network run {j} (credentials.jsonl)" for j in r["runs"]] if x)
        samples, seen_snip = [], set()
        val = inc.cred_value(r)
        for idx in sorted(r.get("hits") or ()):
            if len(samples) >= 5 or not (0 <= idx < len(hits)):
                continue
            h = hits[idx]
            snip = _cred_excerpt(h.get("raw") or "", r.get("value") or "")
            if not snip or snip in seen_snip:
                continue
            seen_snip.add(snip)
            src = " · ".join(x for x in (h.get("idx"), h.get("st")) if x)
            samples.append([h.get("t"), h.get("host") or "", src, snip])
        a = by_ref.get(r["n"]) or {}
        ctype = cr.cred_type(r.get("value") or "", r.get("fields") or (), r.get("verdict") or "")
        pq = cr.password_quality(r.get("value") or "", verd=r.get("verdict") or "", ctype=ctype)
        out.append({
            "ref": r["n"],
            "cred_type": ctype,
            "quality": a.get("quality") or pq["code"],
            "quality_label": a.get("quality_label") or pq["label"],
            "quality_detail": a.get("quality_detail") or pq["detail"],
            "value": val,
            "verdict": r["verdict"],
            "why": r["why"],
            "shape": r["shape"],
            "account": r["account"] or "not named",
            "fields": list(r["fields"]),
            "channels": [inc._DISCLOSED_CELL[c] for c in r["channels"]],
            "sources": list(r["sources"]),
            "hosts": sorted(r["hosts"]),
            "t0": r["t0"],
            "t1": r["t1"],
            "events": int(r["events"]),
            "steps": list(dict.fromkeys(str(s["n"]) for s in r["steps"] if "n" in s)),
            "raw": raw_ref,
            "samples": samples,
            "tier": a.get("tier") or "",
            "tier_label": a.get("tier_label") or "",
            "exposure_vector": a.get("exposure_vector") or "",
            "who_could_see": a.get("who_could_see") or "",
            "risk_reasons": list(a.get("risk_reasons") or []),
            "mitigating": list(a.get("mitigating") or []),
            "blast_radius": list(a.get("blast_radius") or []),
            "blind_spots": list(a.get("blind_spots") or []),
            "chain_status": a.get("chain_status") or "",
            "chain_status_text": a.get("chain_status_text") or "",
            "chain_likelihood": a.get("chain_likelihood") or "",
            "chain_label": a.get("chain_label") or "",
            "chain_hops": list(a.get("chain_hops") or []),
            "chain_blocked": a.get("chain_blocked") or "",
        })
    return out


def _sources_graph(res, out_eps, ents, http_analysis):
    """Build first-class Log Source nodes (index · sourcetype) and their exact relationships to key entities,
    discovered signal entities, episodes, and HTTP payload matches so the Maltego canvas can represent the
    full log-source topology."""
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    by = {}

    def ensure(name):
        s = str(name or "").strip()
        if not s:
            return None
        d = by.get(s)
        if d is None:
            idx, sep, st = s.partition(" · ")
            d = by[s] = {
                "name": s,
                "index": idx if sep else "",
                "sourcetype": st if sep else s,
                "events": 0,
                "peak": 0,
                "key_entities": [],
                "entities": [],
                "episodes": [],
                "sev": "low",
                "http_matches": 0,
                "first_t": None,
                "last_t": None,
            }
        return d

    for src, pts in (res.get("series") or {}).items():
        d = ensure(src)
        if d is None:
            continue
        for t, n in pts or []:
            ni = int(n or 0)
            d["events"] += ni
            if ni > d["peak"]:
                d["peak"] = ni
            if ni > 0 and t is not None:
                ti = int(t)
                d["first_t"] = ti if d["first_t"] is None else min(d["first_t"], ti)
                d["last_t"] = ti if d["last_t"] is None else max(d["last_t"], ti)

    for e in out_eps:
        d = ensure(e.get("source"))
        if d is None:
            continue
        if e["id"] not in d["episodes"]:
            d["episodes"].append(e["id"])
        if d["events"] == 0 and e.get("count"):
            d["events"] += int(e["count"])
        if sev_rank.get(e.get("sev"), 2) < sev_rank.get(d["sev"], 2):
            d["sev"] = e["sev"]
        for k in e.get("key_entities") or []:
            if k not in d["key_entities"]:
                d["key_entities"].append(k)
        for ent in e.get("ents") or []:
            v = ent.get("value")
            if v and (ent.get("linkable") or ent.get("driver")) and v not in d["entities"]:
                d["entities"].append(v)
        if e.get("t") is not None:
            d["first_t"] = e["t"] if d["first_t"] is None else min(d["first_t"], e["t"])
        t1 = e.get("t1") if e.get("t1") is not None else e.get("t")
        if t1 is not None:
            d["last_t"] = t1 if d["last_t"] is None else max(d["last_t"], t1)

    for ent in ents.values():
        for src in ent.get("sources") or []:
            d = ensure(src)
            if d is None:
                continue
            target_list = d["key_entities"] if ent.get("key") else d["entities"]
            if ent["value"] not in target_list:
                target_list.append(ent["value"])

    for hit in (http_analysis or {}).get("items") or []:
        for src in hit.get("log_sources") or [hit.get("log_source")]:
            d = ensure(src)
            if d is None:
                continue
            d["http_matches"] += 1
            if sev_rank.get(hit.get("sev"), 2) < sev_rank.get(d["sev"], 2):
                d["sev"] = hit["sev"]

    rows = sorted(by.values(), key=lambda x: (
        sev_rank.get(x["sev"], 2), -len(x["episodes"]), -x["http_matches"], -x["events"], x["name"]
    ))
    for i, r in enumerate(rows, 1):
        r["id"] = f"S{i}"
    return rows


_CMD_URL_RE = re.compile(r"https?://([^\s\"'<>|;)]+)", re.I)
_CMD_BIN_RE = re.compile(r"^(?:[\w./\\-]*/)?(curl|wget|fetch|http|python[23]?|perl|ruby|php|bash|sh|nc|ncat|ssh|scp|sftp|powershell|pwsh|invoke-webrequest|iwr)\b", re.I)
_CMD_METHOD_RE = re.compile(r"(?:^|\s)-X\s*([A-Z]{3,10})\b|\b(GET|POST|PUT|DELETE|PATCH|HEAD)\b")


def _extract_cmd_targets(cmd):
    """Extract binary, target hostnames/IPs, URL paths, and HTTP method from a rebuilt shell command."""
    s = str(cmd or "").strip()
    if not s:
        return None
    m_bin = _CMD_BIN_RE.match(s)
    binary = m_bin.group(1).lower() if m_bin else _short_proc(s.split()[0]).lower()
    hosts, paths, urls = set(), set(), []
    for m in _CMD_URL_RE.finditer(s):
        full = m.group(0).rstrip(".,;\"'")
        rest = m.group(1).rstrip(".,;\"'")
        host_port, sep, path_part = rest.partition("/")
        host_only = host_port.split("@")[-1].split(":")[0].strip().lower()
        if host_only and len(host_only) >= 3:
            hosts.add(host_only)
        if sep and path_part:
            p_clean = "/" + path_part.split("?", 1)[0].split("#", 1)[0].strip()
            if len(p_clean) >= 4:
                paths.add(p_clean.lower())
        if full not in urls:
            urls.append(full)
    m_meth = _CMD_METHOD_RE.search(s)
    method = (m_meth.group(1) or m_meth.group(2) or "").upper() if m_meth else ""
    return {"binary": binary, "cmd": s, "hosts": hosts, "paths": paths, "urls": urls, "method": method}


def _correlate_commands_and_ids(out_eps):
    """Directly link process-execution command episodes (e.g. auditd curl/wget) with Suricata/IDS alert
    episodes via shared URL path, destination hostname/IP, user-agent + tight time overlap, or shared host/IP
    within 15 minutes. Mutates episodes in-place with `ids_matches` and `cmd_matches` and returns matched link
    descriptors for `_build_relations()` and `_structured_answers()`."""
    from voyager.analyzers.anomalies import rules as _rules

    cmd_eps = []
    ids_eps = []
    for ep in out_eps:
        # Collect rebuilt commands from interpreted events & episode kinds
        cmds = []
        seen_cmd = set()
        for ev in (ep.get("events") or []):
            t_ev = ev[0] if len(ev) > 0 else ep.get("t")
            h_ev = ev[1] if len(ev) > 1 else ""
            raw_ev = ev[2] if len(ev) > 2 else ""
            flds = ev[4] if len(ev) > 4 and isinstance(ev[4], dict) else {}
            c_txt = str(flds.get("ps_decoded") or flds.get("decoded_command") or flds.get("command") or "").strip()
            if c_txt and c_txt not in seen_cmd:
                seen_cmd.add(c_txt)
                info = _extract_cmd_targets(c_txt)
                if info:
                    info.update(t=t_ev, host=h_ev, user=flds.get("user") or "", parent=flds.get("parent") or "")
                    cmds.append(info)
        for k in (ep.get("kinds") if isinstance(ep.get("kinds"), list) else ()):
            kf = k.get("fields") or {}
            c_txt = str(kf.get("command") or "").strip()
            if k.get("raw") and ('"EXECVE"' in str(k["raw"]) or '"SYSCALL"' in str(k["raw"])):
                j_res = _interpret_json_event(str(k["raw"]))
                if j_res and j_res[1].get("command"):
                    c_txt = j_res[1]["command"]
            if c_txt and c_txt not in seen_cmd:
                seen_cmd.add(c_txt)
                info = _extract_cmd_targets(c_txt)
                if info:
                    info.update(t=k.get("t") or ep.get("t"), host=(ep.get("hosts") or [""])[0],
                                user=kf.get("user") or "", parent=kf.get("parent") or "")
                    cmds.append(info)
        if cmds:
            ep_hosts = {str(h).lower() for h in (ep.get("hosts") or ()) if h}
            ep_ents = {str(x.get("value") or "").lower() for x in (ep.get("ents") or ()) if x.get("value")}
            cmd_eps.append({"ep": ep, "cmds": cmds, "hosts": ep_hosts, "ents": ep_ents})

        # Collect Suricata / IDS alert metadata from episode detections & raw events
        is_ids = any(d.get("rule") == "ids.alert" for d in (ep.get("det_items") or ())) or (
            "suricata" in str(ep.get("source") or "").lower() or "ids" in str(ep.get("cats") or ())
        )
        if is_ids:
            sigs, src_ips, dst_ips, http_hosts, http_paths, uas = [], set(), set(), set(), set(), set()
            for ev in (ep.get("events") or []):
                raw_ev = ev[2] if len(ev) > 2 else ""
                a = _rules.ids_alert(raw_ev)
                if a:
                    if a.get("signature") and a["signature"] not in sigs:
                        sigs.append(a["signature"])
                    if a.get("src"):
                        src_ips.add(a["src"].lower())
                    if a.get("dst"):
                        dst_ips.add(a["dst"].lower())
                    if a.get("http_host"):
                        http_hosts.add(a["http_host"].lower())
                    if a.get("http_url"):
                        p_clean = a["http_url"].split("?", 1)[0].split("#", 1)[0].strip().lower()
                        if len(p_clean) >= 4:
                            http_paths.add(p_clean)
                    if a.get("user_agent"):
                        uas.add(a["user_agent"].lower())
            # Also collect entities attached to the IDS episode (IPs, domains, hosts, URLs)
            for x in (ep.get("ents") or ()):
                vl = str(x.get("value") or "").strip().lower()
                if not vl:
                    continue
                if x.get("typ") == "ip":
                    dst_ips.add(vl)
                elif x.get("typ") in ("domain", "host"):
                    http_hosts.add(vl)
                elif x.get("typ") == "url":
                    if "/" in vl:
                        http_paths.add("/" + vl.split("/", 1)[1].split("?", 1)[0])
            ep_hosts = {str(h).lower() for h in (ep.get("hosts") or ()) if h}
            if not sigs:
                sigs = [ep.get("headline") or ep.get("what") or "IDS alert"]
            ids_eps.append({
                "ep": ep, "sigs": sigs, "src_ips": src_ips, "dst_ips": dst_ips,
                "http_hosts": http_hosts, "http_paths": http_paths, "uas": uas, "hosts": ep_hosts,
            })

    def _window_delta(ep_a, ep_b):
        a0, a1 = ep_a.get("t"), ep_a.get("t1") if ep_a.get("t1") is not None else ep_a.get("t")
        b0, b1 = ep_b.get("t"), ep_b.get("t1") if ep_b.get("t1") is not None else ep_b.get("t")
        if a0 is None or b0 is None:
            return None
        if a1 < b0:
            return int(b0 - a1)
        if b1 < a0:
            return int(a0 - b1)
        return 0

    links_out = []
    for ce in cmd_eps:
        ep_c = ce["ep"]
        for ie in ids_eps:
            ep_i = ie["ep"]
            if ep_c["id"] == ep_i["id"]:
                continue
            delta = _window_delta(ep_c, ep_i)
            best = None
            for c in ce["cmds"]:
                reasons = []
                score = 0
                target_hit = ""
                # 1. Exact URI path match (strongest signal)
                shared_paths = sorted(p for p in c["paths"] if p in ie["http_paths"]
                                      or any(ip_p in p or p in ip_p for ip_p in ie["http_paths"] if len(ip_p) >= 6))
                if shared_paths:
                    score += 5
                    target_hit = shared_paths[0]
                    reasons.append(f"URL path {shared_paths[0]}")
                # 2. Target hostname / domain / IP in command URL matches Suricata http.hostname / tls.sni / dst_ip
                ids_all_targets = ie["http_hosts"] | ie["dst_ips"] | ie["src_ips"] | ie["hosts"]
                shared_hosts = sorted(h for h in c["hosts"] if h in ids_all_targets
                                      or any(h.split(".")[0] == ih.split(".")[0] and len(h.split(".")[0]) >= 4
                                             for ih in ids_all_targets if not re.fullmatch(r"[\d.]+", h)))
                if shared_hosts:
                    score += 4
                    target_hit = target_hit or shared_hosts[0]
                    reasons.append(f"target {shared_hosts[0]}")
                # 3. User-Agent matches command binary (e.g. curl/7.x) within 15 minutes
                ua_match = any(c["binary"] in ua for ua in ie["uas"] if len(c["binary"]) >= 3)
                if ua_match and (delta is None or delta <= 900):
                    score += 3
                    reasons.append(f"UA matches {c['binary']}")
                # 4. Shared source/sensor host or IP entity between command episode and IDS episode within 15 min
                shared_ep_ent = sorted((ce["hosts"] | ce["ents"]) & (ie["hosts"] | ie["src_ips"] | ie["dst_ips"]))
                if shared_ep_ent and (delta is None or delta <= 900):
                    score += 2
                    target_hit = target_hit or shared_ep_ent[0]
                    reasons.append(f"shared {shared_ep_ent[0]}")
                if score >= 3 and (delta is None or delta <= 3600 or score >= 5):
                    cand = (score, -(delta or 0), c, ", ".join(reasons), target_hit or (c["urls"][0] if c["urls"] else c["binary"]))
                    if best is None or cand[:2] > best[:2]:
                        best = cand
            if best is None:
                continue
            _, _, c_win, via_txt, tgt_s = best
            ep_c.setdefault("ids_matches", []).append({
                "ep": ep_i["id"], "signature": ie["sigs"][0], "via": via_txt,
                "delta_s": delta, "target": tgt_s, "binary": c_win["binary"],
            })
            ep_i.setdefault("cmd_matches", []).append({
                "ep": ep_c["id"], "binary": c_win["binary"], "cmd": c_win["cmd"],
                "user": c_win.get("user") or "", "parent": c_win.get("parent") or "",
                "via": via_txt, "delta_s": delta, "target": tgt_s,
            })
            links_out.append({
                "cmd_ep": ep_c["id"], "ids_ep": ep_i["id"],
                "binary": c_win["binary"], "cmd": c_win["cmd"],
                "signature": ie["sigs"][0], "via": via_txt, "target": tgt_s,
                "src_host": c_win.get("host") or (ep_c.get("hosts") or [""])[0],
                "dst": next(iter(c_win["hosts"]), "") or next(iter(ie["http_hosts"] | ie["dst_ips"]), ""),
                "t0": min(x for x in (ep_c.get("t"), ep_i.get("t")) if x is not None) if (ep_c.get("t") or ep_i.get("t")) else None,
                "t1": max(x for x in (ep_c.get("t1") or ep_c.get("t"), ep_i.get("t1") or ep_i.get("t")) if x is not None) if (ep_c.get("t") or ep_i.get("t")) else None,
                "sev": "high" if ("high" in (ep_c.get("sev"), ep_i.get("sev"))) else "medium",
            })
    return links_out


_K_PLACEHOLDER_RE = re.compile(r"^(?:password(?:\s+of\s+.+?)?\s*\(?K\d+\)?|K\d+(?:\s*[·:-].*)?)$", re.I)
_K_IN_LABEL_RE = re.compile(r"\s*\(?\bK\d+\b\)?")


def _is_k_placeholder(val):
    return bool(_K_PLACEHOLDER_RE.match(str(val or "").strip()))


def _build_relations(out_eps, raw_creds, cred_key_map, logon_rows, http_analysis, keys, label_to_cred=None, cmd_ids_links=None, assessment=None, windows_analysis=None):
    """Build direct semantic Entity -> Entity links (with severity, episodes, sources, and User <-> Password
    hard identity links) so detected events render as severity-colored links rather than extra graph nodes."""
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    key_low = {k.lower(): k for k in (keys or ())}
    cred_key_map = cred_key_map or {}
    label_to_cred = label_to_cred or {}
    by_key = {}

    def norm_typ(t, val):
        t = str(t or "").strip().lower()
        if t in ("key", ""):
            return infer_type(val)
        if t in ("user", "username", "acct"):
            return "account"
        if t in ("ip_address", "client_ip", "src_ip"):
            return "ip"
        if t in ("site", "computer", "server"):
            return "host"
        return t

    def add_rel(ft, fv, tt, tv, label, cat, sev="low", *, hard=False, relevant=True,
                ep_id=None, ep_ids=None, source=None, sources=None, rules=None, count=1, t0=None, t1=None, summary=""):
        fv, tv = str(fv or "").strip(), str(tv or "").strip()
        if not fv or not tv or fv.lower() == tv.lower():
            return
        if fv in ("(unknown host)", "not named", "-") or tv in ("(unknown host)", "not named", "-"):
            return
        if ft != "source" and fv.lower() in label_to_cred:
            fv = label_to_cred[fv.lower()]
            ft = "cred_key"
        if tt != "source" and tv.lower() in label_to_cred:
            tv = label_to_cred[tv.lower()]
            tt = "cred_key"
        if ft != "source" and fv.lower() in cred_key_map:
            fv = cred_key_map[fv.lower()]
            ft = "cred_key"
        if tt != "source" and tv.lower() in cred_key_map:
            tv = cred_key_map[tv.lower()]
            tt = "cred_key"
        # Never allow abstract K## placeholder nodes onto the graph
        if ft != "source" and _is_k_placeholder(fv):
            return
        if tt != "source" and _is_k_placeholder(tv):
            return
        ft = "cred_key" if ft == "cred_key" else norm_typ(ft, fv)
        tt = "cred_key" if tt == "cred_key" else norm_typ(tt, tv)
        if fv.lower() == tv.lower():
            return
        # Canonicalize mapped key entity casing
        if ft not in ("source", "cred", "cred_key") and fv.lower() in key_low:
            fv = key_low[fv.lower()]
        if tt not in ("source", "cred", "cred_key") and tv.lower() in key_low:
            tv = key_low[tv.lower()]
        # Merge identical (from, to, cat, short_label) links across episodes; strip any K## tokens from labels
        short_lbl = _K_IN_LABEL_RE.sub("", str(label or cat)).strip()[:64] or str(cat)
        k = (ft, fv.lower(), tt, tv.lower(), cat, short_lbl.lower())
        r = by_key.get(k)
        if r is None:
            r = by_key[k] = {
                "from_typ": ft, "from_val": fv, "to_typ": tt, "to_val": tv,
                "label": short_lbl, "cat": cat, "sev": sev, "hard": bool(hard),
                "relevant": bool(relevant), "episodes": [], "sources": [], "rules": [],
                "count": 0, "t0": None, "t1": None, "summary": str(summary or ""),
            }
        else:
            if sev_rank.get(sev, 2) < sev_rank.get(r["sev"], 2):
                r["sev"] = sev
            if hard:
                r["hard"] = True
            if relevant:
                r["relevant"] = True
            if summary and not r["summary"]:
                r["summary"] = str(summary)
        r["count"] += max(1, int(count or 1))
        for eid in ([ep_id] if ep_id else []) + list(ep_ids or []):
            if eid and eid not in r["episodes"]:
                r["episodes"].append(eid)
        for src_name in ([source] if source else []) + list(sources or []):
            if src_name and src_name not in r["sources"]:
                r["sources"].append(src_name)
        for rl in (rules or ()):
            rl_s = str(rl or "").strip().lower()
            if rl_s and rl_s not in r["rules"]:
                r["rules"].append(rl_s)
        if t0 is not None:
            r["t0"] = t0 if r["t0"] is None else min(r["t0"], t0)
        end_t = t1 if t1 is not None else t0
        if end_t is not None:
            r["t1"] = end_t if r["t1"] is None else max(r["t1"], end_t)

    # 1. User <-> Password HARD links (only when password is a mapped key entity; ZERO K## nodes on the graph!)
    #    For unmapped clear credentials with a named account + host, link Host -> Account directly without any K## node.
    #    Demote pure passive log-hygiene leaks (tier == "log_leak") to low/background so red links stay high-signal.
    from voyager.analyzers.incident import creds as cr
    assess_by_ref = (assessment or {}).get("by_ref") or {}
    for r in raw_creds or []:
        is_clear = r.get("verdict") == cr.CLEAR
        a_info = assess_by_ref.get(r.get("n")) or {}
        a_tier = a_info.get("tier") or ("compromise" if is_clear else "non_secret")
        c_sev = "high" if a_tier == "compromise" else ("medium" if a_tier == "at_risk" else "low")
        c_rel = a_tier in ("compromise", "at_risk")
        c_lbl = (
            "Compromised credential" if a_tier == "compromise"
            else ("Credential at risk" if a_tier == "at_risk"
                  else ("Log leak (hygiene)" if a_tier == "log_leak" else f"Credential ({r['verdict']})"))
        )
        val = str(r.get("value") or "").strip()
        mapped_key = cred_key_map.get(val.lower())
        acc = (r.get("account") or "").strip()
        has_acc = bool(acc and acc.lower() != "not named")
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or []) if "n" in s))
        srcs = list(r.get("sources") or [])
        hosts = sorted(r.get("hosts") or ())
        if mapped_key:
            if has_acc:
                add_rel("account", acc, "cred_key", mapped_key, "password", "user_cred",
                        c_sev if is_clear else "low", hard=True, relevant=is_clear,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"Hard credential link ({a_info.get('tier_label') or r['verdict']}): mapped password belongs to account {acc}")
            for host in hosts:
                add_rel("host", host, "cred_key", mapped_key, c_lbl,
                        "cred", c_sev if is_clear else "low", relevant=c_rel,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} ({r['verdict']}) seen on {host}")
            if not hosts and srcs:
                add_rel("source", srcs[0], "cred_key", mapped_key, c_lbl,
                        "cred", c_sev if is_clear else "low", relevant=c_rel,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} ({r['verdict']}) seen in {srcs[0]}")
        elif is_clear and has_acc:
            for host in hosts:
                add_rel("host", host, "account", acc, c_lbl, "cred", c_sev,
                        relevant=c_rel, ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} for account {acc} on {host}")
            if not hosts and srcs:
                add_rel("source", srcs[0], "account", acc, c_lbl, "cred", c_sev,
                        relevant=c_rel, ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} for account {acc} in {srcs[0]}")

    # 2. HTTP & Network Payload Analyzer attack links (Source IP -> Target Site)
    for it in (http_analysis or {}).get("items") or []:
        stage = it.get("stage") or "probing"
        cat_lbl = it.get("category_label") or it.get("category") or "HTTP attack"
        lbl = f"{cat_lbl} ({stage})"
        rel_flag = stage != "probing"
        site = (it.get("site") or "").strip()
        ips = list(it.get("source_ips") or [])
        if not ips:
            # Fall back to IP key entity if the HTTP log omitted client_ip
            ips = [k for k in (keys or ()) if infer_type(k) == "ip"][:1]
        ep_list = list(it.get("episodes") or [])
        src_list = list(it.get("log_sources") or ([it.get("log_source")] if it.get("log_source") else []))
        src0 = src_list[0] if src_list else ""
        if ips and site and site != "(unknown host)":
            for ip in ips:
                add_rel("ip", ip, "host", site, lbl, "http", it.get("sev") or "medium",
                        relevant=rel_flag, ep_ids=ep_list, sources=src_list,
                        count=it.get("requests", 1), t0=it.get("t0"), t1=it.get("t1"),
                        summary=it.get("summary") or f"{lbl} on {site}{it.get('uri_path') or ''}")
        elif site and site != "(unknown host)" and src0:
            add_rel("source", src0, "host", site, lbl, "http", it.get("sev") or "medium",
                    relevant=rel_flag, ep_ids=ep_list, sources=src_list,
                    count=it.get("requests", 1), t0=it.get("t0"), t1=it.get("t1"),
                    summary=it.get("summary") or f"{lbl} on {site}")

    # 3. Detected Episodes -> Direct Entity-to-Entity severity links
    for ep in out_eps:
        is_base = ep.get("state") == "base"
        is_rel = (not is_base) and (ep.get("state") == "chain" or ep.get("group") is not None
                                    or ep.get("sev") == "high" or bool(ep.get("creds")))
        eid = ep["id"]
        src = ep.get("source") or ""
        sev = ep.get("sev") or "low"
        # Concise link label (prefer detection title over long headline)
        dets = ep.get("detections") or []
        ep_rules = [str(d.get("rule") or "").strip().lower() for d in (ep.get("det_items") or ()) if d.get("rule")]
        short_lbl = dets[0] if dets else (ep.get("headline") or ep.get("what") or "Activity")
        if len(dets) > 1:
            short_lbl = f"{dets[0]} (+{len(dets) - 1})"
        emitted = 0

        # 3a. Direct semantic pairs from interpreted event fields (no silent events[:40] cap)
        seen_pairs = set()
        for ev in (ep.get("events") or ()):
            flds = ev[4] if len(ev) > 4 and isinstance(ev[4], dict) else {}
            ev_host = ev[1] or (ep.get("hosts") or [""])[0]
            subj = flds.get("subject_account") or flds.get("user") or ""
            tgt = flds.get("target_account") or flds.get("target_user") or ""
            sip = flds.get("src_ip") or flds.get("client_ip") or ""
            if subj and tgt and subj.lower() != tgt.lower():
                pair = ("account", subj.lower(), "account", tgt.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("account", subj, "account", tgt, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1
            if sip and ev_host and sip.lower() != ev_host.lower():
                pair = ("ip", sip.lower(), "host", ev_host.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("ip", sip, "host", ev_host, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1
            elif (tgt or subj) and ev_host:
                acct = tgt or subj
                pair = ("account", acct.lower(), "host", ev_host.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("account", acct, "host", ev_host, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1

        # 3b. Episode-level entity relations (exfil/download, key -> host, key -> driver)
        ep_keys = list(ep.get("key_entities") or [])
        ep_hosts = list(ep.get("hosts") or [])
        ep_ents = [x for x in (ep.get("ents") or []) if x.get("linkable") or x.get("driver")]
        is_outbound = any(d.get("phase") in ("exfil", "c2") for d in (ep.get("det_items") or [])) or \
            any(w in short_lbl.lower() for w in ("upload", "exfil", "download", "dump", "archive", "reverse shell"))

        if is_outbound and ep_hosts:
            remote_ents = [x for x in ep_ents if x.get("typ") in ("ip", "url", "domain")
                           and x["value"].lower() not in {h.lower() for h in ep_hosts}]
            for h in ep_hosts:
                for re_ent in remote_ents:
                    add_rel("host", h, re_ent["typ"], re_ent["value"], short_lbl, "exfil", sev,
                            relevant=is_rel, ep_id=eid, source=src, count=ep.get("count", 1),
                            t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                    emitted += 1

        ep_cat = "detection" if dets else ("change" if ep["kind"] == "change" else "detection")
        if emitted == 0 and ep_keys and ep_hosts:
            for k in ep_keys:
                for h in ep_hosts:
                    if k.lower() != h.lower():
                        add_rel(infer_type(k), k, "host", h, short_lbl,
                                ep_cat, sev,
                                relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=ep.get("count", 1),
                                t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                        emitted += 1

        if emitted == 0 and ep_keys and ep_ents:
            for k in ep_keys:
                for ent in ep_ents:
                    if k.lower() != ent["value"].lower():
                        add_rel(infer_type(k), k, ent["typ"], ent["value"], short_lbl,
                                ep_cat, sev,
                                relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=ep.get("count", 1),
                                t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                        emitted += 1

        # 3c. Source-level change fallback (spike / new source on one entity -> Log Source node)
        if emitted == 0 and not ep.get("creds") and src:
            actor_t, actor_v = None, None
            if ep_keys:
                actor_t, actor_v = infer_type(ep_keys[0]), ep_keys[0]
            elif ep_hosts:
                actor_t, actor_v = "host", ep_hosts[0]
            elif ep_ents:
                actor_t, actor_v = ep_ents[0]["typ"], ep_ents[0]["value"]
            if actor_v:
                add_rel(actor_t, actor_v, "source", src, short_lbl,
                        ep_cat, sev,
                        relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=ep.get("count", 1),
                        t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")

    # 4. Structured Logons (Account -> Host when notable)
    for row in logon_rows or []:
        acc, host = row.get("account") or "", row.get("host") or ""
        ok, bad, lk = int(row.get("ok") or 0), int(row.get("bad") or 0), int(row.get("locked") or 0)
        if not acc or not host:
            continue
        notable = bad >= 3 or lk > 0 or bool(row.get("after_lock")) or (ok > 0 and bad > 0)
        if not notable:
            continue
        sev = "high" if (row.get("after_lock") or (ok > 0 and bad >= 5)) else ("medium" if bad >= 3 else "low")
        bits = []
        if bad:
            bits.append(f"{bad} failed")
        if ok:
            bits.append(f"{ok} OK")
        if lk:
            bits.append("locked")
        add_rel("account", acc, "host", host, "Logon (" + ", ".join(bits) + ")", "logon", sev,
                relevant=(sev in ("high", "medium")), source=row.get("sources") or "",
                count=ok + bad, t0=row.get("t0"), t1=row.get("t1"),
                summary=f"{acc} on {host}: {', '.join(bits)}")

    # 5. Direct Process-Command <-> Suricata/IDS correlation links
    for lk in (cmd_ids_links or ()):
        src_h = lk.get("src_host") or ""
        dst_t = lk.get("dst") or ""
        if src_h and dst_t and src_h.lower() != dst_t.lower():
            add_rel("host", src_h, infer_type(dst_t), dst_t,
                    f"{lk['binary']} → IDS ({lk['ids_ep']})", "ids_cmd", lk.get("sev") or "high",
                    relevant=True, ep_ids=[lk["cmd_ep"], lk["ids_ep"]],
                    summary=f"{lk['cmd_ep']} ({lk['binary']}) correlated with {lk['ids_ep']} ({lk['signature']}) via {lk['via']}",
                    t0=lk.get("t0"), t1=lk.get("t1"))

    # 6. High/Medium PowerShell payloads & correlated Logon -> PowerShell sessions
    win_an = windows_analysis or {}
    for g in (win_an.get("powershell_groups") or ()):
        gsev = g.get("severity") or "info"
        if gsev not in ("high", "medium") and not g.get("applocker_blocked"):
            continue
        rsev = "high" if gsev == "high" else "medium"
        lbl = "PowerShell: " + ((g.get("categories") or ["payload"])[0].replace("_", " "))
        summ = g.get("summary") or lbl
        g_hosts = g.get("hosts") or []
        g_accts = g.get("accounts") or []
        g_eps = g.get("episodes") or []
        for h in g_hosts:
            for a in g_accts:
                add_rel("account", a, "host", h, lbl, "detection", rsev,
                        relevant=True, ep_ids=g_eps, count=g.get("count", 1),
                        t0=g.get("t0"), t1=g.get("t1"), summary=summ)
            iocs = g.get("iocs") or {}
            for tgt_val in (iocs.get("urls") or []) + (iocs.get("hosts") or []) + (iocs.get("ips") or []):
                if tgt_val and tgt_val.lower() != h.lower():
                    add_rel("host", h, infer_type(tgt_val), tgt_val, lbl, "exfil", rsev,
                            relevant=True, ep_ids=g_eps, count=g.get("count", 1),
                            t0=g.get("t0"), t1=g.get("t1"), summary=summ)
    for ch in (win_an.get("logon_chains") or ()):
        csev = ch.get("max_sev") or "info"
        if not ch.get("remote") and csev not in ("high", "medium"):
            continue
        rsev = csev if csev in ("high", "medium") else "low"
        if ch.get("src_ip") and ch.get("host"):
            lbl = f"Logon → PowerShell ({ch.get('execution_count', 1)}×)"
            add_rel("ip", ch["src_ip"], "host", ch["host"], lbl, "logon", rsev,
                    relevant=(rsev in ("high", "medium")), ep_ids=ch.get("episodes") or [],
                    count=ch.get("execution_count", 1), t0=ch.get("t_logon"), t1=ch.get("t_logon"),
                    summary=f"{ch.get('account') or 'account'} from {ch['src_ip']} ({ch.get('logon_type_label') or ch.get('logon_type')}) on {ch['host']}")

    rows = sorted(by_key.values(), key=lambda x: (
        not x["hard"], sev_rank.get(x["sev"], 2), not x["relevant"], -x["count"], x["t0"] is None, x["t0"] or 0
    ))
    for i, r in enumerate(rows, 1):
        r["id"] = f"R{i}"
    return rows


def snapshot(res, model, title=None, ed=None, log=None, ev_out=None, *, auth_projection=None):
    """The workspace's complete structured data of one analysis (not yet masked; save() masks every string)."""
    from voyager import cred_seeds
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr, episodes, story
    ep = inc.episodes_of(res, model)
    group = {id(e): i for i, g in enumerate(ep["groups"]) for e in g}
    out_eps, links, ents = [], [], {}
    cred_seed_vals = [str(v).strip() for v in (model.get("cred_seeds") or ()) if str(v).strip()]
    cred_seed_low = {v.lower(): v for v in cred_seed_vals}
    # detect.py replaces mapped credential seeds in res["keys"] with "password of <user> (K##)" / "password K##"
    # for the standalone report; resolve them back to the real mapped password strings for the Maltego canvas so
    # they render as concrete password entities with hard User <-> Password links instead of K## placeholders.
    label_to_cred = {}
    for v in cred_seed_vals:
        if ed is not None:
            lbl_ed = cred_seeds.label(v, ed).lower()
            if lbl_ed != "a password found in clear":
                label_to_cred[lbl_ed] = v
    for r in model.get("creds") or []:
        rv = str(r.get("value") or "").strip()
        real_v = cred_seed_low.get(rv.lower())
        if not real_v:
            continue
        acc = (r.get("account") or "").strip()
        ref = (r.get("n") or "").strip()
        if acc and ref:
            label_to_cred[f"password of {acc} ({ref})".lower()] = real_v
        if acc:
            label_to_cred[f"password of {acc}".lower()] = real_v
        if ref:
            label_to_cred[f"password {ref}".lower()] = real_v

    keys, seen_keys = [], set()
    for raw_k in (res.get("keys") or model.get("keys") or ()):
        ks = str(raw_k).strip()
        if not ks or ks.lower() == "a password found in clear":
            continue
        real = label_to_cred.get(ks.lower(), ks)
        # Never emit unresolved "password of X (K##)" / "password K##" / "K##" placeholders as graph key entities
        if _is_k_placeholder(real):
            continue
        if real.lower() not in seen_keys:
            seen_keys.add(real.lower())
            keys.append(real)
    for v in cred_seed_vals:
        if v.lower() not in seen_keys:
            seen_keys.add(v.lower())
            keys.append(v)

    for k in keys:
        ents[("key", k.lower())] = {
            "typ": "key", "kind": "cred" if k.lower() in cred_seed_low else infer_type(k), "value": k, "key": True,
            "episodes": [], "drivers": [], "sources": [], "first_t": None, "last_t": None, "sev": "low", "count": 0,
        }
    key_lookup = {k.lower(): k.lower() for k in keys}
    for lbl, real_v in label_to_cred.items():
        if real_v.lower() in key_lookup:
            key_lookup[lbl] = real_v.lower()
    low_keys = set(key_lookup)
    sev_rank = {"high": 0, "medium": 1, "low": 2}

    def touch_ent(x, e, count_add=0):
        if e["n"] not in x["episodes"]:
            x["episodes"].append(e["n"])
        if e["source"] and e["source"] not in x["sources"]:
            x["sources"].append(e["source"])
        if e["t"] is not None:
            x["first_t"] = e["t"] if x["first_t"] is None else min(x["first_t"], e["t"])
        t1 = e["t1"] if e["t1"] is not None else e["t"]
        if t1 is not None:
            x["last_t"] = t1 if x["last_t"] is None else max(x["last_t"], t1)
        if sev_rank.get(e["sev"], 2) < sev_rank.get(x["sev"], 2):
            x["sev"] = e["sev"]
        x["count"] += int(count_add or 0)

    for e in ep["all"]:
        f = e["obj"]["f"]
        steps = episodes.steps_of(e)
        hosts = sorted({h for s in steps for h in s["hosts"]})
        mine = []
        c = (res.get("windows") or {}).get(f.get("id")) if e["kind"] == "change" else None
        drv_counts = {(v["typ"], str(v["value"]).lower()): v["inn"] for v in (c or {}).get("values") or []}
        for k, shown in sorted(e["ents"].items()):
            linkable, driver = k in e["linkable"], k in e["drivers"]
            mine.append(dict(_ent(k, shown), note=e["notes"].get(k, ""), driver=driver, linkable=linkable))
            if (linkable or driver) and not _is_k_placeholder(shown):  # the signal: what links or drives, never a K## placeholder
                x = ents.setdefault(k, {
                    "typ": k[0], "kind": k[0], "value": shown, "key": False,
                    "episodes": [], "drivers": [], "sources": [], "first_t": None, "last_t": None,
                    "sev": "low", "count": 0,
                })
                touch_ent(x, e, drv_counts.get(k, f.get("count", 1)))
                if driver and e["n"] not in x["drivers"]:
                    x["drivers"].append(e["n"])
        ep_keys = []
        for s in steps:                         # the key entities' episodes: the value its detections are on
            sf = s["f"]
            for v in [sf.get("value"), *(sf.get("accounts") or ())]:
                for k in keys_named(v, low_keys):
                    x = ents[("key", key_lookup[k])]
                    touch_ent(x, e, sf.get("count", 1))
                    if x["value"] not in ep_keys:
                        ep_keys.append(x["value"])
        if e["kind"] == "change":
            fval_low = str(f.get("value") or "").lower()
            for match_k, target_low in key_lookup.items():
                if match_k and match_k in fval_low:
                    x = ents[("key", target_low)]
                    touch_ent(x, e, f.get("count", 1))
                    if x["value"] not in ep_keys:
                        ep_keys.append(x["value"])
        lk = e["link"]
        amount = inc._ep_amount(e)
        why = (f"{e['what']}; {inc._context_detail(f)}" if e["kind"] == "change" else str(f.get("criterion") or "")).rstrip("; ")
        # raw + interpreted events behind this episode's detections
        headline = _ep_headline(e, res)
        raw_events = []
        seen_ev = set()
        for s in steps:
            for t, h, raw in s["events"]:
                ev_key = (t, h, raw)
                if ev_key not in seen_ev:
                    seen_ev.add(ev_key)
                    interp_sum, interp_fields = _interpret_event(raw, h or "", headline)
                    raw_events.append([t, h or "", raw, interp_sum, interp_fields])
        raw_events.sort(key=lambda r: (r[0] is None, r[0] or 0))
        out_eps.append({
            "id": e["n"], "key": episode_key(e), "t": e["t"], "t1": e["t1"], "source": e["source"],
            "kind": e["kind"], "what": e["what"], "headline": headline,
            "summary": _ep_summary(e, res, amount), "amount": amount, "count": int(f.get("count") or 0),
            "sev": e["sev"], "state": e["state"], "cats": e["cats"], "group": group.get(id(e)),
            "hosts": hosts, "why": why, "roles": story.roles_text(e),
            "creds": [r["n"] for r in e["creds"]],
            "detections": list(dict.fromkeys(s["f"]["title"] for s in steps)),
            "det_items": _structured_detections(e),
            "drivers": [
                {"typ": v["typ"], "value": v["value"], "inn": int(v["inn"]), "out": int(v["out"]),
                 "out_hours": int(v["out_hours"]), "new": bool(v["new"])}
                for v in ((c or {}).get("drivers") or [])
            ],
            "others_text": inc.others_text(c) if e["kind"] == "change" else "",
            "logons_in": inc._logons_in(res, f) if e["kind"] == "change" else "",
            "kinds": _structured_kinds(e),
            "events": raw_events,
            "ents": mine,
            "key_entities": ep_keys,
            "link": {"to": lk["to"]["n"], "via": _ent(lk["via"][0], lk["to"]["ents"][lk["via"][0]])} if lk else None,
            "also": [{"to": a["to"]["n"], "via": _ent(a["via"][0], a["to"]["ents"][a["via"][0]])} for a in e["also"]],
            "confirms": [{"to": o["n"], "source": o["source"], "via": _ent(k, o["ents"][k])}
                         for o, k in inc._confirms(e)],
        })
        if lk:
            links.append({"from": lk["to"]["n"], "to": e["n"], "kind": "link",
                          "via": _ent(lk["via"][0], lk["to"]["ents"][lk["via"][0]])})
        for a in e["also"]:
            links.append({"from": a["to"]["n"], "to": e["n"], "kind": "also",
                          "via": _ent(a["via"][0], a["to"]["ents"][a["via"][0]])})
    order = {e["n"]: i for i, e in enumerate(ep["all"])}
    for e in ep["all"]:
        for o, k in e["corr"]:                  # each pair once, the earlier first
            if order[o["n"]] > order[e["n"]]:
                links.append({"from": e["n"], "to": o["n"], "kind": "corr", "via": _ent(k, e["ents"][k])})

    # Masked credential nodes for Maltego canvas & episode chips (NO clear-text values!)
    cred_nodes = []
    for r in model.get("creds") or []:
        acc = (r.get("account") or "").strip()
        label = f"{r['n']} · {acc}" if acc else f"{r['n']} · {r['verdict']}"
        cred_nodes.append({
            "ref": r["n"],
            "label": label,
            "verdict": r["verdict"],
            "why": r["why"],
            "shape": r["shape"],
            "account": acc or "not named",
            "channels": [inc._DISCLOSED_CELL[ch] for ch in r["channels"]],
            "sources": list(r["sources"]),
            "hosts": sorted(r["hosts"]),
            "t0": r["t0"],
            "t1": r["t1"],
            "events": int(r["events"]),
            "episodes": list(dict.fromkeys(str(s["n"]) for s in r["steps"] if "n" in s)),
        })

    # Structured logons
    lg = res.get("logons") or {}
    an = lg.get("analysis") or {}
    ok_logons = int((an.get("totals") or {}).get("success", 0))
    total_logons = int(an.get("logons") or 0)
    locked_accounts = sorted({a["account"] for a in (an.get("accounts") or []) if a.get("locked")})
    logon_rows = [
        {
            "account": a, "host": h, "ok": int(ok), "bad": int(bad), "locked": int(lk),
            "via": via, "os_users": osu, "codes": codes, "after_lock": lock,
            "sources": src, "t0": t0, "t1": t1,
        }
        for a, h, ok, bad, lk, via, osu, codes, lock, src, t0, t1 in (lg.get("rows") or [])
    ]

    read_sources = sorted(inc._sources_read(res, model))
    unpulled = sorted(inc._unpulled(res, model))
    clear_creds_count = sum(1 for r in model.get("creds") or [] if r["verdict"] == cr.CLEAR)

    from voyager.analyzers.incident import _make_plog, coverage
    plog = _make_plog(log)
    http_analysis = {"stats": {"total_http_events": 0, "matched_payloads": 0, "from_http_logs": 0,
                               "from_network_runs": 0, "stages": {"exploitation": 0, "extraction": 0,
                               "enumeration": 0, "probing": 0}, "categories": {}, "sites": [], "source_ips": []},
                     "coverage": coverage.make("http", status="skipped" if ed is None else "unobserved",
                                               reason="No investigation directory" if ed is None else ""),
                     "items": []}
    if ed is not None:
        t_sub = time.perf_counter()
        plog.emit("Workspace: matching HTTP & network payloads...", stage="Incident report: HTTP payloads")
        from voyager.analyzers.incident import http_match
        try:
            http_analysis = http_match.match_http_logs(ed, out_eps)
        except Exception as exc:                         # noqa: BLE001 - record explicit failure
            http_analysis["coverage"] = coverage.make(
                "http", failed=1, status="failed", reason=f"HTTP analysis failed ({type(exc).__name__})",
            )
        hs = http_analysis.get("stats") or {}
        plog.emit(f"Workspace: HTTP payload match done in {plog.elapsed(t_sub)} "
                  f"({hs.get('total_http_events', 0):,} events, {hs.get('matched_payloads', 0):,} matched)")
    t_sub = time.perf_counter()
    plog.emit("Workspace: analyzing PowerShell & Windows execution logs...", stage="Incident report: PowerShell & Win")
    from voyager.analyzers.incident import win_match
    try:
        windows_analysis = win_match.match_windows_logs(ed, out_eps)
    except Exception as exc:                             # noqa: BLE001 - record explicit failure
        windows_analysis = {
            "stats": {"total_windows_events": 0, "process_events": 0, "ps_events": 0, "ps_groups": 0,
                      "ps_high": 0, "ps_medium": 0, "decoded_payloads": 0, "applocker_events": 0,
                      "applocker_blocked": 0, "logon_sessions_joined": 0, "remote_ps_sessions": 0,
                      "categories": {}, "t0": None, "t1": None},
            "coverage": coverage.make(
                "windows", failed=1, status="failed", reason=f"Windows analysis failed ({type(exc).__name__})",
            ),
            "powershell_groups": [], "logon_chains": [], "applocker": [],
        }
    ws_st = windows_analysis.get("stats") or {}
    plog.emit(f"Workspace: PowerShell & Win done in {plog.elapsed(t_sub)} "
              f"({ws_st.get('total_windows_events', 0):,} Win events, {ws_st.get('ps_groups', 0):,} PS templates, "
              f"{ws_st.get('decoded_payloads', 0):,} decoded)")
    kerberos_analysis = {"stats": {"total_auth_events": 0, "kerberos_ticket_events": 0, "tgt_requests": 0,
                                   "tgs_requests": 0, "ticket_renewals": 0, "preauth_failures": 0,
                                   "rc4_tickets": 0, "aes_tickets": 0, "des_tickets": 0,
                                   "kerb_logons": 0, "ntlm_logons": 0, "negotiate_logons": 0,
                                   "elevated_logons": 0, "distinct_spns": 0, "distinct_explicit_targets": 0,
                                   "findings_high": 0, "findings_medium": 0, "has_ticket_telemetry": False},
                         "coverage": coverage.make("kerberos", status="unobserved"),
                         "blind_spots": [], "findings": [], "encryption_breakdown": [], "spn_targets": [],
                         "explicit_targets": [], "kerb_failures": [], "auth_packages": [], "logon_types": [],
                         "account_summary": []}
    try:
        t_sub = time.perf_counter()
        plog.emit("Workspace: analyzing Kerberos & Windows authentication...", stage="Incident report: Kerberos & Auth")
        from voyager.analyzers.incident import kerberos as _kerb
        cached_ka = res.get("kerberos_analysis") if isinstance(res, dict) else None
        if isinstance(cached_ka, dict) and (cached_ka.get("stats") is not None or cached_ka.get("coverage")):
            kerberos_analysis = cached_ka
        else:
            try:
                kerberos_analysis = _kerb.analyze_kerberos(ed, out_eps)
            except Exception as exc:                     # noqa: BLE001 - record explicit failure
                kerberos_analysis = _kerb.failed_result(exc)
        ks = kerberos_analysis.get("stats") or {}
        plog.emit(f"Workspace: Kerberos & Auth done in {plog.elapsed(t_sub)} "
                  f"({ks.get('total_auth_events', 0):,} auth events, {ks.get('kerberos_ticket_events', 0):,} tickets, "
                  f"{len(kerberos_analysis.get('findings') or []):,} findings)")
    except ImportError as exc:
        kerberos_analysis["coverage"] = coverage.make(
            "kerberos", status="skipped", reason=f"Kerberos module unavailable ({type(exc).__name__})",
        )

    cov_map = dict(res.get("coverage") or {}) if isinstance(res, dict) else {}
    if "splunk_export" not in cov_map:
        cov_map["splunk_export"] = coverage.splunk_export_coverage(ed)
    if "logons" not in cov_map:
        cov_map["logons"] = coverage.make(
            "logons", eligible=total_logons, scanned=total_logons, found=len(logon_rows),
        )
    cov_map["kerberos"] = kerberos_analysis.get("coverage") or cov_map.get("kerberos") or coverage.make("kerberos", status="unobserved")
    cov_map["http"] = http_analysis.get("coverage") or coverage.make("http", status="unobserved")
    cov_map["windows"] = windows_analysis.get("coverage") or coverage.make("windows", status="unobserved")
    if isinstance(res, dict):
        res["coverage"] = cov_map
    t_sub = time.perf_counter()
    plog.emit("Workspace: building account profiles, exposure assessment & compromise chains...",
              stage="Incident report: accounts & graph")
    cmd_ids_links = _correlate_commands_and_ids(out_eps)
    sources_graph = _sources_graph(res, out_eps, ents, http_analysis)
    account_profiles = _account_profiles(res, model, ed=ed)
    assessment = _assess_exposure_and_compromise(
        res, model, out_eps, account_profiles, http_analysis, cmd_ids_links, unpulled,
    )
    cred_key_map = {k.lower(): k for k in keys if k.lower() in cred_seed_low}
    init_rels = _build_relations(out_eps, model.get("creds") or [], cred_key_map, logon_rows, http_analysis, keys,
                                 label_to_cred=label_to_cred, cmd_ids_links=cmd_ids_links, assessment=assessment,
                                 windows_analysis=windows_analysis)
    ev_holder_snap = ev_out if isinstance(ev_out, dict) else {}
    assessment["chains"] = _compute_compromise_chains(
        res, model, init_rels, account_profiles, assessment, keys, cred_key_map=cred_key_map,
        ed=ed, http_analysis=http_analysis, windows_analysis=windows_analysis,
        kerberos_analysis=kerberos_analysis, ev_out=ev_holder_snap, auth_projection=auth_projection,
    )
    ev_cov = ev_holder_snap.get("coverage")
    if isinstance(ev_cov, dict):
        cov_map["temporal_evidence"] = ev_cov
        if isinstance(res, dict):
            res.setdefault("coverage", {})["temporal_evidence"] = ev_cov
    # Stage D: causal behavioural profiling, independent origins, and explainable competing hypotheses
    from voyager.analyzers.incident import behaviour as _beh
    beh_res = _beh.build_behaviour_and_hypotheses(
        ed, res, model, ev_holder_snap.get("ev_model"),
        {
            "episodes": out_eps,
            "compromised_hosts": ev_holder_snap.get("compromised_hosts") or {},
            "obs_entity_meta": ev_holder_snap.get("obs_entity_meta") or {},
        },
    )
    beh_summary = {
        "verdict": beh_res["verdict"],
        "lead": beh_res["lead"],
        "lead_line": beh_res["lead_line"],
        "status_line": beh_res["status_line"],
        "contradictions": beh_res["contradictions"],
        "missing_prereqs": beh_res["missing_prereqs"],
        "alternatives": beh_res["alternatives"],
        "unrelated": beh_res.get("unrelated") or [],
        "coverage_notes": beh_res.get("coverage_notes") or [],
        "episode_context": beh_res["episode_context"],
        "unlocked_post_lockout": beh_res["unlocked_post_lockout"],
        "origins_count": len(beh_res["origins"]),
        "behaviour_count": len(beh_res["behaviour"]),
    }
    ev_holder_snap["behaviour"] = beh_res
    if isinstance(res, dict):
        res["behaviour"] = beh_summary
    # Rebuild relations with final reconciled assessment tiers so graph link colors match Credentials/Blast-Radius 100%
    relations = _build_relations(out_eps, model.get("creds") or [], cred_key_map, logon_rows, http_analysis, keys,
                                 label_to_cred=label_to_cred, cmd_ids_links=cmd_ids_links, assessment=assessment,
                                 windows_analysis=windows_analysis)
    plog.emit(f"Workspace: graph & profiles done in {plog.elapsed(t_sub)} "
              f"({len(account_profiles):,} accounts, {len(relations):,} relations)")

    kpis = {
        "keys": keys,
        "period": list((res.get("period") or [None, None])[:2]),
        "sources_read": len(read_sources),
        "sources_unpulled": len(unpulled),
        "unpulled": unpulled,
        "episodes_total": len(ep["all"]),
        "episodes_signal": sum(1 for e in ep["all"] if e["state"] != "base"),
        "episodes_baseline": len(ep["baseline"]),
        "scenario_count": len(ep["groups"][0]) if ep["groups"] else 0,
        "other_groups_count": max(0, len(ep["groups"]) - 1),
        "unlinked_count": len(ep["unlinked"]),
        "high_sev_count": sum(1 for e in ep["all"] if e["sev"] == "high" and e["state"] != "base"),
        "clear_creds_count": clear_creds_count,
        "creds_total": len(model.get("creds") or []),
        "compromise_count": assessment["summary"]["compromise_count"],
        "at_risk_count": assessment["summary"]["at_risk_count"],
        "log_leak_count": assessment["summary"]["log_leak_count"],
        "http_matches_count": http_analysis["stats"]["matched_payloads"],
        "ps_groups_count": windows_analysis["stats"]["ps_groups"],
        "ps_high_count": windows_analysis["stats"]["ps_high"],
        "ps_decoded_count": windows_analysis["stats"]["decoded_payloads"],
        "logon_ps_chains_count": windows_analysis["stats"]["logon_sessions_joined"],
        "applocker_blocked_count": windows_analysis["stats"]["applocker_blocked"],
        "kerb_auth_events": (kerberos_analysis.get("stats") or {}).get("total_auth_events", 0),
        "kerb_ticket_events": (kerberos_analysis.get("stats") or {}).get("kerberos_ticket_events", 0),
        "kerb_rc4_tickets": (kerberos_analysis.get("stats") or {}).get("rc4_tickets", 0),
        "kerb_findings_high": (kerberos_analysis.get("stats") or {}).get("findings_high", 0),
        "kerb_findings_medium": (kerberos_analysis.get("stats") or {}).get("findings_medium", 0),
        "logons_total": total_logons,
        "logons_ok": ok_logons,
        "logons_fail": max(0, total_logons - ok_logons),
        "logons_locked": locked_accounts,
    }

    # E(f): each material claim with the exact witnesses for and against it, from the decisions that made it
    from voyager.analyzers.incident import claims as _claims
    by_ref = assessment.get("by_ref") or {}
    cl = _claims.build(ev_holder_snap.get("ev_model"), beh_res, ev_holder_snap.get("obs_entity_meta"), [
        {"ref": r.get("n"), "account": "" if str(r.get("account") or "").lower() == "not named" else r.get("account"),
         "t0": r.get("t0"), "source": next(iter(r.get("sources") or ()), ""),
         "token": str(r.get("verdict") or "").lower() == "token",
         "eps": [e["id"] for e in out_eps if r.get("n") in (e.get("creds") or ())]}
        for r in model.get("creds") or () if (by_ref.get(r.get("n")) or {}).get("tier") != "non_secret"])
    # E(g): what would decide each open claim, where it is missing and why (no pull is started from here)
    from voyager.analyzers.incident import gaps as _gaps, temporal
    ev_obs = {str(o.get("obs_id")): o for o in ((ev_holder_snap.get("ev_model") or {}).get("observations") or ())
              if o.get("obs_id")}
    logon_srcs = {str(o.get("source") or "") for o in ev_obs.values()
                  if str(o.get("kind") or "") in temporal._LOGON_KINDS}
    # a logon's source may be named by its sourcetype alone: it is the read source of that sourcetype
    read_srcs = inc._sources_read(res, model) | set(res.get("pulled") or ())
    logon_srcs = {m for s in logon_srcs if s
                  for m in ([s] if s in read_srcs else [r for r in read_srcs if r.split(" · ", 1)[-1] == s] or [s])}
    gap_sources = {s_name: {"auth": s_name in logon_srcs or bool(_AUTH_SRC_HINT.search(s_name))}
                   for s_name in sorted(read_srcs | logon_srcs)}
    gap_list = _gaps.build(cl["claims"], cl["witnesses"], ev_obs, sources=gap_sources,
                           searched=res.get("searched") or (),
                           export_status=str((cov_map.get("splunk_export") or {}).get("status") or ""),
                           period=tuple((res.get("period") or [None, None])[:2]))
    out_snap = {
        "version": VERSION,
        "title": str(title or "Incident report"),
        "keys": keys,
        "period": list((res.get("period") or [None, None])[:2]),
        "series": {s: [[int(t), int(n)] for t, n in v] for s, v in (res.get("series") or {}).items()},
        "sources_graph": sources_graph,
        "relations": relations,
        "http_analysis": http_analysis,
        "windows_analysis": windows_analysis,
        "kerberos_analysis": kerberos_analysis,
        "coverage": cov_map,
        "behaviour": beh_summary,
        "claims": cl["claims"],
        "witnesses": cl["witnesses"],
        "gaps": gap_list,
        "assessment": {k: v for k, v in assessment.items() if k != "by_ref"},
        "kpis": kpis,
        "how_it_started": inc.how_it_started(ep),
        "answers": _structured_answers(res, model, ep, account_profiles=account_profiles,
                                       cmd_ids_links=cmd_ids_links, assessment=assessment),
        "episodes": out_eps,
        "links": links,
        "entities": sorted(ents.values(), key=lambda x: (not x["key"], x["typ"], str(x["value"]).lower())),
        "cred_nodes": cred_nodes,
        "logons": {
            "summary": inc.logon_line(lg, model["steps"]) if (lg and total_logons) else "",
            "rows": logon_rows,
            "accounts": account_profiles,
        },
        "indicators": _all_indicators(res, model, ep),
        "actions": _structured_actions(model),
        "scope": [{"label": k, "text": v} for k, v in inc.scope(res, model)],
    }
    # the report's opening story, from the same facts as the snapshot: the report and its digest tell one story
    if isinstance(res, dict):
        try:
            res["what_happened"] = what_happened_narrative(res, model, out_snap, ep)
        except Exception as exc:                         # noqa: BLE001 - the report goes on without its paragraph
            res["what_happened"] = f"(summary paragraph unavailable: {type(exc).__name__} in what_happened_narrative)"
    return out_snap


def what_happened_narrative(res, model, snap, ep=None):
    """Build a concise 2-4 sentence plain-language 'What happened' summary strictly from computed facts
    (generic wording, zero source-specific phrasing).

    Covers:
      (a) what happened to the key entity (lockout then logon, Kerberos pre-auth burst, post-exposure targets);
      (b) the most likely attack chain and whether it links to the key entity or is independent of it;
      (c) which clear passwords were exposed and how, named for a person ('password of <account> (Kn)');
      (d) what is not established (initial access, data taken out / unseen signals).
    """
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr, episodes as ep_mod

    if ep is None:
        ep = inc.episodes_of(res, model)
    assess = (snap or {}).get("assessment") or {}
    chains = assess.get("chains") or {}
    blast = assess.get("blast_radius") or []
    creds_assess = assess.get("credentials") or []
    ka = (snap or {}).get("kerberos_analysis") or {}
    logons = (snap or {}).get("logons") or {}
    profiles = logons.get("accounts") or []

    anchor_obj = chains.get("anchor")
    anchor = str((anchor_obj.get("label") if isinstance(anchor_obj, dict) else anchor_obj) or "").strip()
    if not anchor:
        keys = [str(k) for k in ((snap or {}).get("keys") or (model or {}).get("keys") or ()) if k]
        anchor = keys[0] if keys else ""
    anchor_low = anchor.lower()

    def _iter_ep_ents(e):
        ents = (e or {}).get("ents") or ()
        if isinstance(ents, dict):
            for k in ents:
                if isinstance(k, tuple) and len(k) == 2:
                    yield k[0], k[1]
        elif isinstance(ents, list):
            for x in ents:
                if isinstance(x, dict):
                    yield x.get("typ") or "", str(x.get("value") or "").lower()
                elif isinstance(x, (list, tuple)) and len(x) >= 2:
                    yield x[0], str(x[1]).lower()

    def _matches_anchor(val):
        s = str(val or "").strip().lower()
        if not s or not anchor_low:
            return False
        if s == anchor_low:
            return True
        return s.rsplit("\\", 1)[-1].split("@", 1)[0] == anchor_low.rsplit("\\", 1)[-1].split("@", 1)[0]

    sentences = []

    # (a) What happened to the key entity / anchor
    if anchor:
        facts_a = []
        prof = next((p for p in profiles if _matches_anchor(p.get("account"))), None)
        if prof:
            if prof.get("after_lock"):
                facts_a.append("account lockout followed by a successful logon")
            elif prof.get("after_failures"):
                facts_a.append(f"a successful logon after {int(prof.get('bad') or 0):,} failed attempts")
            elif prof.get("locked"):
                facts_a.append(f"{int(prof['locked']):,} account lockout event(s)")
        # Kerberos findings touching the key entity
        kerb_titles = []
        for kf in (ka.get("findings") or []):
            if any(_matches_anchor(a) for a in (kf.get("accounts") or ())):
                ttl = str(kf.get("title") or "").strip()
                if ttl and ttl.lower() not in {t.lower() for t in kerb_titles}:
                    kerb_titles.append(ttl[0].lower() + ttl[1:] if ttl else ttl)
        if kerb_titles:
            facts_a.append("Kerberos " + " and ".join(kerb_titles[:2]))
        # Post-exposure new targets for the key entity
        post_note = ""
        for b in blast:
            if _matches_anchor(b.get("asset")) and b.get("post_use"):
                post_note = str(b["post_use"]).strip()
                break
        if not post_note:
            for c in creds_assess:
                if _matches_anchor(c.get("account")) and c.get("post_use"):
                    post_note = str(c["post_use"]).strip()
                    break
        if post_note:
            facts_a.append(post_note[0].lower() + post_note[1:])
        if facts_a:
            if len(facts_a) == 1:
                body_a = facts_a[0]
            elif len(facts_a) == 2:
                body_a = f"{facts_a[0]} and {facts_a[1]}"
            else:
                body_a = ", ".join(facts_a[:-1]) + ", and " + facts_a[-1]
            sentences.append(f"Key entity {anchor} showed {body_a}.")

    # (b) The most closely linked activity, called an attack chain only when one is established (a compromise lead or
    # a high-severity detection in it), and whether the key entity takes part in it, links to it or is independent
    groups = [g for g in ((ep or {}).get("groups") or ()) if g]
    scen_has_entry = False
    anchor_unlinked = False
    chain_word = "the chain"
    if groups:
        scen = groups[0]
        scen_titles = []
        scen_hosts = set()
        scen_rules = set()
        for e in scen:
            for st in ep_mod.steps_of(e):
                ttl = str((st.get("f") or {}).get("title") or "").strip()
                rl = str((st.get("f") or {}).get("rule") or "").strip()
                if rl:
                    scen_rules.add(rl)
                if ttl and ttl not in scen_titles:
                    scen_titles.append(ttl)
                for h in (st.get("hosts") or ()):
                    scen_hosts.add(str(h).lower())
            for (typ, low) in _iter_ep_ents(e):
                if typ in ("host", "domain"):
                    scen_hosts.add(low)
        scen_has_entry = bool(inc.entry_assessment(ep)["verified"])
        refs = [e["n"] for e in scen]
        numbers = [int(ref[1:]) for ref in refs]
        consecutive = all(b == a + 1 for a, b in zip(numbers, numbers[1:]))
        span_refs = f"{refs[0]}–{refs[-1]}" if len(refs) > 1 and consecutive else ", ".join(refs)
        chain_desc = " -> ".join(scen_titles) if scen_titles else inc.mask(scen[0].get("what") or "linked activity")
        beh = (res or {}).get("behaviour") or {}
        # established only by evidence of THIS activity: a compromise lead whose supporting episodes are in it, or an
        # entry verified here by an observed effect; a lead resting elsewhere or severity alone does not promote it
        lead_b = beh.get("lead") or {}
        established = scen_has_entry or (
            beh.get("verdict") == "lead" and lead_b.get("kind") == "compromise"
            and bool({str(x) for x in (lead_b.get("supporting_eps") or ())} & {str(e.get("n")) for e in scen}))
        takes_part = any(_matches_anchor(k_e) for e in scen for (_, k_e) in _iter_ep_ents(e)) or any(
            _matches_anchor(v) for e in scen if e.get("kind") == "change"
            for v in ep_mod._split_vals((((e.get("obj") or {}).get("f") or {}).get("value"))))
        link_clause = ""
        if anchor:
            linked_paths = [
                p for p in (chains.get("paths") or [])
                if str(p.get("target") or "").lower() in scen_hosts and p.get("likelihood") in ("high", "moderate")
            ]
            indep_paths = [
                p for p in (chains.get("paths") or [])
                if str(p.get("target") or "").lower() in scen_hosts and p.get("likelihood") in ("independent", "unlinked")
            ]
            if linked_paths:
                best_p = max(linked_paths, key=lambda p: int(p.get("pct") or 0))
                link_clause = f", linked forward in time from {anchor} ({best_p.get('likelihood_label') or 'linked'})"
            elif takes_part:
                link_clause = f", in which {anchor} itself takes part"
            elif indep_paths:
                anchor_unlinked = True
                link_clause = f", which appears independent of {anchor} (no time-consistent link from {anchor} to those targets)"
            else:
                anchor_unlinked = True
                link_clause = f"; no link to {anchor} is established"
        lead_w = "The most likely attack chain is" if established else "The most closely linked activity is"
        chain_word = "the chain" if established else "this activity"
        sentences.append(f"{lead_w} {chain_desc} ({span_refs}){link_clause}.")

        # If a high-severity Kerberos finding precedes the chain's opening episode and is not in it, call it out
        scen_t0 = scen[0].get("t")
        if scen_t0 is not None:
            earlier_kerb = [
                kf for kf in (ka.get("findings") or [])
                if str(kf.get("severity") or "").lower() == "high"
                and kf.get("t0") is not None and float(kf["t0"]) < float(scen_t0)
                and str(kf.get("rule") or "") not in scen_rules
            ]
            if earlier_kerb:
                ek = min(earlier_kerb, key=lambda x: float(x["t0"]))
                ek_ttl = str(ek.get("title") or ek.get("rule") or "Kerberos activity").strip()
                ek_ttl_l = ek_ttl[0].lower() + ek_ttl[1:] if ek_ttl else ek_ttl
                sentences.append(
                    f"An earlier high-severity Kerberos finding ({ek_ttl_l}, at {inc.when(ek['t0'])}) "
                    f"precedes {chain_word} and is not linked to it."
                )

    # (c) Clear passwords exposed and how, named for a person ("password of <account> (Kn)")
    raw_creds = (model or {}).get("creds") or []
    clear_pws = []
    for r in raw_creds:
        verd = str(r.get("verdict") or "")
        ctype = cr.cred_type(r.get("value") or "", r.get("fields") or (), verd)
        if verd in (cr.CLEAR, cr.PRIVATE_KEY) and ctype in ("Password", "Private Key"):
            clear_pws.append((r, ctype))
    if clear_pws:
        chan_label = {
            "ran": "on process command lines",
            "body": "in request bodies or headers",
            "url": "in request URLs",
            "log": "in log records",
        }
        by_chan = {}
        for r, ctype in clear_pws:
            ch_raw = r.get("channels")
            if isinstance(ch_raw, dict):
                ch = next(iter(ch_raw), "log")
            elif isinstance(ch_raw, (list, tuple, set)):
                ch = next(iter(ch_raw), "log")
            elif isinstance(ch_raw, str) and ch_raw:
                ch = ch_raw
            else:
                ch = "log"
            if ch not in chan_label:
                ch = "log"
            acc = str(r.get("account") or "").strip()
            has_acc = bool(acc and acc.lower() != "not named")
            kind_w = "private key" if ctype == "Private Key" else "password"
            lbl = f"{kind_w} of {acc} ({r['n']})" if has_acc else f"unnamed {kind_w} ({r['n']})"
            by_chan.setdefault(ch, []).append((r["n"], lbl))
        chan_parts = []
        for ch in ("ran", "body", "url", "log"):
            items = by_chan.get(ch)
            if not items:
                continue
            if len(items) <= 4:
                names_s = ", ".join(lbl for _, lbl in items)
            else:
                refs = sorted((n for n, _ in items), key=inc._natural)
                names_s = f"{len(items)} passwords ({refs[0]}–{refs[-1]})"
            chan_parts.append(f"{chan_label[ch]} ({names_s})")
        if chan_parts:
            sentences.append("Clear passwords were exposed " + "; ".join(chan_parts) + ".")

    post_reset = list(chains.get("post_reset_alerts") or ())
    if not post_reset:
        post_reset = [
            str(p.get("target") or "") for p in (chains.get("paths") or ())
            if p.get("status") == "used_after_reset" and p.get("target")
        ]
    if post_reset:
        sentences.append(
            f"Persistence warning ({', '.join(dict.fromkeys(post_reset))}): "
            "the account was used after its password was reset."
        )

    # (d) What is not established
    gaps = []
    if not scen_has_entry:
        gaps.append("initial access")
    elif anchor and anchor_unlinked:
        gaps.append(f"how {anchor} was initially accessed")
    steps = (model or {}).get("steps") or []
    ids_steps = [x for x in steps if (x.get("f") or {}).get("rule") == "ids.alert"]
    found = [x for x in steps if x not in ids_steps]
    if not any(x.get("phase") == "exfil" for x in found):
        gaps.append("whether any data was taken out")
    if not any(inc.is_command_step(x) for x in found):
        gaps.append("whether any commands ran")
    if gaps:
        if len(gaps) == 1:
            g_txt = gaps[0]
        elif len(gaps) == 2:
            g_txt = f"{gaps[0]} and {gaps[1]}"
        else:
            g_txt = ", ".join(gaps[:-1]) + ", and " + gaps[-1]
        sentences.append(f"Not established from the pulled logs: {g_txt}.")

    return " ".join(sentences)


def save(ed, res, model, report_html=None, title=None, log=None, *, auth_projection=None):
    """Keep the snapshot of this analysis in the investigation's store, every narrative/log text through the report's
    masks while keeping mapped key entities as their actual strings (so analysts can see and drop them on the canvas),
    the dedicated Credentials found table, and the report's body (`report_html`: the body, or a function that
    renders it from res once the snapshot has added to it; it runs before the store is opened, never under its lock).

    E(h): one analysis is one generation. Its snapshot, credentials, report body and stored proof (the ev_* rows) are
    committed in ONE transaction, so an interrupted save leaves the previous generation whole. When the proof cannot be
    stored, the snapshot is saved alone with that failure in its coverage and the store says its proof belongs to
    another generation (`read_bundle` then gives no proof). Returns (generation, saved snapshot)."""
    from voyager import cred_seeds
    from voyager.analyzers.incident import _hider, _make_plog, mask
    plog = _make_plog(log)
    cmask = cred_seeds.masker(model.get("cred_seeds"), ed)
    hide = _hider(model.get("steps") or [])
    ev_holder = {}
    raw_snap = snapshot(res, model, title=title, ed=ed, log=plog, ev_out=ev_holder, auth_projection=auth_projection)
    orig_keys = list(raw_snap["keys"])
    orig_key_vals = [e["value"] for e in raw_snap["entities"] if e.get("key")]
    orig_rel_endpoints = [
        (r["from_val"] if r["from_typ"] == "cred_key" else None,
         r["to_val"] if r["to_typ"] == "cred_key" else None)
        for r in raw_snap.get("relations") or []
    ]
    orig_ep_keys = [list(e.get("key_entities") or []) for e in raw_snap.get("episodes") or []]
    orig_src_keys = [list(s.get("key_entities") or []) for s in raw_snap.get("sources_graph") or []]
    t_save = time.perf_counter()
    plog.emit("Workspace: masking & saving snapshot to mapper.db...", stage="Incident report: saving workspace")
    snap = cred_seeds.mask_data(raw_snap, lambda s: hide(cmask(mask(s))))
    # Keep explicitly mapped key entities (including auto-mapped passwords) as their real string on the canvas
    snap["keys"] = orig_keys
    if snap.get("kpis"):
        snap["kpis"]["keys"] = orig_keys
    ki = 0
    for e in snap["entities"]:
        if e.get("key") and ki < len(orig_key_vals):
            e["value"] = orig_key_vals[ki]
            ki += 1
    for r, (fv, tv) in zip(snap.get("relations") or [], orig_rel_endpoints):
        if fv is not None:
            r["from_val"] = fv
        if tv is not None:
            r["to_val"] = tv
    for ep_obj, ek in zip(snap.get("episodes") or [], orig_ep_keys):
        ep_obj["key_entities"] = ek
    for src_obj, sk in zip(snap.get("sources_graph") or [], orig_src_keys):
        src_obj["key_entities"] = sk
    snap["written"] = time.time()
    gen = uuid.uuid4().hex
    snap["generation"] = gen
    assess_for_creds = {"by_ref": {c["ref"]: c for c in ((raw_snap.get("assessment") or {}).get("credentials") or [])}}
    creds_clear = creds_payload(model, res, assessment=assess_for_creds)
    render = report_html if callable(report_html) else (lambda: report_html)
    body = render()

    def put(con, snap_json, proof):
        rows = [("snapshot", snap_json), ("creds_clear", json.dumps(creds_clear)), ("generation", gen)]
        if body is not None:
            rows.append(("report_html", body))
        if proof:
            rows.append(("proof_generation", gen))
        con.executemany("INSERT OR REPLACE INTO ws_snapshot VALUES (?, ?)", rows)

    # Persist the EXACT unified `temporal.build_temporal_model` + Stage D `behaviour` results on write path ONLY,
    # with the snapshot they prove. Never swallow persistence errors silently: coverage -> "Not fully checked".
    from voyager.analyzers.incident import behaviour as _beh, temporal
    snap_json = json.dumps(snap)
    persist_err = None
    con = _connect(ed, create=True)
    try:
        try:
            temporal.evidence_schema(con)
            _beh.behaviour_schema(con)
            with con:
                ev_model = ev_holder.get("ev_model")
                if isinstance(ev_model, dict):
                    temporal.write_evidence(con, ev_model)
                beh_full = ev_holder.get("behaviour")
                if isinstance(beh_full, dict):
                    _beh.write_behaviour(con, beh_full)
                put(con, snap_json, True)
        except Exception as exc:
            persist_err = exc
            plog.emit(f"Workspace: temporal evidence persistence failed ({type(exc).__name__}: {exc})")
    finally:
        con.close()
    if persist_err is not None:
        from voyager.analyzers.incident import coverage as _cov
        prev_te = (snap.get("coverage") or {}).get("temporal_evidence") or {}
        prev_reason = str(prev_te.get("reason") or "").strip()
        save_reason = "stored evidence could not be saved"
        full_reason = f"{prev_reason}; {save_reason}" if (prev_reason and save_reason not in prev_reason) else save_reason
        fail_cov = _cov.make(
            "temporal_evidence",
            eligible=max(1, int(prev_te.get("eligible") or 1)),
            scanned=int(prev_te.get("scanned") or 0),
            failed=int(prev_te.get("failed") or 0) + 1,
            status="failed",
            reason=full_reason,
        )
        if isinstance(res, dict):
            res.setdefault("coverage", {})["temporal_evidence"] = fail_cov
        snap.setdefault("coverage", {})["temporal_evidence"] = fail_cov
        # Update snap["answers"] so "Not fully checked" reaches workspace UI & PDF immediately
        from voyager.analyzers import incident as _inc
        unpulled_s = sorted(_inc._unpulled(res, model)) if isinstance(res, dict) else []
        read_n_s = len(_inc._sources_read(res, model)) if isinstance(res, dict) else None
        lims = _cov.limitation_reasons(snap.get("coverage"), unpulled=unpulled_s, sources_read=read_n_s)
        ans_list = list(snap.get("answers") or [])
        updated_nfc = False
        for ans in ans_list:
            if ans.get("label") == "Not fully checked":
                if save_reason not in str(ans.get("text") or ""):
                    ans["text"] = str(ans.get("text") or "").rstrip(".") + "; " + "; ".join(lims) + "."
                updated_nfc = True
                break
        if not updated_nfc:
            ans_list = [a for a in ans_list if a.get("label") != "Not seen"]
            ans_list.append({
                "label": "Not fully checked",
                "text": "coverage incomplete: " + "; ".join(lims) + ".",
                "tone": "warn",
            })
        snap["answers"] = ans_list
        snap["scope"] = [{"label": k, "text": v} for k, v in _inc.scope(res, model)] if isinstance(res, dict) else snap.get("scope", [])
        snap_json = json.dumps(snap)
        body = render()                             # the report says the proof could not be stored
        con2 = _connect(ed, create=True)            # the snapshot alone; its proof stays another generation's
        try:
            with con2:
                put(con2, snap_json, False)
        finally:
            con2.close()
    plog.emit(f"Workspace: saved snapshot ({len(snap_json):,} bytes) in {plog.elapsed(t_save)}")
    return gen, snap


def read(ed, timeout=5.0):
    """The last snapshot with each episode's baseline mark ("marked"), None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return None
    try:
        try:
            row = con.execute("SELECT v FROM ws_snapshot WHERE k = 'snapshot'").fetchone()
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return None
            raise
        try:
            marked = {k for (k,) in con.execute("SELECT key FROM ws_baseline")}
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                marked = set()
            else:
                raise
    finally:
        con.close()
    if row is None:
        return None
    snap = json.loads(row[0])
    for e in snap["episodes"]:
        e["marked"] = e["key"] in marked
    return snap


def read_creds(ed, timeout=5.0):
    """The verifiable Credentials found rows (clear values only here); [] for older pre-v2 stores."""
    if not Path(ed).is_dir():
        return []
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return []
    try:
        try:
            row = con.execute("SELECT v FROM ws_snapshot WHERE k = 'creds_clear'").fetchone()
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return []
            raise
    finally:
        con.close()
    return json.loads(row[0]) if row else []


def read_bundle(ed, timeout=5.0):
    """E(h): what an export shows, read in ONE read transaction so it is one generation: {generation, snap, report,
    creds, proof, workbook}. `proof`: the stored ev_* rows are this generation's; `workbook`: the workbook file is.
    None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return None
    try:
        con.execute("BEGIN")
        try:
            kv = dict(con.execute("SELECT k, v FROM ws_snapshot WHERE k IN ('snapshot', 'report_html', 'creds_clear', "
                                  "'generation', 'proof_generation', 'workbook_generation')"))
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return None
            raise
        try:
            marked = {k for (k,) in con.execute("SELECT key FROM ws_baseline")}
        except sqlite3.OperationalError as e:
            if "no such table" not in str(e).lower():
                raise
            marked = set()
        con.execute("COMMIT")
    finally:
        con.close()
    if "snapshot" not in kv:
        return None
    snap = json.loads(kv["snapshot"])
    for e in snap["episodes"]:
        e["marked"] = e["key"] in marked
    gen = kv.get("generation")
    return {"generation": gen, "snap": snap, "report": kv.get("report_html"),
            "creds": json.loads(kv["creds_clear"]) if kv.get("creds_clear") else [],
            "proof": gen is not None and kv.get("proof_generation") == gen,
            "workbook": gen is not None and kv.get("workbook_generation") == gen}


def _file_id(st):
    return json.dumps([st.st_ino, st.st_size, st.st_mtime_ns])


_REPORT_STAMP = re.compile(rb'<meta name="voyager-report" content="([1-9][0-9]{0,8})">')


def report_file_stamp(ed):
    """The standalone report's own version/completion and local file identity, without reading its body."""
    try:
        with (Path(ed) / "incident_report.html").open("rb") as fh:
            st = os.fstat(fh.fileno())
            match = _REPORT_STAMP.search(fh.read(4096))
            fh.seek(max(0, st.st_size - 512))
            complete = bool(match) and st.st_size >= 500 and fh.read(512).lower().rstrip().endswith(b"</html>")
            return [int(match[1]) if match else None, complete, _file_id(st)]
    except FileNotFoundError:
        return [None, False, None]


def report_generation(ed):
    """Fetch only the published workspace generation key, not its report, evidence, or credentials."""
    con = _connect_ro(ed, timeout=0.1)
    if con is None:
        return None
    try:
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ws_snapshot'").fetchone():
            row = con.execute("SELECT v FROM ws_snapshot WHERE k='generation'").fetchone()
            return row[0] if row else None
        return None
    finally:
        con.close()


def mark_workbook(ed, generation, st):
    """Record that the workbook file now on disk (its os.stat `st`) is `generation`'s, after it was moved into place."""
    con = _connect(ed, create=True)
    try:
        with con:
            con.executemany("INSERT OR REPLACE INTO ws_snapshot VALUES (?, ?)",
                            [("workbook_generation", generation), ("workbook_file", _file_id(st))])
    finally:
        con.close()


def workbook_current(ed, st, timeout=5.0):
    """Audit A2/A3: whether the workbook file whose open handle has os.fstat `st` is the one the current generation
    wrote: True, False, or None when the store cannot be read now (audit B1: never assumed). Only a store known to
    have no generation (none yet, or from before generations) serves its file as it always did. Reads three keys
    only, never the snapshot."""
    try:
        con = _connect_ro(ed, timeout=timeout) if Path(ed).is_dir() else None
        if con is None:
            return True                             # no workspace store: nothing binds the file
        try:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ws_snapshot'").fetchone():
                return True                         # a store with no workspace yet
            kv = dict(con.execute("SELECT k, v FROM ws_snapshot WHERE k IN ('generation', 'workbook_generation', "
                                  "'workbook_file')"))
        finally:
            con.close()
    except sqlite3.Error:
        return None
    if not kv.get("generation"):
        return True
    return kv.get("workbook_generation") == kv["generation"] and kv.get("workbook_file") == _file_id(st)


def read_report(ed, timeout=5.0):
    """The report's body as the last analysis wrote it, None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return None
    try:
        try:
            row = con.execute("SELECT v FROM ws_snapshot WHERE k = 'report_html'").fetchone()
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return None
            raise
    finally:
        con.close()
    return row[0] if row else None


def clear(ed):
    """Nothing left to tell: drop the snapshot and the report's body; the baseline marks stay with the investigation."""
    con = _connect(ed)
    if con is None:
        return
    try:
        with con:
            con.execute("DELETE FROM ws_snapshot")
    finally:
        con.close()


def mark(ed, key, on):
    """Mark an episode (by its key) as baseline/expected in this investigation, or clear the mark."""
    con = _connect(ed, create=True)
    try:
        with con:
            if on:
                con.execute("INSERT OR REPLACE INTO ws_baseline VALUES (?, ?)", (key, time.time()))
            else:
                con.execute("DELETE FROM ws_baseline WHERE key = ?", (key,))
    finally:
        con.close()
