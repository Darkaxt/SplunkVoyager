"""Raw log records to one readable line plus canonical fields
(Windows, HTTP, Unix, auditd, cloud API and generic JSON, embedded Base64)."""
import json
import re

from voyager.analyzers.incident.win_match import _short_proc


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
