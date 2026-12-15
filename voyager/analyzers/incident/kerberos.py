"""Bounded, source-independent Windows authentication and Kerberos ticket analysis."""
from __future__ import annotations

import hashlib
import re
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path

from voyager.pivot_graph import valid_entity

KERB_STATUS = {
    "0x0": ("KDC_ERR_NONE", "Success"),
    "0x6": ("KDC_ERR_C_PRINCIPAL_UNKNOWN", "Account does not exist"),
    "0x7": ("KDC_ERR_S_PRINCIPAL_UNKNOWN", "Target SPN / service not found"),
    "0xc": ("KDC_ERR_POLICY", "KDC policy rejected request (workstation/hours/smartcard)"),
    "0xe": ("KDC_ERR_ETYPE_NOSUPP", "Encryption type not supported"),
    "0x12": ("KDC_ERR_CLIENT_REVOKED", "Account disabled, expired, or locked out"),
    "0x17": ("KDC_ERR_KEY_EXPIRED", "Password expired"),
    "0x18": ("KDC_ERR_PREAUTH_FAILED", "Bad password / pre-authentication failed"),
    "0x19": ("KDC_ERR_PREAUTH_REQUIRED", "Pre-authentication required"),
    "0x1f": ("KRB_AP_ERR_MODIFIED", "Integrity check failed / tampered ticket"),
    "0x20": ("KRB_AP_ERR_TKT_EXPIRED", "Ticket expired"),
    "0x24": ("KRB_AP_ERR_BADMATCH", "Ticket and authenticator mismatch"),
    "0x25": ("KRB_AP_ERR_SKEW", "Clock skew too great"),
    "0x29": ("KRB_AP_ERR_BAD_INTEGRITY", "Failed to decrypt / wrong key"),
    "0x3c": ("KRB_ERR_GENERIC", "Generic Kerberos error"),
    "0x44": ("KDC_ERR_WRONG_REALM", "Wrong Kerberos realm"),
}
ENC_TYPES = {
    "0x12": ("AES256-CTS-HMAC-SHA1", "strong"),
    "0x11": ("AES128-CTS-HMAC-SHA1", "strong"),
    "0x17": ("RC4-HMAC", "weak"),
    "0x18": ("RC4-HMAC-EXP", "critical"),
    "0x1": ("DES-CBC-CRC", "critical"),
    "0x3": ("DES-CBC-MD5", "critical"),
    "0xffffffff": ("None / Failed", "unknown"),
}
PREAUTH_TYPES = {
    "0": "No pre-authentication (AS-REP roastable)",
    "2": "PA-ENC-TIMESTAMP (password)", "11": "PA-ETYPE-INFO",
    "15": "PKINIT (certificate)", "16": "PKINIT (smartcard/cert)",
    "17": "PA-PK-AS-REP", "19": "PA-ETYPE-INFO2", "138": "PA-ENCRYPTED-CHALLENGE",
}
LOGON_TYPES = {
    "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service",
    "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)", "11": "CachedInteractive",
}
PRIVILEGED_RIDS = {
    "500": "Built-in Administrator (RID 500)",
    "502": "krbtgt (RID 502)",
    "512": "Domain Admins (RID 512)",
    "516": "Domain Controllers (RID 516)",
    "518": "Schema Admins (RID 518)",
    "519": "Enterprise Admins (RID 519)",
    "526": "Key Admins (RID 526)",
    "527": "Enterprise Key Admins (RID 527)",
}
WELL_KNOWN_PRIV_SIDS = {
    "s-1-5-32-544": "Builtin Administrators (S-1-5-32-544)",
    "s-1-5-32-548": "Account Operators (S-1-5-32-548)",
    "s-1-5-32-549": "Server Operators (S-1-5-32-549)",
    "s-1-5-32-551": "Backup Operators (S-1-5-32-551)",
}
ATTACK_MAP = {
    "kerb.kerberoast": ("T1558.003", "Kerberoasting"),
    "kerb.asrep_roast": ("T1558.004", "AS-REP Roasting"),
    "kerb.rc4_downgrade": ("T1550.002", "Overpass-the-Hash / Pass-the-Key"),
    "kerb.delegation": ("T1558", "Kerberos Delegation / S4U"),
    "kerb.ticketless": ("T1558.001 / T1550.003", "Golden/Silver Ticket or Pass-the-Ticket"),
    "kerb.preauth_burst": ("T1110.003", "Password Spraying / Brute Force"),
    "kerb.ntlmv1_downgrade": ("T1557 / T1187", "NTLMv1 Downgrade"),
    "kerb.explicit_remote": ("T1078 / T1021", "Explicit Credentials Remote Access"),
    "kerb.privileged_sid": ("T1078.002", "Domain Privileged Account Activity"),
    "kerb.hash_dump": ("T1558.003 / T1558.004", "Kerberos Ticket Hash Material in Logs"),
}
_DOM_SID_RE = re.compile(r"^S-1-5-21-\d+-\d+-\d+-(\d+)$", re.I)
_KRB5_HASH_RE = re.compile(r"\$krb5(tgs|asrep)\$(\d+)\$([^\s\"'<>|;]{16,})", re.I)
EVENT_IDS = {"4624", "4625", "4648", "4740", "4768", "4769", "4770", "4771", "4776"}
_EVENT_HINT = re.compile(r"4624|4625|4648|4740|4768|4769|4770|4771|4776|\$krb5(?:tgs|asrep)\$", re.I)
WEAK = {"0x17", "0x18", "0x1", "0x3"}
AES = {"0x11", "0x12"}
NOISE = {"anonymous logon", "system", "local service", "network service"}
REMOTE_TOOLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "runas.exe", "psexec.exe", "winrs.exe", "wmic.exe"}
_FIELDS = {
    "event_id": ("eventid", "eventcode", "event id"),
    "computer": ("computer",),
    "target_account": ("targetusername", "accountname", "account name"),
    "target_domain": ("targetdomainname", "accountdomain", "account domain"),
    "subject_account": ("subjectusername",),
    "subject_domain": ("subjectdomainname",),
    "service_name": ("servicename", "service name"),
    "ticket_enc": ("ticketencryptiontype", "ticket encryption type"),
    "ticket_options": ("ticketoptions", "ticket options"),
    "preauth_type": ("preauthtype", "preauthenticationtype", "pre-authentication type"),
    "status": ("status", "failurecode", "failure code"),
    "sub_status": ("substatus", "sub status"),
    "transmitted_services": ("transmittedservices", "transmitted services"),
    "src_ip": ("ipaddress", "clientaddress", "client address", "source network address"),
    "workstation": ("workstationname", "workstation name"),
    "process": ("processname", "process name"),
    "target_server": ("targetservername", "target server name"),
    "target_info": ("targetinfo", "target info"),
    "logon_type": ("logontype", "logon type"),
    "auth_package": ("authenticationpackagename", "authentication package"),
    "logon_process": ("logonprocessname", "logon process"),
    "lm_package": ("lmpackagename", "package name (ntlm only)"),
    "key_length": ("keylength", "key length"),
    "elevated_token": ("elevatedtoken", "elevated token"),
    "impersonation_level": ("impersonationlevel", "impersonation level"),
    "target_sid": ("targetusersid", "targetsid", "security id"),
    "subject_sid": ("subjectusersid",),
    "service_sid": ("servicesid", "service id"),
}
_FIELD_INDEX = {alias.lower().replace(" ", ""): key for key, aliases in _FIELDS.items() for alias in aliases}
_XML = re.compile(r"<Data\s+Name\s*=\s*['\"]([^'\"]+)['\"]\s*>([^<]*)</Data>|<(?P<tag>EventID|Computer)(?:\s+[^>]*)?>(?P<value>[^<]*)</(?P=tag)>", re.I)
_KV = re.compile(r"(?<!\w)([A-Za-z][A-Za-z0-9_]*(?:\s+[A-Za-z][A-Za-z0-9_]*?)*?)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s<>]+))")
_CLASSIC = re.compile(r"^\s*([^:\r\n]+):\s*([^\r\n]*)", re.M)
_OPTIONAL = {"transmitted_services", "workstation", "target_server", "target_info", "lm_package", "src_ip"}


def _code(code):
    text = str(code or "").strip().lower()
    if not text:
        return ""
    try:
        return hex(int(text, 16 if text.startswith("0x") else 10))
    except ValueError:
        return text


def decode_kerb_status(code: str) -> tuple[str, str]:
    norm = _code(code)
    return KERB_STATUS.get(norm, (norm, "Kerberos error"))


def decode_enc_type(code: str) -> tuple[str, str]:
    norm = _code(code)
    return ENC_TYPES.get(norm, (norm or "unknown", "unknown"))


def decode_privileged_sid(sid: str) -> str:
    """Return a human label when a Windows SID represents a high-value privileged RID/group, else ''."""
    s = str(sid or "").strip()
    if not s:
        return ""
    wk = WELL_KNOWN_PRIV_SIDS.get(s.lower())
    if wk:
        return wk
    m = _DOM_SID_RE.match(s)
    if m:
        return PRIVILEGED_RIDS.get(m.group(1), "")
    return ""


def extract_krb5_hashes(raw: str) -> list[dict]:
    """Detect leaked $krb5tgs$ / $krb5asrep$ ticket hash blobs in log text without retaining raw hash bytes."""
    if "$krb5" not in str(raw or "").lower():
        return []
    out = []
    for m in _KRB5_HASH_RE.finditer(str(raw)):
        kind = m.group(1).lower()
        etype_num = m.group(2)
        body = m.group(3)
        enc_label, risk = decode_enc_type(etype_num)
        # Extract optional principal/SPN hint from *user$realm$spn*$ prefix when present (never hash hex)
        hint = ""
        if body.startswith("*"):
            star_end = body.find("*$", 1)
            if star_end > 1:
                hint = body[1:star_end][:120]
        elif "$" in body:
            first_seg = body.split("$", 1)[0]
            if "@" in first_seg and len(first_seg) <= 120:
                hint = first_seg
        out.append({"kind": kind, "etype": _code(etype_num), "enc_label": enc_label, "risk": risk, "hint": hint})
    return out


def extract_fields(raw: str) -> dict:
    """Extract only named Windows auth fields; never parse unrelated prose as an account."""
    result = dict.fromkeys(_FIELDS, "")

    def put(label, value):
        key = _FIELD_INDEX.get(label.lower().replace(" ", ""))
        if key and not result[key]:
            result[key] = value.strip()

    if "<Data " in raw or "<EventID" in raw:
        for match in _XML.finditer(raw):
            put(match[1] or match["tag"], match[2] if match[1] else match["value"])
    elif "=" in raw:
        for match in _KV.finditer(raw):
            put(match[1], next((v for v in match.group(2, 3, 4) if v is not None), ""))
    elif "\n" in raw and ":" in raw:
        for match in _CLASSIC.finditer(raw):
            put(match[1], match[2])
    for key in _OPTIONAL:
        if result[key] == "-":
            result[key] = ""
    result["src_ip"] = re.sub(r"^::ffff:", "", result["src_ip"], flags=re.I)
    for key in ("target_account", "subject_account"):
        if result[key] and not valid_entity("account", result[key]):
            result[key] = ""
    return result


def _remote(ip):
    return bool(ip and ip.lower() not in {"-", "::1", "127.0.0.1", "0.0.0.0", "local"})


def _human(acct):
    return bool(acct and not acct.endswith("$") and acct.lower().rsplit("\\", 1)[-1] not in NOISE)


def _span(row, t):
    if t is not None:
        row["t0"] = t if row["t0"] is None else min(row["t0"], t)
        row["t1"] = t if row["t1"] is None else max(row["t1"], t)


def _empty_stats():
    stats = dict.fromkeys(("total_auth_events", "kerberos_ticket_events", "tgt_requests", "tgs_requests",
                           "ticket_renewals", "preauth_failures", "logon_4624", "logon_4625", "explicit_4648",
                           "lockout_4740", "ntlm_4776", "rc4_tickets", "aes_tickets", "des_tickets",
                           "kerb_logons", "ntlm_logons", "negotiate_logons", "elevated_logons",
                           "distinct_spns", "distinct_explicit_targets", "findings_high", "findings_medium"), 0)
    stats["has_ticket_telemetry"] = False
    stats["t0"] = None
    stats["t1"] = None
    return stats


def failed_result(exc=None, *, reason="") -> dict:
    """Return an explicit failed Kerberos analysis record (never disguised as verified zero)."""
    from voyager.analyzers.incident import coverage
    msg = reason or (f"Kerberos analysis failed ({type(exc).__name__})" if exc is not None else "Kerberos analysis failed")
    return {
        "stats": _empty_stats(),
        "blind_spots": [msg],
        "findings": [],
        "encryption_breakdown": [],
        "spn_targets": [],
        "explicit_targets": [],
        "kerb_failures": [],
        "auth_packages": [],
        "logon_types": [],
        "account_summary": [],
        "coverage": coverage.make("kerberos", failed=1, status="failed", reason=msg),
    }


def _iter_sources(ed, out_eps, errors=None):
    compacted_auth = []
    if ed is not None:
        from voyager import mapper_store
        from voyager.analyzers.auth.store import events
        db = mapper_store.path(ed)
        if db.is_file():
            try:
                for seq, e in enumerate(events(ed)):
                    raw_ev = e.get("raw") or ""
                    if not raw_ev and str(e.get("event_id") or "") in EVENT_IDS:
                        # Compacted routine 4624 event: defer until after full-raw samples so surviving
                        # sample copies are not double-counted against compacted auth rows.
                        parts = [f"EventID={e['event_id']}"]
                        for k, lbl in (("computer", "Computer"), ("target_account", "TargetUserName"),
                                       ("subject_account", "SubjectUserName"), ("src_ip", "IpAddress"),
                                       ("auth_package", "AuthenticationPackageName"), ("logon_type", "LogonType")):
                            v = str(e.get(k) or "").strip()
                            if v:
                                parts.append(f'{lbl}="{v}"')
                        parts.append(f"_t={e.get('t')}_seq={seq}")
                        compacted_auth.append((e.get("sourcetype", ""), e.get("t"), e.get("host", ""),
                                               " ".join(parts), "", True))
                        continue
                    yield e.get("sourcetype", ""), e.get("t"), e.get("host", ""), raw_ev, "", False
            except Exception as exc:
                if errors is not None:
                    errors.append(f"auth store read failed ({type(exc).__name__})")
            con = None
            try:
                con = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "anom_hit" in tables:
                    for idx, st, t, host, raw in con.execute("SELECT idx, st, t, host, raw FROM anom_hit"):
                        yield " · ".join(x for x in (idx, st) if x), t, host, raw, "", False
                if {"sample_ev", "kind_ex"} <= tables:
                    for t, raw in con.execute("SELECT DISTINCT e.t, e.raw FROM kind_ex k JOIN sample_ev e ON e.id=k.ev"):
                        yield "windows", t, "", raw, "", False
                if "auth_sample" in tables:
                    for st, t, host, raw in con.execute("SELECT st,t,host,raw FROM auth_sample"):
                        yield st, t, host, raw, "", False
            except sqlite3.Error as exc:
                if errors is not None:
                    errors.append(f"mapper.db read failed ({type(exc).__name__})")
            finally:
                if con is not None:
                    con.close()
    for row in compacted_auth:
        yield row
    for ep in out_eps or ():
        src = ep.get("source") or "windows"
        host = (ep.get("hosts") or [""])[0]
        for ev in ep.get("events") or ():
            if len(ev) > 2:
                yield src, ev[0], ev[1] or host, ev[2], str(ep.get("id") or ""), False
        for kind in (ep.get("kinds") if isinstance(ep.get("kinds"), list) else ()):
            if isinstance(kind, dict) and kind.get("raw"):
                yield src, kind.get("t") or ep.get("t"), host, kind["raw"], str(ep.get("id") or ""), False


POST_FAIL_WINDOW = 3600   # max seconds from pre-auth failure to same-source success for HIGH correlation
SPRAY_WINDOW = 600        # rolling burst window (10 min) for distinct-account password spray
STEP_MERGE_GAP = 3600     # max seconds between medium findings from the same source to collapse presentation


def analyze_kerberos(ed=None, out_eps=None, *, raw_events=None, max_events=None) -> dict:
    """Stream all eligible auth telemetry with explicit coverage accounting (no silent scan cap)."""
    from voyager.analyzers.incident import coverage
    stats = _empty_stats()
    encryption = defaultdict(lambda: Counter())
    spns, targets, failures, accounts = {}, {}, {}, {}
    packages, types = defaultdict(Counter), defaultdict(Counter)
    observations = []
    hash_dumps = []
    acct_ok_obs = defaultdict(list)
    seen = set()
    raw_struct_counts = Counter()
    read_errors = []
    eligible = scanned = skipped = failed = 0
    stream = raw_events if raw_events is not None else _iter_sources(ed, out_eps, errors=read_errors)
    for item in stream:
        if len(item) == 6:
            src, t, host, raw, ep_id, is_compacted = item
        else:
            src, t, host, raw, ep_id = item
            is_compacted = False
        raw_s = str(raw or "")
        if not raw_s or not _EVENT_HINT.search(raw_s):
            continue
        try:
            t_num = float(t) if t is not None else None
        except (ValueError, TypeError):
            t_num = None
        try:
            f = extract_fields(raw_s)
        except Exception:
            eligible += 1
            failed += 1
            continue
        has_hash = "$krb5" in raw_s.lower()
        eid = f["event_id"]
        if eid not in EVENT_IDS and not has_hash:
            continue
        machine = f["computer"] or str(host or "")
        t_round = round(t_num, 1) if t_num is not None else None
        struct_key = (
            eid, machine.strip().lower(), t_round,
            (f["target_account"] or f["subject_account"] or "").strip().lower(),
            (f["src_ip"] or "").strip().lower(),
        )
        if is_compacted:
            if raw_struct_counts.get(struct_key, 0) > 0:
                raw_struct_counts[struct_key] -= 1
                continue
        else:
            # Stable event identity: same record read twice across stores counts once; distinct host or time counts separately.
            raw_hash = hashlib.sha1(raw_s.encode("utf-8", "replace")).digest()
            ev_key = (raw_hash, machine.strip().lower(), t_round)
            if ev_key in seen:
                continue
            seen.add(ev_key)
            if eid in EVENT_IDS:
                raw_struct_counts[struct_key] += 1
        eligible += 1
        if max_events is not None and scanned >= max_events:
            skipped += 1
            continue
        scanned += 1
        if has_hash:
            for hd in extract_krb5_hashes(raw_s):
                hash_dumps.append((hd, t_num, str(host or ""), src, ep_id))
        if eid not in EVENT_IDS:
            continue
        t = t_num
        acct = f["target_account"] or f["subject_account"]
        ip = f["src_ip"]
        status = _code(f["status"])
        enc = _code(f["ticket_enc"])
        success = status in ("", "0x0")
        stats["total_auth_events"] += 1
        counter = {"4768": "tgt_requests", "4769": "tgs_requests", "4770": "ticket_renewals",
                   "4771": "preauth_failures", "4624": "logon_4624", "4625": "logon_4625",
                   "4648": "explicit_4648", "4740": "lockout_4740", "4776": "ntlm_4776"}.get(eid)
        if counter:
            stats[counter] += 1
        if eid in {"4768", "4769", "4770"}:
            stats["kerberos_ticket_events"] += 1
            if enc:
                encryption[enc]["tgt" if eid == "4768" else "tgs"] += 1
            if enc in AES:
                stats["aes_tickets"] += 1
            elif enc in {"0x17", "0x18"}:
                stats["rc4_tickets"] += 1
            elif enc in {"0x1", "0x3"}:
                stats["des_tickets"] += 1
        pkg = f["auth_package"].lower()
        if eid in {"4624", "4625"}:
            packages[f["auth_package"] or "(unknown)"]["ok" if eid == "4624" else "fail"] += 1
            ty = types[f["logon_type"] or "(unknown)"]
            ty["ok" if eid == "4624" else "fail"] += 1
            if eid == "4624":
                if "kerberos" in pkg:
                    stats["kerb_logons"] += 1
                    ty["kerberos"] += 1
                elif "ntlm" in pkg or "microsoft_authentication_package" in pkg:
                    stats["ntlm_logons"] += 1
                    ty["ntlm"] += 1
                elif "negotiate" in pkg:
                    stats["negotiate_logons"] += 1
                if f["elevated_token"].lower() in ("yes", "true", "1", "%%1842"):
                    stats["elevated_logons"] += 1
                    ty["elevated"] += 1
        obs = (eid, t, acct, ip, machine, f, status, enc, src, ep_id)
        if acct and t is not None and (eid == "4768" and success or eid == "4624" and "kerberos" in pkg):
            acct_ok_obs[acct].append(obs)
        if acct:
            a = accounts.setdefault(acct, {"account": acct, "kerb_ok": 0, "ntlm_ok": 0, "fail": 0,
                "lockouts": 0, "tgt": 0, "tgs": 0, "rc4": 0, "aes": 0, "preauth_fail": 0,
                "explicit_4648": 0, "elevated": 0, "priv_rids": set(), "top_spns": Counter(),
                "top_explicit_targets": Counter(), "src_ips": set(), "t0": None, "t1": None})
            _span(a, t)
            for sid_key in ("target_sid", "subject_sid", "service_sid"):
                plbl = decode_privileged_sid(f.get(sid_key, ""))
                if plbl:
                    a["priv_rids"].add(plbl)
            if ip:
                a["src_ips"].add(ip)
            for code, key in (("4768", "tgt"), ("4769", "tgs"), ("4740", "lockouts"), ("4648", "explicit_4648")):
                if eid == code:
                    a[key] += 1
            if eid == "4771" or eid == "4768" and status in {"0x18", "0x12", "0x6", "0x17"}:
                a["preauth_fail"] += 1
            if eid in {"4625", "4771"} or eid == "4768" and not success:
                a["fail"] += 1
            if eid == "4624":
                if "kerberos" in pkg:
                    a["kerb_ok"] += 1
                elif "ntlm" in pkg or "microsoft_authentication_package" in pkg:
                    a["ntlm_ok"] += 1
            if eid in {"4768", "4769"}:
                a["rc4" if enc in WEAK else "aes"] += int(enc in WEAK | AES)
            if eid == "4624" and f["elevated_token"].lower() in ("yes", "true", "1", "%%1842"):
                a["elevated"] += 1
        if eid == "4769" and f["service_name"]:
            service = f["service_name"]
            key = (service.lower(), acct.lower())
            s = spns.setdefault(key, {"service": service, "account": acct, "count": 0,
                "rc4_count": 0, "aes_count": 0, "enc_types": set(), "src_ips": set(), "dcs": set(),
                "transmitted_services": set(), "t0": None, "t1": None,
                "is_machine_spn": service.endswith("$"),
                "is_krbtgt": service.lower() == "krbtgt" or service.lower().startswith("krbtgt/")})
            s["count"] += 1
            s["rc4_count"] += int(enc in WEAK)
            s["aes_count"] += int(enc in AES)
            for field, value in (("enc_types", enc), ("src_ips", ip), ("dcs", machine),
                                 ("transmitted_services", f["transmitted_services"])):
                if value:
                    s[field].add(value)
            _span(s, t)
            if acct:
                accounts[acct]["top_spns"][service] += 1
        if eid == "4648" and f["target_server"]:
            key = (f["target_server"], f["target_account"], f["subject_account"], f["process"])
            x = targets.setdefault(key, {"target_server": f["target_server"], "target_info": f["target_info"],
                "subject_account": f["subject_account"], "target_account": f["target_account"],
                "process": f["process"], "hosts": set(), "src_ips": set(), "count": 0, "t0": None, "t1": None})
            x["count"] += 1
            if machine:
                x["hosts"].add(machine)
            if ip:
                x["src_ips"].add(ip)
            _span(x, t)
            if acct:
                accounts[acct]["top_explicit_targets"][f["target_server"]] += 1
        if eid in {"4768", "4769", "4770", "4771"} and status not in ("", "0x0"):
            key = (eid, status, acct)
            status_name, meaning = decode_kerb_status(status)
            x = failures.setdefault(key, {"event_id": eid, "status_code": status, "status_name": status_name,
                "meaning": meaning, "account": acct, "src_ips": set(), "dcs": set(), "services": set(),
                "count": 0, "t0": None, "t1": None})
            x["count"] += 1
            for field, value in (("src_ips", ip), ("dcs", machine), ("services", f["service_name"])):
                if value:
                    x[field].add(value)
            _span(x, t)
        observations.append(obs)

    findings = []

    def add(rule, severity, title, rows, summary):
        if not rows:
            return
        full_rule = "kerb." + rule
        atk_id, atk_name = ATTACK_MAP.get(full_rule, ("", ""))
        ts = [r[1] for r in rows if r[1] is not None]
        evidence = {}
        privs = set()
        for r in rows:
            key = (r[0], r[8], r[9], r[2], r[5]["service_name"], r[3])
            item = evidence.setdefault(key, {"event_id": r[0], "t": r[1], "t1": r[1],
                "source": r[8], "episode": r[9], "account": r[2],
                "service": r[5]["service_name"], "src_ip": r[3], "count": 0})
            item["count"] += 1
            if r[1] is not None:
                item["t"] = r[1] if item["t"] is None else min(item["t"], r[1])
                item["t1"] = r[1] if item["t1"] is None else max(item["t1"], r[1])
            for sid_key in ("target_sid", "subject_sid", "service_sid"):
                plbl = decode_privileged_sid(r[5].get(sid_key, ""))
                if plbl:
                    privs.add(plbl)
        findings.append({"rule": full_rule, "attack_id": atk_id, "attack_name": atk_name,
            "severity": severity, "title": title, "summary": summary,
            "accounts": sorted({r[2] for r in rows if r[2]}), "hosts": sorted({r[4] for r in rows if r[4]}),
            "src_ips": sorted({r[3] for r in rows if r[3]}),
            "services": sorted({r[5]["service_name"] for r in rows if r[5]["service_name"]}),
            "priv_rids": sorted(privs),
            "count": len(rows), "t0": min(ts) if ts else None, "t1": max(ts) if ts else None,
            "evidence": list(evidence.values())})

    grouped = defaultdict(list)
    for r in observations:
        eid, t, acct, ip, machine, f, status, enc, _, _ = r
        if not _human(acct):
            continue
        service = f["service_name"]
        if eid == "4769" and service and not service.endswith("$") and not service.lower().startswith("krbtgt") and status in ("", "0x0"):
            grouped[("spn", acct, ip)].append(r)
            if enc in WEAK:
                grouped[("roast", acct, ip)].append(r)
        if eid == "4768" and status in ("", "0x0"):
            grouped[("tgt", acct, ip)].append(r)
            if f["preauth_type"] == "0":
                grouped[("asrep", acct, ip)].append(r)
            if enc in WEAK:
                grouped[("downgrade", acct, ip)].append(r)
        if eid == "4769" and f["transmitted_services"]:
            grouped[("delegation", acct, ip)].append(r)
        if (eid == "4771" or eid == "4768" and status in {"0x18", "0x12", "0x6", "0x17"}) and _remote(ip):
            grouped[("preauth", acct, ip)].append(r)
        if eid == "4624" and f["lm_package"].upper().strip() in ("LM", "NTLM V1"):
            grouped[("ntlmv1", acct, ip)].append(r)
        if eid == "4648" and f["target_server"] and f["process"].replace("\\", "/").rsplit("/", 1)[-1].lower() in REMOTE_TOOLS:
            target = f["target_server"].lower().rstrip(".")
            local = machine.lower().rstrip(".")
            if target not in {"localhost", "127.0.0.1", "::1", local, local.split(".", 1)[0]}:
                grouped[("explicit", acct, ip)].append(r)
        if eid in {"4769", "4624"} and status in ("", "0x0") and _remote(ip) and (eid == "4769" or "kerberos" in f["auth_package"].lower()):
            grouped[("ticket_use", acct, ip)].append(r)
        priv_labels = [decode_privileged_sid(f.get(k, "")) for k in ("target_sid", "subject_sid", "service_sid")]
        if any(priv_labels):
            if _remote(ip) or eid in {"4625", "4740", "4771", "4648"} or enc in WEAK:
                grouped[("priv_sid", acct, ip)].append(r)

    for (kind, acct, ip), rows in grouped.items():
        if kind == "spn":
            # O(N) rolling service counter with expiry; emits every disjoint qualifying burst.
            timed = sorted((r for r in rows if r[1] is not None), key=lambda r: r[1])
            svc_counts = Counter()
            start = 0
            end = 0
            n_timed = len(timed)
            while end < n_timed:
                row = timed[end]
                svc_counts[row[5]["service_name"]] += 1
                while start < end and row[1] - timed[start][1] > 600:
                    old_svc = timed[start][5]["service_name"]
                    svc_counts[old_svc] -= 1
                    if svc_counts[old_svc] <= 0:
                        del svc_counts[old_svc]
                    start += 1
                if len(svc_counts) >= 5:
                    burst_end = end
                    while burst_end + 1 < n_timed and timed[burst_end + 1][1] - timed[burst_end][1] <= 600:
                        burst_end += 1
                    add("kerberoast", "high", "Distinct service tickets requested in a burst",
                        timed[start:burst_end + 1],
                        "At least five distinct non-machine service tickets were requested within ten minutes.")
                    start = burst_end + 1
                    end = start
                    svc_counts.clear()
                    continue
                end += 1
        elif kind == "roast":
            add("kerberoast", "high", "Weakly encrypted service ticket", rows,
                "RC4 or DES service tickets were issued for a non-machine service.")
        elif kind == "asrep":
            add("asrep_roast", "high", "Ticket issued without pre-authentication", rows,
                "A TGT was issued without pre-authentication, exposing an offline guessing opportunity.")
        elif kind == "downgrade":
            aes_seen = accounts.get(acct, {}).get("aes", 0) > 0
            add("rc4_downgrade", "high" if aes_seen else "medium", "Weak TGT encryption", rows,
                "A TGT used RC4 or DES; the account was also observed with AES." if aes_seen else
                "A TGT used RC4 or DES; no AES TGT was observed for this account.")
        elif kind == "delegation":
            add("delegation", "high", "Delegated service ticket", rows,
                "Service ticket records include transmitted services; inspect the delegation chain.")
        elif kind == "ntlmv1":
            add("ntlmv1_downgrade", "high", "NTLMv1 authentication", rows,
                "Successful logon explicitly negotiated LM or NTLM V1.")
        elif kind == "explicit":
            add("explicit_remote", "medium", "Explicit credentials to remote target", rows,
                "A shell or remote administration process supplied credentials to another server.")
        elif kind == "priv_sid":
            has_hi = any(r[0] in {"4625", "4740", "4771", "4648"} or r[7] in WEAK for r in rows)
            add("privileged_sid", "high" if has_hi else "medium",
                "High-privilege Windows SID/RID activity", rows,
                "A high-privilege built-in or domain SID/RID (e.g. RID 500/502/512/518/519) appeared in remote, failed, RC4, or explicit-credential auth events.")

    if hash_dumps:
        atk_id, atk_name = ATTACK_MAP["kerb.hash_dump"]
        ts_hd = [x[1] for x in hash_dumps if x[1] is not None]
        kinds = sorted({x[0]["kind"].upper() for x in hash_dumps})
        algs = sorted({x[0]["enc_label"] for x in hash_dumps})
        hints = sorted({x[0]["hint"] for x in hash_dumps if x[0]["hint"]})
        findings.append({
            "rule": "kerb.hash_dump", "attack_id": atk_id, "attack_name": atk_name,
            "severity": "high",
            "title": "Kerberos ticket hash dump detected in logs",
            "summary": f"Detected {len(hash_dumps)} leaked $krb5{'/'.join(k.lower() for k in kinds)}$ ticket hash blob(s) ({', '.join(algs)}).",
            "accounts": [], "hosts": sorted({x[2] for x in hash_dumps if x[2]}),
            "src_ips": [], "services": hints, "priv_rids": [],
            "count": len(hash_dumps), "t0": min(ts_hd) if ts_hd else None, "t1": max(ts_hd) if ts_hd else None,
            "evidence": [{"event_id": "hash", "t": x[1], "t1": x[1], "source": x[3], "episode": x[4],
                          "account": "", "service": x[0]["hint"] or x[0]["enc_label"], "src_ip": "", "count": 1}
                         for x in hash_dumps],
        })

    tgt_times = [r[1] for r in observations if r[0] == "4768" and r[1] is not None]
    if stats["tgt_requests"] and tgt_times:
        earliest = min(tgt_times)
        for (kind, acct, ip), rows in grouped.items():
            if kind == "ticket_use" and not grouped.get(("tgt", acct, ip)):
                timed = [r for r in rows if r[1] is not None]
                if timed and min(r[1] for r in timed) - earliest >= 36000:
                    add("ticketless", "medium", "Ticket use without observed TGT", rows,
                        "Remote Kerberos use occurred after the observed TGT lifetime without a matching TGT request; logging gaps remain possible.")

    by_ip = defaultdict(list)
    for (kind, acct, ip), rows in grouped.items():
        if kind == "preauth":
            by_ip[ip].extend(rows)
            fail_ts = [x[1] for x in rows if x[1] is not None]
            # Bounded correlation with source IP continuity; include the matching success event in evidence.
            matched_ok = []
            if fail_ts:
                for ok_obs in acct_ok_obs.get(acct, ()):
                    ok_t, ok_ip = ok_obs[1], ok_obs[3]
                    if ok_t is None or ok_ip != ip:
                        continue
                    if any(0 < (ok_t - ft) <= POST_FAIL_WINDOW for ft in fail_ts):
                        matched_ok.append(ok_obs)
            if matched_ok:
                add("preauth_burst", "high", "Authentication after pre-authentication failures",
                    rows + matched_ok,
                    "The account succeeded from the same address shortly after Kerberos pre-authentication failures.")
            elif len(rows) >= 3:
                add("preauth_burst", "medium", "Repeated pre-authentication failures", rows,
                    "At least three Kerberos pre-authentication failures affected this account.")
    for ip, rows in by_ip.items():
        # O(N) rolling burst window (10 min) for distinct-account password spray; emits every disjoint burst.
        timed = sorted((r for r in rows if r[1] is not None), key=lambda r: r[1])
        acct_counts = Counter()
        start = 0
        end = 0
        n_timed = len(timed)
        while end < n_timed:
            row = timed[end]
            acct_counts[row[2]] += 1
            while start < end and row[1] - timed[start][1] > SPRAY_WINDOW:
                old_a = timed[start][2]
                acct_counts[old_a] -= 1
                if acct_counts[old_a] <= 0:
                    del acct_counts[old_a]
                start += 1
            if len(acct_counts) >= 5:
                burst_end = end
                while burst_end + 1 < n_timed and timed[burst_end + 1][1] - timed[burst_end][1] <= SPRAY_WINDOW:
                    burst_end += 1
                add("preauth_burst", "high", "Kerberos password spray", timed[start:burst_end + 1],
                    "At least five distinct accounts failed Kerberos pre-authentication from one address within ten minutes.")
                start = burst_end + 1
                end = start
                acct_counts.clear()
                continue
            end += 1

    def finish(rows, set_fields):
        for row in rows:
            for key in set_fields:
                row[key] = sorted(row[key])
        return rows

    spn_rows = finish(list(spns.values()), ("enc_types", "src_ips", "dcs", "transmitted_services"))
    spn_rows.sort(key=lambda x: (x["is_machine_spn"], x["is_krbtgt"], -x["rc4_count"], -x["count"], x["service"]))
    target_rows = finish(list(targets.values()), ("hosts", "src_ips"))
    target_rows.sort(key=lambda x: (-x["count"], x["target_server"], x["target_account"]))
    failure_rows = finish(list(failures.values()), ("src_ips", "dcs", "services"))
    failure_rows.sort(key=lambda x: (-x["count"], x["status_code"], x["account"]))
    account_rows = finish(list(accounts.values()), ("src_ips", "priv_rids"))
    for row in account_rows:
        row["top_spns"] = [name for name, _ in row["top_spns"].most_common()]
        row["top_explicit_targets"] = [name for name, _ in row["top_explicit_targets"].most_common()]
    account_rows.sort(key=lambda x: (-x["rc4"], -x["lockouts"], -x["preauth_fail"],
                                     -(x["kerb_ok"] + x["ntlm_ok"] + x["tgs"]), x["account"]))
    findings.sort(key=lambda x: ({"high": 0, "medium": 1}.get(x["severity"], 2), -x["count"], x["rule"]))
    stats["distinct_spns"] = len({key[0] for key in spns})
    stats["distinct_explicit_targets"] = len({r["target_server"] for r in target_rows})
    stats["findings_high"] = sum(f["severity"] == "high" for f in findings)
    stats["findings_medium"] = sum(f["severity"] == "medium" for f in findings)
    stats["has_ticket_telemetry"] = bool(stats["kerberos_ticket_events"])
    all_ts = [r[1] for r in observations if r[1] is not None] + [x[1] for x in hash_dumps if x[1] is not None]
    stats["t0"] = min(all_ts) if all_ts else None
    stats["t1"] = max(all_ts) if all_ts else None
    blind_spots = []
    if stats["logon_4624"] + stats["logon_4625"] + stats["explicit_4648"] and not stats["kerberos_ticket_events"]:
        blind_spots.append("0 Kerberos ticket events (4768/4769/4770) found in pulled logs; 4624/4625/4648/4771 authentication telemetry alone cannot establish ticket activity. Verify DC Kerberos Authentication/Service Ticket auditing or re-pull 4768/4769 logs.")
    if not stats["tgt_requests"] and stats["tgs_requests"]:
        blind_spots.append("4768 TGT auditing was not observed; ticketless/Golden-Ticket correlation cannot be verified.")
    failed += len(read_errors)
    cov_reasons = list(read_errors)
    if skipped:
        msg = f"Stopped after {scanned:,} of {eligible:,} eligible authentication events ({skipped:,} skipped)"
        cov_reasons.append(msg)
        blind_spots.append(msg + ".")
    cov = coverage.make(
        "kerberos",
        eligible=eligible,
        scanned=scanned,
        skipped=skipped,
        failed=failed,
        found=len(findings),
        reason="; ".join(cov_reasons),
    )
    return {"stats": stats, "blind_spots": blind_spots, "findings": findings, "coverage": cov,
        "encryption_breakdown": sorted(({"code": code, "label": decode_enc_type(code)[0],
            "risk": decode_enc_type(code)[1], "tgt": counts["tgt"], "tgs": counts["tgs"],
            "total": counts["tgt"] + counts["tgs"]} for code, counts in encryption.items()),
            key=lambda x: -x["total"]),
        "spn_targets": spn_rows, "explicit_targets": target_rows, "kerb_failures": failure_rows,
        "auth_packages": sorted(({"package": package, "ok": c["ok"], "fail": c["fail"],
            "total": c["ok"] + c["fail"], "pct": round(100 * (c["ok"] + c["fail"]) /
                (stats["logon_4624"] + stats["logon_4625"]), 1)}
            for package, c in packages.items()), key=lambda x: -x["total"]),
        "logon_types": sorted(({"code": code, "label": LOGON_TYPES.get(code, code),
            "ok": c["ok"], "fail": c["fail"], "kerberos": c["kerberos"], "ntlm": c["ntlm"],
            "elevated": c["elevated"]} for code, c in types.items()), key=lambda x: -(x["ok"] + x["fail"])),
        "account_summary": account_rows}


def findings_as_steps(ka):
    """Convert timed Kerberos findings into standard incident finding dicts so they join episode linking
    by source + entity + time (accounts, source IPs, DC/target hosts). Medium/low findings collapse
    presentation ONLY within the same source, account set, and contiguous time window (<= STEP_MERGE_GAP),
    preserving distinct source and episode boundaries."""
    raw_steps = []
    for kf in (ka or {}).get("findings") or ():
        t0 = kf.get("t0")
        if t0 is None:
            continue
        t1 = kf.get("t1") if kf.get("t1") is not None else t0
        sev = str(kf.get("severity") or "medium").lower()
        rule = str(kf.get("rule") or "kerb.finding")
        ev_rows = kf.get("evidence") or []
        raw_src = next((str(e.get("source") or "").strip() for e in ev_rows if e.get("source")), "")
        if " · " in raw_src:
            idx, _, st = raw_src.partition(" · ")
            source = raw_src
        else:
            idx, st = "", raw_src
            source = raw_src or "kerberos · auth"
        accts = [str(a).strip() for a in (kf.get("accounts") or ()) if str(a).strip()]
        ips = [str(ip).strip() for ip in (kf.get("src_ips") or ()) if str(ip).strip()]
        hosts = [str(h).strip() for h in (kf.get("hosts") or ()) if str(h).strip()]
        raw_steps.append({
            "cat": "kerberos",
            "sev": sev,
            "rule": rule,
            "title": str(kf.get("title") or "Kerberos finding"),
            "criterion": str(kf.get("summary") or kf.get("title") or ""),
            "idx": idx,
            "st": st,
            "source": source,
            "value": "",
            "t0": float(t0),
            "t1": float(t1),
            "count": int(kf.get("count") or 1),
            "detail": str(kf.get("summary") or ""),
            "hits": [],
            "accounts": accts,
            "addresses": ips,
            "hosts": hosts,
            "related": [],
            "detections": [],
        })
    raw_steps.sort(key=lambda f: (f["t0"], f["rule"], f["source"]))
    out = []
    last_med = {}
    for step in raw_steps:
        if step["sev"] != "high":
            mk = (step["rule"], step["sev"], step["source"], tuple(sorted(a.lower() for a in step["accounts"])))
            cur = last_med.get(mk)
            if cur is not None and step["t0"] - cur["t1"] <= STEP_MERGE_GAP:
                cur["t0"] = min(cur["t0"], step["t0"])
                cur["t1"] = max(cur["t1"], step["t1"])
                cur["count"] += step["count"]
                for ip in step["addresses"]:
                    if ip not in cur["addresses"]:
                        cur["addresses"].append(ip)
                for h in step["hosts"]:
                    if h not in cur["hosts"]:
                        cur["hosts"].append(h)
                continue
            last_med[mk] = step
        out.append(step)
    return sorted(out, key=lambda f: (f["t0"], f["rule"]))
