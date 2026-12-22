"""Bounded, source-independent Windows authentication and Kerberos ticket analysis."""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from pathlib import Path

from voyager.pivot_graph import valid_entity
from .launch_coverage import (Q_INCOMPLETE as Q_INCOMPLETE, Q_REBUILD, REBUILD, UNDATED, _Coverage, _launch_coverage,
                              _rows, unmatched)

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
READS_FAMILIES = {
    "windows": (
        "event_id", "computer", "target_account", "target_domain", "subject_account",
        "subject_domain", "service", "ticket_encryption", "ticket_options",
        "preauth_type", "status_code", "sub_status", "transmitted_services",
        "src_ip", "workstation", "process", "target_server", "target_info",
        "logon_type", "auth_package", "logon_process", "lm_package", "key_length",
        "elevated_token", "impersonation_level",
    ),
}
_EVENT_HINT = re.compile(r"4624|4625|4648|4740|4768|4769|4770|4771|4776|\$krb5(?:tgs|asrep)\$", re.I)
# the process launches an explicit-credential (4648) target's command is read from: a 4688 (its NewProcessId) or a
# Sysmon process create (its ProcessId); and the ends that close a process (a 4689, Sysmon's process terminated)
_LAUNCH_IDS = {"4688", "1"}
_END_IDS = {"4689", "5"}
_LAUNCH_HINT = re.compile(r"4688|4689|sysmon", re.I)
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
    sip = result["src_ip"]
    if sip and sip[:7].lower() == "::ffff:":
        result["src_ip"] = sip[7:]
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


def _record_view(raw):
    """The record as the analysis reads it: a whole record stored URL- or Base64-encoded is read as the record it
    wraps, once with its plain form."""
    from voyager.families import base as _fam_base
    raw_s = str(raw or "")
    if raw_s and _fam_base.may_decode(raw_s):
        for view in _fam_base.shared_views(raw_s):
            if _EVENT_HINT.search(view) or _LAUNCH_HINT.search(view):
                return view
    return raw_s


def explicit_target(raw):
    """Whether a record is an explicit-credential (4648) event naming its target, read as the analysis reads it."""
    s = _record_view(raw)
    if "4648" not in s:
        return False
    f = extract_fields(s)
    return f["event_id"] == "4648" and bool(f["target_server"])


def _iter_sources(ed, out_eps, errors=None):
    has_compacted = False
    if ed is not None:
        from voyager import mapper_store
        from voyager.analyzers.auth.store import events
        db = mapper_store.path(ed)
        if db.is_file():
            try:
                for e in events(ed, with_run=True):
                    raw_ev = e.get("raw") or ""
                    if not raw_ev and str(e.get("event_id") or "") in EVENT_IDS:
                        has_compacted = True
                        continue
                    yield e.get("sourcetype", ""), e.get("t"), e.get("host", ""), raw_ev, "", 0, e.get("_run"), e.get("_prior_clock", e.get("t"))
            except Exception as exc:
                if errors is not None:
                    errors.append(f"auth store read failed ({type(exc).__name__})")
            con = None
            try:
                con = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "anom_hit" in tables:
                    for idx, st, t, host, raw, run in con.execute("SELECT idx, st, t, host, raw, run FROM anom_hit"):
                        yield " · ".join(x for x in (idx, st) if x), t, host, raw, "", 1, run
                if {"sample_ev", "kind_ex"} <= tables:
                    for t, raw, run in con.execute("SELECT e.t, e.raw, k.run FROM kind_ex k JOIN sample_ev e ON e.id=k.ev"):
                        yield "windows", t, "", raw, "", 1, run
                if "auth_sample" in tables:
                    for st, t, host, raw, run in con.execute("SELECT st,t,host,raw,run FROM auth_sample"):
                        yield st, t, host, raw, "", 1, run
            except sqlite3.Error as exc:
                if errors is not None:
                    errors.append(f"mapper.db read failed ({type(exc).__name__})")
            finally:
                if con is not None:
                    con.close()
            if has_compacted:
                # Stream compacted routine 4624 events in a second pass (O(1) RAM) so surviving
                # full-raw sample rows are already counted and never double-counted.
                try:
                    for seq, e in enumerate(events(ed)):
                        raw_ev = e.get("raw") or ""
                        if raw_ev or str(e.get("event_id") or "") not in EVENT_IDS:
                            continue
                        parts = [f"EventID={e['event_id']}"]
                        for k, lbl in (("computer", "Computer"), ("target_account", "TargetUserName"),
                                       ("subject_account", "SubjectUserName"), ("src_ip", "IpAddress"),
                                       ("auth_package", "AuthenticationPackageName"), ("logon_type", "LogonType")):
                            v = str(e.get(k) or "").strip()
                            if v:
                                parts.append(f'{lbl}="{v}"')
                        parts.append(f"_t={e.get('t')}_seq={seq}")
                        yield (e.get("sourcetype", ""), e.get("t"), e.get("host", ""),
                               " ".join(parts), "", 2)
                except Exception as exc:
                    if errors is not None:
                        errors.append(f"auth store compacted pass failed ({type(exc).__name__})")
    for ep in out_eps or ():
        src = ep.get("source") or "windows"
        hosts = ep.get("hosts") or [""]
        host = hosts[0] if len(hosts) == 1 else ""          # an episode of several hosts names none of its records
        for ev in ep.get("events") or ():
            if len(ev) > 2:
                yield src, ev[0], ev[1] or host, ev[2], str(ep.get("id") or ""), 0
        for kind in (ep.get("kinds") if isinstance(ep.get("kinds"), list) else ()):
            if isinstance(kind, dict) and kind.get("raw"):
                yield src, kind.get("t") or ep.get("t"), host, kind["raw"], str(ep.get("id") or ""), 0


POST_FAIL_WINDOW = 3600   # max seconds from pre-auth failure to same-source success for HIGH correlation
SPRAY_WINDOW = 600        # rolling burst window (10 min) for distinct-account password spray
STEP_MERGE_GAP = 3600     # max seconds between medium findings from the same source to collapse presentation
MAX_EVIDENCE_GROUPS = 250


class _FindingAcc:
    """Bounded-memory online accumulator for a single finding group (replaces raw event lists)."""
    __slots__ = ("own", "count", "t0", "t1", "accounts", "hosts", "src_ips", "services", "priv_rids", "has_hi", "evidence")

    def __init__(self, own=True):
        self.own = own                      # whether a selected value's event is in it (no value selected: always)
        self.count = 0
        self.t0 = None
        self.t1 = None
        self.accounts = set()
        self.hosts = set()
        self.src_ips = set()
        self.services = set()
        self.priv_rids = set()
        self.has_hi = False
        self.evidence = {}

    def add(self, eid, t, acct, ip, machine, svc, src, ep_id, priv_labels=(), hi=False, n=1):
        self.count += n
        if t is not None:
            self.t0 = t if self.t0 is None or t < self.t0 else self.t0
            self.t1 = t if self.t1 is None or t > self.t1 else self.t1
        if acct and len(self.accounts) < 500:
            self.accounts.add(acct)
        if machine and len(self.hosts) < 500:
            self.hosts.add(machine)
        if ip and len(self.src_ips) < 500:
            self.src_ips.add(ip)
        if svc and len(self.services) < 500:
            self.services.add(svc)
        for pl in priv_labels:
            if pl:
                self.priv_rids.add(pl)
        if hi:
            self.has_hi = True
        ekey = (eid, src, ep_id, acct, svc, ip)
        ev = self.evidence.get(ekey)
        if ev is None:
            if len(self.evidence) >= MAX_EVIDENCE_GROUPS:
                return
            ev = self.evidence[ekey] = {
                "event_id": eid, "t": t, "t1": t, "source": src, "episode": ep_id,
                "account": acct, "service": svc, "src_ip": ip, "count": 0,
            }
        ev["count"] += n
        if t is not None:
            ev["t"] = t if ev["t"] is None or t < ev["t"] else ev["t"]
            ev["t1"] = t if ev["t1"] is None or t > ev["t1"] else ev["t1"]

    def to_finding(self, rule, severity, title, summary):
        full_rule = "kerb." + rule
        atk_id, atk_name = ATTACK_MAP.get(full_rule, ("", ""))
        return {
            "rule": full_rule, "attack_id": atk_id, "attack_name": atk_name,
            "severity": severity, "title": title, "summary": summary,
            "accounts": sorted(self.accounts), "hosts": sorted(self.hosts),
            "src_ips": sorted(self.src_ips), "services": sorted(self.services),
            "priv_rids": sorted(self.priv_rids), "count": self.count,
            "t0": self.t0, "t1": self.t1, "evidence": list(self.evidence.values()), "own": self.own,
        }


class _Accs(dict):
    """(account, address, whether a selected value's) -> its accumulator."""

    def __missing__(self, key):
        self[key] = acc = _FindingAcc(key[-1])
        return acc


def _stream_burst_windows(rows_iter, window_s: float, min_distinct: int, *, fixed_acct="", fixed_ip=""):
    """Exact O(N) streaming sliding-window burst detector over `(lbl, t, eid, src, ep, host, svc)` rows
    ordered by `t`. Yields one `_FindingAcc` per disjoint burst with >= `min_distinct` distinct labels
    within `window_s` seconds, keeping only the live window in memory."""
    from collections import deque
    win = deque()
    counts = Counter()
    in_burst = False
    cur_acc: _FindingAcc | None = None
    for row in rows_iter:
        lbl, t, eid, src, ep, host, svc = row
        while win and t - win[0][1] > window_s:
            old = win.popleft()
            old_lbl = old[0]
            counts[old_lbl] -= 1
            if counts[old_lbl] <= 0:
                del counts[old_lbl]
            if in_burst and len(counts) < min_distinct:
                if cur_acc is not None and cur_acc.count:
                    yield cur_acc
                cur_acc = None
                in_burst = False
        win.append(row)
        counts[lbl] += 1
        if len(counts) >= min_distinct:
            if not in_burst:
                in_burst = True
                cur_acc = _FindingAcc()
                for w_lbl, w_t, w_eid, w_src, w_ep, w_host, w_svc in win:
                    cur_acc.add(w_eid, w_t, fixed_acct or w_lbl, fixed_ip, w_host, w_svc or (w_lbl if fixed_acct else ""), w_src, w_ep)
            else:
                cur_acc.add(eid, t, fixed_acct or lbl, fixed_ip, host, svc or (lbl if fixed_acct else ""), src, ep)
    if in_burst and cur_acc is not None and cur_acc.count:
        yield cur_acc


def _windows(raw):
    """The Windows family's reading of a record (its fields), else {}."""
    from voyager import families
    fam, got = families.read({"_raw": raw})
    return got if fam is not None and fam.name == "windows" and got else {}


def _session(got):
    """The logon session a launched process runs in: the new logon's ID when the record names one (a 4688's
    TargetLogonId, Sysmon's LogonId), else the subject's, normalised (hex and decimal alike)."""
    from voyager.analyzers.incident.win_match import _norm_logon_id
    lid = _norm_logon_id(got.get("target_logon_id") or "")
    return lid if lid not in ("", "0x0") else _caller_session(got)


def _caller_session(got):
    """The logon session of the process that wrote an explicit-credential (4648) record: its subject's. Its target
    logon is the one the credentials were used for, never the caller's."""
    from voyager.analyzers.incident.win_match import _norm_logon_id
    lid = _norm_logon_id(got.get("subject_logon_id") or "")
    return "" if lid == "0x0" else lid


def _image(path):
    """A program path, compared case-blind: the full path when it has one, else its name."""
    return str(path or "").strip().strip('"').replace("/", "\\").lower()


def _same_image(a, b):
    """Whether two program paths may name the same program; an unknown one contradicts nothing."""
    a, b = _image(a), _image(b)
    if not a or not b:
        return True
    if "\\" in a and "\\" in b:
        return a == b
    return a.rsplit("\\", 1)[-1] == b.rsplit("\\", 1)[-1]


def _launch(raw, host):
    """(host, pid, session, command, image) of a process-launch record, else None."""
    return _launch_of(_windows(raw), host)


def _launch_of(got, host):
    """(host, pid, session, command, image) of a process launch's Windows fields, else None: a 4688 names the new
    process by its NewProcessId (never the creator's ProcessId), a Sysmon process create by its ProcessId."""
    from voyager.analyzers.incident.win_match import _norm_host, _norm_pid
    eid = str(got.get("event_id") or "")
    if eid == "4688":
        pid = got.get("new_process_id")
    elif eid == "1" and "sysmon" in f"{got.get('channel') or ''} {got.get('provider') or ''}".lower():
        pid = got.get("process_id")
    else:
        return None
    pid, h = _norm_pid(pid), _norm_host(got.get("computer") or host)
    return ((h, pid, _session(got), str(got.get("command_line") or "").strip(), str(got.get("process") or ""))
            if pid and h else None)


def _end_of(got, host):
    """(host, pid) of a process end, else None: a 4689 or Sysmon's process terminated (5), both by its ProcessId."""
    from voyager.analyzers.incident.win_match import _norm_host, _norm_pid
    eid = str(got.get("event_id") or "")
    if eid != "4689" and not (eid == "5" and "sysmon" in f"{got.get('channel') or ''} {got.get('provider') or ''}"
                                                       .lower()):
        return None
    pid, h = _norm_pid(got.get("process_id")), _norm_host(got.get("computer") or host)
    return (h, pid) if pid and h else None


def _command_key(ed):
    """The investigation's key for command fingerprints (an_key, as Analyzer.scoped() uses it), read-only; a random
    one when there is none (no launch was kept, so no kept fingerprint is under another); None when the store holds
    one that cannot be read now (_pair_unkeyed then pairs what is read with what was kept)."""
    from voyager import mapper_store
    db = mapper_store.path(ed) if ed is not None else None
    if db is not None and db.is_file():
        try:
            con = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
        except sqlite3.Error:
            return None
        try:
            tables = _rows(con, "SELECT name FROM sqlite_master WHERE type = 'table'")
            rows = _rows(con, "SELECT k FROM an_key WHERE id = 1") if tables and ("an_key",) in tables else []
        finally:
            con.close()
        if tables is None or rows is None:
            return None
        if rows:
            return bytes(rows[0][0])
    return os.urandom(32)


def _fingerprint(key, command):
    """A command's identity before it is masked (two commands differing only in a secret stay two): the wire-decoded
    command, trimmed only, under the investigation's key; the same value Analyzer.scoped(con, "command", command)
    keeps. Never shown."""
    import hmac
    if not command:
        return ""
    return hmac.new(key, f"command\0{command}".encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]


_UNKEYED = "r:"                    # a launch read here under a key of its own: the store's could not be read


def _pair_unkeyed(bucket):
    """Launches at one time when the store's key could not be read: those read here carry fingerprints under a key
    of their own, the kept ones their stored fingerprints (distinct kept launches stay distinct). Per session,
    program and masked command, a read launch and a kept one are one launch only when that pairing is unique (one
    of each); with more on either side the larger side stands, so a conflict stays a conflict and is not counted
    twice."""
    groups = {}
    for k, v in bucket.items():
        groups.setdefault((k[0], k[2], v[2]), ([], []))[0 if k[1].startswith(_UNKEYED) else 1].append(k)
    for read, kept in groups.values():
        if read and kept:
            for k in (read if len(read) <= len(kept) else kept):
                del bucket[k]


def _add_command(row, command, src, t, ref, how, host, ident=None, *, pid=None, event_t=None, runs=()):
    """One proof per launch (its host, PID, time, session and command fingerprint) and way, counting the events
    linked to it; one per command fingerprint, host, session and process for a command on the event itself. Without
    an identity (events from before it): one per command, way and host. The earliest record is the proof."""
    key = (ident, how) if ident is not None else (command, how, host)
    c = row["commands"].setdefault(key, {"command": command, "how": how, "host": host, "source": src, "t": t,
                                         "ref": ref, "count": 0})
    # Carry an opaque equality key, never the stored fingerprint or a legacy masked command.
    if ident and re.fullmatch(r"(?:r:)?[0-9a-f]{16}", ident[-1] or ""):
        c["command_id"] = hashlib.sha256(ident[-1].encode()).hexdigest()[:16]
    if runs:
        eligible = {r for r in runs if re.fullmatch(r'(?:groups|seeds)/[^/]+/raw/[^/]+/origins/[0-9a-f]{24}', r)}
        if len(eligible) == 1:
            c["_origin_hash"] = hashlib.sha256(next(iter(eligible)).encode()).hexdigest()
    if ident and how.startswith("process launch") and ident[2]:
        c["_local_session"] = ident[2]
    c["count"] += 1
    if event_t is not None:
        if "event_t" in c and c["event_t"] != event_t:
            c.setdefault("_attempts", [c["event_t"]]).append(event_t)
        c.update(pid=pid, event_t=min(c.get("event_t", event_t), event_t))
    if t is not None and (c["t"] is None or t < c["t"]):
        c.update(source=src, t=t, ref=ref)


def _kept_launches(ed, launches, cov):
    """The process launches and ends the pull kept (the actions store), into `launches` as the stored examples go:
    a launch's command was masked when it was kept, with the fingerprint of its command as read."""
    from voyager.analyzers.base import Analyzer
    from .win_match import _norm_host
    for o in Analyzer().observations(ed, "action", analyzer="actions"):
        b = o["body"]
        if b.get("action") in ("1", "4688"):
            cov.probe.counts['kept-starts'] += 1
            cov.probe.record_host(_norm_host((b.get('fields') or {}).get('computer') or b.get('host')), kept=True)
        if o["t"] is None:
            continue
        got = dict(b.get("fields") or {}, event_id=b.get("action") or "",
                   channel="sysmon" if b.get("action") in ("1", "5") else "")
        lau, end = _launch_of(got, b.get("host") or ""), _end_of(got, b.get("host") or "")
        if lau:
            cov.probe.counts['usable-starts'] += 1
            cov.probe.counts['with-command'] += int(bool(lau[3]))
            cov.launched(*lau[:2])
            launches.append(f"{lau[0]}|{lau[1]}", [float(o["t"]), lau[2], lau[3], b.get("source") or "",
                                                   bytes(o["ref"]).hex(), lau[4],
                                                   b.get("command_fp") or (f"m:{lau[3]}" if lau[3] else ""),
                                                   "launch", o.get("run")])
        elif end:
            launches.append(f"{end[0]}|{end[1]}", [float(o["t"]), "", "", b.get("source") or "",
                                                   bytes(o["ref"]).hex(), "", "", "end"])


def _same_source(src):
    """The source a launch was logged in, as both the stored examples ("st") and the kept actions ("idx · st") say
    it."""
    return str(src or "").rsplit(" · ", 1)[-1].strip().lower()


def _gap(row, reason, host=None, t=None):
    g = row["command_gaps"].setdefault((reason, host or ""), {"reason": reason, "count": 0})
    g["count"] += 1
    if host and t is not None:
        g["host"] = host
        g["t0"] = t if g.get("t0") is None else min(g["t0"], t)
        g["t1"] = t if g.get("t1") is None else max(g["t1"], t)


def _link_launches(launches, pending, rows, cov=None):
    """Each explicit-credential event whose own record has no command gets the command of its process's launch,
    never one inferred from a time or a name. Per host+PID, its launches and ends in time order (one pass over both
    indexes, a bisect per event):
    - a launch at lt opens the process's lifetime; the first end of the PID at or after lt, or its next launch (with
      or without a command line: a reused PID), closes it. An event at t belongs to the lifetime of the latest launch
      at or before t unless an end at or after that launch and before t closed it (an end at t does not: a process
      writes before it exits);
    - a launch is one record however it was stored or read (as written, URL-encoded or Base64-wrapped; a stored
      example or a kept action; two sources that agree): its host, PID, time, session, command fingerprint and
      program. Launches at one time that differ in any of them are ambiguous;
    - the event's own (caller) session and program must not contradict the launch's; an unknown session links, said
      as not confirmed; a launch without a command line gives none;
    - the link is unqualified only when the coverage between the launch and the event holds (cov.qualify), else it
      is said as not confirmed and why;
    - without a running launch: cov.gap says why, with the host and time unless a rebuild gives it."""
    import bisect
    cov = cov or _Coverage()
    for key, events in pending.iter_items():
        host = key.rsplit("|", 1)[0]
        starts, ends = {}, set()
        for lt, sess, cmd, src, ref, image, *rest in launches.get_list(key):
            if lt is None:
                continue
            if len(rest) > 1 and rest[1] == "end":
                ends.add(lt)
                continue
            fp = rest[0] if rest else cmd
            proof = starts.setdefault(lt, {}).setdefault((sess, fp, _image(image)),
                                                        (lt, sess, cmd, src, ref, image, fp, set()))
            if len(rest) > 2 and rest[2]:
                proof[-1].add(rest[2])
        for bucket in starts.values():
            if len(bucket) > 1 and any(k[1].startswith(_UNKEYED) for k in bucket):
                _pair_unkeyed(bucket)
        times, end_times = sorted(starts), sorted(ends)
        pid = key.rsplit("|", 1)[1]
        for t, sess, rid, image, *origin in events:
            span = cov.for_run(origin[0] if origin else None)
            row = rows[rid]
            i, j = bisect.bisect_right(times, t), bisect.bisect_left(end_times, t)
            lt = times[i - 1] if i else None
            last_end = end_times[j - 1] if j else None
            if lt is None or (last_end is not None and last_end >= lt):
                why = span.gap(last_end if last_end is not None else float("-inf"), t, last_end is not None)
                cov.unresolved(origin[0] if origin else None, t, host=host, pid=pid, times=times, reason=why, ended=lt is not None)
                unmatched(row, host, pid, t, why, starts[lt].values() if lt is not None else ())
                if why == REBUILD:
                    row["launch_history_gap"] = True
                    _gap(row, REBUILD)
                else:
                    _gap(row, why, host, float(t))
                continue
            bucket = starts[lt]
            one = next(iter(bucket.values())) if len(bucket) == 1 else None
            if one is None:
                reason = f"ambiguous: {len(bucket)} launches at the same time"
            elif sess and one[1] and sess != one[1]:
                reason = "launch in another logon session"
            elif not _same_image(image, one[5]):
                reason = "launch of another program"
            elif not one[2]:
                reason = "launch without a command line"
            else:
                lt, lsess, cmd, src, ref, _, fp, runs = one
                how = "process launch" if sess and lsess else "process launch, logon session not confirmed"
                why = span.qualify(lt, t)
                if why == UNDATED:
                    # The old account search lacks dates, not the events. Only a host search that
                    # supplied this exact launch can independently cover its lifetime through 4648.
                    process_runs = [run for run in sorted(runs) if re.fullmatch(
                        r'(?:groups|seeds)/[^/]+/raw/[^/]+/origins/[0-9a-f]{24}', run)]
                    if process_runs:
                        reasons = [cov.for_run(run).qualify(lt, t) for run in process_runs]
                        why = None if None in reasons else reasons[0]
                elif not why and runs and (not origin or origin[0] not in runs):
                    # A copy from any fully covered launch pull suffices. Unrelated pulls never vote.
                    reasons = [cov.for_run(run).qualify(lt, t) for run in sorted(runs)]
                    if all(reasons):
                        why = Q_REBUILD if Q_REBUILD in reasons else reasons[0]
                if why == Q_REBUILD:
                    row["launch_history_gap"] = True
                if why:
                    how = f"{how}; not confirmed: {why}"
                if len(origin) > 1 and origin[1]:
                    cov.probe.linked(origin[1], times, end_times, starts, sess, image)
                _add_command(row, cmd, src, lt, ref, how, host, ident=(key, lt, lsess, fp), pid=pid, event_t=t, runs=runs)
                continue
            cov.unresolved(origin[0] if origin else None, t, host=host, pid=pid, times=times, reason=reason)
            unmatched(row, host, pid, t, reason, bucket.values())
            _gap(row, reason)


def analyze_kerberos(ed=None, out_eps=None, *, raw_events=None, max_events=None, own=None) -> dict:
    """Stream all eligible auth telemetry in bounded memory with explicit coverage accounting. `own`: the selected
    values (relevance.Selected): the tables and "findings" are made of their events, with every process launch; what
    the others' events show is in "other_findings", and a burst that takes in one of theirs is a finding."""
    from voyager.analyzers.incident import coverage, evidence
    from voyager.analyzers.incident.win_match import _norm_host, _norm_pid
    from voyager.common import to_epoch
    from .command_binding import CONFLICT, caller, first_record, notice
    from .command_reasons import dominant
    from voyager.analyzers.actions import LAUNCHES, qualified
    stats = _empty_stats()
    target_rows_by_id = []
    encryption = defaultdict(lambda: Counter())
    spns, targets, failures, accounts = {}, {}, {}, {}
    account_uses = {}
    origin_events = set()
    packages, types = defaultdict(Counter), defaultdict(Counter)

    # Bounded online finding accumulators & disk-backed event spool (zero O(N) Python containers)
    roast_acc, asrep_acc, downgrade_acc, delegation_acc, ntlmv1_acc = (_Accs() for _ in range(5))
    explicit_acc, priv_sid_acc, ticket_use_acc, preauth_acc = (_Accs() for _ in range(4))
    tgt_seen: set[tuple[str, str]] = set()
    spn_distinct: dict[tuple[str, str], set[str]] = {}
    spray_distinct: dict[str, set[str]] = {}

    own_bursts: dict[tuple[int, str], list[float]] = {}      # when a burst's group holds a selected value's event
    hashes = {}                                               # whether a selected value's -> what the dumps hold

    min_t = max_t = None
    earliest_tgt = None
    raw_struct_counts = Counter()
    read_errors = []
    eligible = scanned = skipped = failed = 0
    stream = raw_events if raw_events is not None else _iter_sources(ed, out_eps, errors=read_errors)
    launch_cov = _launch_coverage(ed if raw_events is None else None)
    ckey = _command_key(ed if raw_events is None else None)
    rkey, rtag = (ckey, "") if ckey is not None else (os.urandom(32), _UNKEYED)
    with (coverage.DiskBackedDedup() as seen, coverage.DiskBackedEventSpool() as spool,
          coverage.DiskBackedMultiMap() as launches, coverage.DiskBackedMultiMap() as pending):
        def burst(kind, group, label, t, *rest):
            """An event of a group whose bursts are looked for, others' too; noted when it is a selected value's."""
            spool.add(kind, group, label, t, *rest[:-1])
            if rest[-1]:
                own_bursts.setdefault((kind, group), []).append(t)

        def bursts(kind, group, window, least, **fixed):
            times = sorted(own_bursts.get((kind, group), ()))
            for acc in _stream_burst_windows(spool.iter_group(kind, group), window, least, **fixed):
                acc.own = bisect_left(times, acc.t0) < bisect_right(times, acc.t1)
                yield acc

        def classify(eid, t, acct, ip, machine, service, src, ep_id, priv_labels, f, status, enc, pkg, mine):
            """Online rule classification into bounded accumulators & the disk-backed event spool."""
            if not _human(acct):
                return
            success = status in ("", "0x0")
            pair, key = (acct, ip), (acct, ip, mine)
            if eid == "4769" and service and not service.endswith("$") and not service.lower().startswith("krbtgt") and success:
                if t is not None:
                    dset = spn_distinct.get(pair)
                    if dset is None:
                        dset = spn_distinct[pair] = set()
                    if len(dset) < 5:
                        dset.add(service)
                    burst(1, f"{acct}\x00{ip}", service, t, eid, src, ep_id, machine, service, mine)
                if enc in WEAK:
                    roast_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
            if eid == "4768" and success:
                tgt_seen.add(pair)
                if f["preauth_type"] == "0":
                    asrep_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
                if enc in WEAK:
                    downgrade_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
            if eid == "4769" and f["transmitted_services"]:
                delegation_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
            if (eid == "4771" or eid == "4768" and status in {"0x18", "0x12", "0x6", "0x17"}) and _remote(ip):
                preauth_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
                if t is not None:
                    spool.add(2, f"{acct}\x00{ip}\x00{mine}", acct, t, eid, src, ep_id, machine, service)
                    sset = spray_distinct.get(ip)
                    if sset is None:
                        sset = spray_distinct[ip] = set()
                    if len(sset) < 5:
                        sset.add(acct)
                    burst(3, ip, acct, t, eid, src, ep_id, machine, service, mine)
            if eid == "4624" and f["lm_package"].upper().strip() in ("LM", "NTLM V1"):
                ntlmv1_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
            if eid == "4648" and f["target_server"] and f["process"].replace("\\", "/").rsplit("/", 1)[-1].lower() in REMOTE_TOOLS:
                target = f["target_server"].lower().rstrip(".")
                local = machine.lower().rstrip(".")
                if target not in {"localhost", "127.0.0.1", "::1", local, local.split(".", 1)[0]}:
                    explicit_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
            if eid in {"4769", "4624"} and success and _remote(ip) and (eid == "4769" or "kerberos" in pkg):
                ticket_use_acc[key].add(eid, t, acct, ip, machine, service, src, ep_id, priv_labels)
            if priv_labels and (_remote(ip) or eid in {"4625", "4740", "4771", "4648"} or enc in WEAK):
                priv_sid_acc[key].add(
                    eid, t, acct, ip, machine, service, src, ep_id, priv_labels,
                    hi=(eid in {"4625", "4740", "4771", "4648"} or enc in WEAK),
                )

        for item in stream:
            run = item[6] if len(item) >= 7 else None
            if len(item) >= 6:
                src, t, host, raw, ep_id, src_flag = item[:6]
            else:
                src, t, host, raw, ep_id = item
                src_flag = 0
            orig = str(raw or "")
            raw_s = _record_view(orig)
            if not raw_s or not (_EVENT_HINT.search(raw_s) or _LAUNCH_HINT.search(raw_s)):
                continue
            t_num = to_epoch(t)
            prior_clock = item[7] if len(item) == 8 else (None if isinstance(t, str) and ':' in t else t_num)
            try:
                f = extract_fields(raw_s)
            except Exception:
                eligible += 1
                failed += 1
                continue
            has_hash = ("$krb5" in raw_s) or ("$KRB5" in raw_s) or ("$krb5" in raw_s.lower() if "$" in raw_s else False)
            eid = f["event_id"]
            if eid not in EVENT_IDS and not has_hash and eid not in _LAUNCH_IDS and eid not in _END_IDS:
                continue
            machine = f["computer"] or str(host or "")
            mine = own is None or not (eid in EVENT_IDS or has_hash) or bool(
                own.account(f["target_account"], f["target_domain"] if eid != "4740" else "")
                or own.account(f["subject_account"], f["subject_domain"])
                or own.typed((), (f["src_ip"],), (machine,)) or own.names(raw_s))
            t_round = round(t_num, 1) if t_num is not None else None
            if src_flag == 2:
                struct_key = (
                    eid, machine.strip().lower(), t_round,
                    (f["target_account"] or f["subject_account"] or "").strip().lower(),
                    (f["src_ip"] or "").strip().lower(),
                )
                if raw_struct_counts.get(struct_key, 0) > 0:
                    raw_struct_counts[struct_key] -= 1
                    continue
            else:
                # Stable event identity: same record read twice counts once; distinct host or exact time counts
                # separately (two records a hundredth of a second apart, across an end, are two)
                if not first_record(seen, machine, raw_s, t_num, item, src_flag == 1, prior_clock):
                    continue
                if src_flag == 1 and eid in EVENT_IDS:
                    struct_key = (
                        eid, machine.strip().lower(), t_round,
                        (f["target_account"] or f["subject_account"] or "").strip().lower(),
                        (f["src_ip"] or "").strip().lower(),
                    )
                    raw_struct_counts[struct_key] += 1
            digest = hashlib.sha1(f"{t_num}|".encode())
            for pos in range(0, len(orig), 16384):
                digest.update(orig[pos:pos + 16384].encode("utf-8", "replace"))
            ref = digest.digest()[:12].hex()
            if (eid in _LAUNCH_IDS or eid in _END_IDS) and eid not in EVENT_IDS and not has_hash:
                got = _windows(raw_s)
                if eid in LAUNCHES['windows'] and qualified(LAUNCHES['windows'][eid], got):
                    launch_cov.probe.record_host(_norm_host(got.get("computer") or machine))
                lau, end = _launch_of(got, machine), _end_of(got, machine)
                if lau:
                    if t_num is not None:
                        launch_cov.probe.counts['example-starts'] += 1
                        launch_cov.launched(*lau[:2])
                    launches.append(f"{lau[0]}|{lau[1]}", [t_num, lau[2], evidence.mask(lau[3]) if lau[3] else "",
                                                           src, ref, lau[4],
                                                           (rtag + _fingerprint(rkey, lau[3])) if lau[3] else "",
                                                           "launch", run])
                elif end:
                    launches.append(f"{end[0]}|{end[1]}", [t_num, "", "", src, ref, "", "", "end"])
                continue
            if mine:
                eligible += 1
                if max_events is not None and scanned >= max_events:
                    skipped += 1
                    continue
                scanned += 1
            if mine and t_num is not None:
                min_t = t_num if min_t is None or t_num < min_t else min_t
                max_t = t_num if max_t is None or t_num > max_t else max_t
            if has_hash:
                for hd in extract_krb5_hashes(raw_s):
                    hs = hashes.setdefault(mine, {"n": 0, "t0": None, "t1": None, "kinds": set(), "algs": set(),
                                                  "hints": set(), "hosts": set(), "evidence": []})
                    hs["n"] += 1
                    _span(hs, t_num)
                    hs["kinds"].add(hd["kind"].upper())
                    hs["algs"].add(hd["enc_label"])
                    if hd["hint"]:
                        hs["hints"].add(hd["hint"])
                    if host:
                        hs["hosts"].add(str(host))
                    if len(hs["evidence"]) < MAX_EVIDENCE_GROUPS:
                        hs["evidence"].append({
                            "event_id": "hash", "t": t_num, "t1": t_num, "source": src, "episode": ep_id,
                            "account": "", "service": hd["hint"] or hd["enc_label"], "src_ip": "", "count": 1,
                        })
            if eid not in EVENT_IDS:
                continue
            t = t_num
            acct = f["target_account"] or f["subject_account"]
            ip = f["src_ip"]
            status = _code(f["status"])
            enc = _code(f["ticket_enc"])
            success = status in ("", "0x0")
            pkg = f["auth_package"].lower()
            service = f["service_name"]
            if eid == "4768" and t is not None:
                earliest_tgt = t if earliest_tgt is None or t < earliest_tgt else earliest_tgt
            if f["target_sid"] or f["subject_sid"] or f["service_sid"]:
                priv_labels = tuple(
                    pl for pl in (decode_privileged_sid(f.get(k, "")) for k in ("target_sid", "subject_sid", "service_sid"))
                    if pl
                )
            else:
                priv_labels = ()
            if acct and ip and t is not None and (eid == "4768" and success or eid == "4624" and "kerberos" in pkg):
                spool.add(4, f"{acct}\x00{ip}\x00{mine}", "", t, eid, src, ep_id, machine, service)
            if not mine:
                classify(eid, t, acct, ip, machine, service, src, ep_id, priv_labels, f, status, enc, pkg, False)
                continue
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
            if acct:
                a = accounts.setdefault(acct, {"account": acct, "kerb_ok": 0, "ntlm_ok": 0, "fail": 0,
                    "lockouts": 0, "tgt": 0, "tgs": 0, "rc4": 0, "aes": 0, "preauth_fail": 0,
                    "explicit_4648": 0, "elevated": 0, "priv_rids": set(), "top_spns": Counter(),
                    "top_explicit_targets": Counter(), "src_ips": set(), "t0": None, "t1": None})
                _span(a, t)
                for plbl in priv_labels:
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
            if eid == "4769" and service:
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
            if eid == "4648" and f["target_account"] and f["subject_account"]:
                account_uses[f["subject_account"], f["subject_domain"], f["target_account"], f["target_domain"]] = None
            if eid == "4648" and f["target_server"]:
                key = (f["target_server"], f["target_account"], f["subject_account"], f["process"])
                x = targets.setdefault(key, {"target_server": f["target_server"], "target_info": f["target_info"],
                    "subject_account": f["subject_account"], "target_account": f["target_account"],
                    "process": f["process"], "hosts": set(), "src_ips": set(), "count": 0, "t0": None, "t1": None,
                    "commands": {}, "command_gaps": {}, "_id": len(target_rows_by_id)})
                if x["_id"] == len(target_rows_by_id):
                    target_rows_by_id.append(x)
                x["count"] += 1
                # its command: on this record, else its process's launch (linked after the stream)
                got, pid, conflict = caller(raw_s, launch_cov.probe.counts)
                cmd = str(got.get("command_line") or "").strip()
                h = _norm_host(got.get("computer") or machine)
                launch_cov.probe.record_host(h, explicit=True)
                if not cmd and (got.get("computer") or f["computer"]):
                    origin_events.add((x["_id"], f["subject_account"], f["subject_domain"], f["target_account"],
                                       f["target_domain"], h, _same_source(src)))
                if cmd:
                    _add_command(x, evidence.mask(cmd), src, t, ref, "same event", h,
                                 ident=("event", h, pid, _caller_session(got), _fingerprint(rkey, cmd)), pid=pid, event_t=t)
                elif not pid or not h or t is None:
                    reason = CONFLICT if conflict else "no process id" if not pid else "no host or time on the record"
                    launch_cov.unresolved(run, t, host=h, pid=pid, reason=reason)
                    _gap(x, reason)
                else:
                    old = _norm_pid(got.get("process_id"))
                    change = None if old == pid and prior_clock == t else (
                        'changed' if old and old != pid else not old, orig != raw_s, prior_clock)
                    pending.append(f"{h}|{pid}", [t, _caller_session(got), x["_id"], str(got.get("process") or ""), run, change])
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
                for field, value in (("src_ips", ip), ("dcs", machine), ("services", service)):
                    if value:
                        x[field].add(value)
                _span(x, t)

            classify(eid, t, acct, ip, machine, service, src, ep_id, priv_labels, f, status, enc, pkg, True)
        kept_failed = ckey is None
        if kept_failed:
            read_errors.append("command fingerprint key read failed")
        if ed is not None and raw_events is None:
            try:
                _kept_launches(ed, launches, launch_cov)
            except sqlite3.Error as exc:
                kept_failed = True
                read_errors.append(f"kept actions read failed ({type(exc).__name__})")
        if kept_failed:
            launch_cov.probe.failure = 'key-error' if ckey is None else 'launch-error'
            launch_cov.default.broken = True
            for span in launch_cov.runs.values():
                span.broken = True
        if kept_failed or read_errors or skipped or failed:
            launch_cov.launch_hosts = None
        _link_launches(launches, pending, target_rows_by_id, launch_cov)
        stats["removed_window"] = launch_cov.inside
        stats["unknown_window"] = launch_cov.unknown

        findings = []

        for (acct, ip), dset in spn_distinct.items():
            if len(dset) < 5:
                continue
            grp = f"{acct}\x00{ip}"
            for acc in bursts(1, grp, 600.0, 5, fixed_acct=acct, fixed_ip=ip):
                findings.append(acc.to_finding(
                    "kerberoast", "high", "Distinct service tickets requested in a burst",
                    "At least five distinct non-machine service tickets were requested within ten minutes.",
                ))
        for acc in roast_acc.values():
            findings.append(acc.to_finding(
                "kerberoast", "high", "Weakly encrypted service ticket",
                "RC4 or DES service tickets were issued for a non-machine service.",
            ))
        for acc in asrep_acc.values():
            findings.append(acc.to_finding(
                "asrep_roast", "high", "Ticket issued without pre-authentication",
                "A TGT was issued without pre-authentication, exposing an offline guessing opportunity.",
            ))
        for (acct, *_), acc in downgrade_acc.items():
            aes_seen = accounts.get(acct, {}).get("aes", 0) > 0
            findings.append(acc.to_finding(
                "rc4_downgrade", "high" if aes_seen else "medium", "Weak TGT encryption",
                "A TGT used RC4 or DES; the account was also observed with AES." if aes_seen else
                "A TGT used RC4 or DES; no AES TGT was observed for this account.",
            ))
        for acc in delegation_acc.values():
            findings.append(acc.to_finding(
                "delegation", "high", "Delegated service ticket",
                "Service ticket records include transmitted services; inspect the delegation chain.",
            ))
        for acc in ntlmv1_acc.values():
            findings.append(acc.to_finding(
                "ntlmv1_downgrade", "high", "NTLMv1 authentication",
                "Successful logon explicitly negotiated LM or NTLM V1.",
            ))
        for acc in explicit_acc.values():
            findings.append(acc.to_finding(
                "explicit_remote", "medium", "Explicit credentials to remote target",
                "A shell or remote administration process supplied credentials to another server.",
            ))
        for acc in priv_sid_acc.values():
            findings.append(acc.to_finding(
                "privileged_sid", "high" if acc.has_hi else "medium",
                "High-privilege Windows SID/RID activity",
                "A high-privilege built-in or domain SID/RID (e.g. RID 500/502/512/518/519) appeared in remote, failed, RC4, or explicit-credential auth events.",
            ))

        for mine, hs in hashes.items():
            atk_id, atk_name = ATTACK_MAP["kerb.hash_dump"]
            kinds_s = sorted(hs["kinds"])
            findings.append({
                "rule": "kerb.hash_dump", "attack_id": atk_id, "attack_name": atk_name,
                "severity": "high",
                "title": "Kerberos ticket hash dump detected in logs",
                "summary": f"Detected {hs['n']} leaked $krb5{'/'.join(k.lower() for k in kinds_s)}$ ticket hash blob(s) ({', '.join(sorted(hs['algs']))}).",
                "accounts": [], "hosts": sorted(hs["hosts"]),
                "src_ips": [], "services": sorted(hs["hints"]), "priv_rids": [],
                "count": hs["n"], "t0": hs["t0"], "t1": hs["t1"],
                "evidence": hs["evidence"], "own": mine,
            })

        if earliest_tgt is not None:
            for key, acc in ticket_use_acc.items():
                if key[:2] not in tgt_seen and acc.t0 is not None and acc.t0 - earliest_tgt >= 36000:
                    findings.append(acc.to_finding(
                        "ticketless", "medium", "Ticket use without observed TGT",
                        "Remote Kerberos use occurred after the observed TGT lifetime without a matching TGT request; logging gaps remain possible.",
                    ))

        for (acct, ip, mine), acc in preauth_acc.items():
            grp = f"{acct}\x00{ip}\x00{mine}"
            fails_it = spool.iter_group(2, grp)
            oks_it = spool.iter_group(4, grp)
            next_fail = next(fails_it, None)
            last_fail_t = None
            matched_ok = False
            for _lbl, ok_t, m_eid, m_src, m_ep, m_host, m_svc in oks_it:
                while next_fail is not None and next_fail[1] < ok_t:
                    last_fail_t = next_fail[1]
                    next_fail = next(fails_it, None)
                if last_fail_t is not None and ok_t - last_fail_t <= POST_FAIL_WINDOW:
                    acc.add(m_eid, ok_t, acct, ip, m_host, m_svc, m_src, m_ep)
                    matched_ok = True
            if matched_ok:
                findings.append(acc.to_finding(
                    "preauth_burst", "high", "Authentication after pre-authentication failures",
                    "The account succeeded from the same address shortly after Kerberos pre-authentication failures.",
                ))
            elif acc.count >= 3:
                findings.append(acc.to_finding(
                    "preauth_burst", "medium", "Repeated pre-authentication failures",
                    "At least three Kerberos pre-authentication failures affected this account.",
                ))
        for ip, sset in spray_distinct.items():
            if len(sset) < 5:
                continue
            for acc in bursts(3, ip, float(SPRAY_WINDOW), 5, fixed_ip=ip):
                findings.append(acc.to_finding(
                    "preauth_burst", "high", "Kerberos password spray",
                    "At least five distinct accounts failed Kerberos pre-authentication from one address within ten minutes.",
                ))

    def finish(rows, set_fields):
        for row in rows:
            for key in set_fields:
                row[key] = sorted(row[key])
        return rows

    spn_rows = finish(list(spns.values()), ("enc_types", "src_ips", "dcs", "transmitted_services"))
    spn_rows.sort(key=lambda x: (x["is_machine_spn"], x["is_krbtgt"], -x["rc4_count"], -x["count"], x["service"]))
    target_rows = finish(list(targets.values()), ("hosts", "src_ips"))
    for row in target_rows:
        del row["_id"]
        row["unmatched"] = sorted(row.get("unmatched", {}).values(), key=lambda u: (u["event_t"], u["pid"]))
        row["commands"] = sorted(row["commands"].values(), key=lambda c: (c["t"] is None, c["t"] or 0, c["command"]))
        row["command_gaps"] = [g for _, g in sorted(row["command_gaps"].items())]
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
    split = {True: [], False: []}
    for x in findings:
        split[x.pop("own")].append(x)
    findings = split[True]
    stats["distinct_spns"] = len({key[0] for key in spns})
    stats["distinct_explicit_targets"] = len({r["target_server"] for r in target_rows})
    stats["findings_high"] = sum(f["severity"] == "high" for f in findings)
    stats["findings_medium"] = sum(f["severity"] == "medium" for f in findings)
    stats["has_ticket_telemetry"] = bool(stats["kerberos_ticket_events"])
    stats["t0"] = min_t
    stats["t1"] = max_t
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
    binding = launch_cov.probe.finish(launch_cov.launch_hosts)
    return {"stats": stats, "blind_spots": blind_spots, "findings": findings, "coverage": cov,
        **({"other_findings": split[False]} if own is not None else {}),
        "encryption_breakdown": sorted(({"code": code, "label": decode_enc_type(code)[0],
            "risk": decode_enc_type(code)[1], "tgt": counts["tgt"], "tgs": counts["tgs"],
            "total": counts["tgt"] + counts["tgs"]} for code, counts in encryption.items()),
            key=lambda x: -x["total"]),
        "command_binding": binding, "command_reason": notice(binding, dominant(target_rows)),
        "command_buckets": dict(launch_cov.buckets), "account_uses": list(account_uses),
        "origin_events": [e[1:] for e in origin_events if target_rows_by_id[e[0]]["command_gaps"]],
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
