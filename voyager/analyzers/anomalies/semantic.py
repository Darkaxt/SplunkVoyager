"""Detections read through the families (spec R3): the event's canonical fields, not its raw text, say what it is.

`read(raw)` is what a pull runs on every raw event: a lower-case keyword test first (cheap substring searches), the
family parsers only when a keyword is there. It returns the rules the event matches and what the timeline counts
(an HTTP response's status class and size, a read of a secret). Each rule states its criterion; the report prints it
next to every finding.
"""
import json
import logging
import re
from collections import namedtuple

from voyager import families
from voyager.analyzers.anomalies import encoded
try:
    from voyager.analyzers.anomalies import powershell as _ps
except (OSError, ImportError) as _ps_err:
    logging.getLogger(__name__).warning("PowerShell payload analyzer unavailable (%s); continuing without it", _ps_err)
    _ps = None

Rule = namedtuple("Rule", "id cat sev title criterion rx")

WEB_PROCESSES = ("w3wp", "httpd", "apache", "apache2", "nginx", "php-fpm", "php-cgi", "java", "tomcat", "tomcat9",
                 "javaw", "node", "iisexpress")
SHELLS = ("cmd", "powershell", "pwsh", "sh", "bash", "dash", "zsh", "wscript", "cscript", "mshta")
TMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")
RC4 = ("0x17", "0x18", "23", "24")
OCSF_CLASSES = (2001, 2004)                 # Security Finding, Detection Finding
OCSF_HIGH = 4                               # severity_id 4 High, 5 Critical, 6 Fatal

RULES = (
    Rule("win.explicit", "auth", "medium", "Logon with explicit credentials",
         "a Windows event 4648: a process logged on with credentials given explicitly (runas, a mapped share, a "
         "remote tool)", None),
    Rule("win.privileges", "auth", "low", "Special privileges at logon",
         "a Windows event 4672: an account logged on with administrative privileges", None),
    Rule("win.account", "auth", "high", "Account created", "a Windows event 4720: a user account was created", None),
    Rule("win.group", "auth", "high", "Member added to a security group",
         "a Windows event 4728, 4732 or 4756: a member was added to a global, local or universal security group",
         None),
    Rule("win.rc4", "auth", "high", "Kerberos service ticket with RC4",
         "a Windows event 4769 whose ticket encryption type is RC4 (0x17 or 0x18): the ticket a Kerberoasting tool "
         "asks for", None),
    Rule("win.kerb.asrep", "auth", "high", "Kerberos TGT without pre-authentication (AS-REP)",
         "a Windows event 4768 with PreAuthType 0: TGT issued without Kerberos pre-authentication (AS-REP roasting)",
         None),
    Rule("win.kerb.delegation", "auth", "high", "Kerberos S4U / service ticket delegation",
         "a Windows event 4769 with TransmittedServices populated: Kerberos S4U / delegation ticket request",
         None),
    Rule("win.kerb.ntlmv1", "auth", "high", "NTLMv1 / LM authentication downgrade",
         "a Windows event 4624 authenticated with LM or NTLM V1 (weak legacy authentication downgrade)",
         None),
    Rule("win.task", "exec", "medium", "Scheduled task created", "a Windows event 4698: a scheduled task was created",
         None),
    Rule("win.service", "exec", "medium", "Service installed",
         "a Windows event 7045 or 4697: a service was installed", None),
    Rule("win.webshell", "exec", "high", "Web server started a shell",
         "a process creation (Windows event 4688 or Sysmon event 1) whose parent is a web server or application "
         f"server process ({', '.join(WEB_PROCESSES)}) and whose process is a shell or script host "
         f"({', '.join(SHELLS)})", None),
    Rule("unix.sudo", "exec", "low", "Sudo command requested",
         "a sudo approval record for a command as another user (execution not confirmed by sudo alone)", None),
    Rule("unix.revshell", "exec", "high", "Reverse shell",
         "a command that connects a shell to a network address: /dev/tcp or /dev/udp, nc/ncat/netcat with -e or -c, "
         "an interactive shell redirected to a socket, a named pipe fed to nc, socat with exec:, or pty.spawn", None),
    Rule("unix.tmpexec", "exec", "high", "Program run from a temporary folder",
         "a command or process whose program, or the script an interpreter runs, is in /tmp, /dev/shm or /var/tmp",
         None),
    Rule("ocsf.finding", "alert", "high", "Security finding",
         "an OCSF Security or Detection Finding (class_uid 2001 or 2004) with severity_id 4 (High) or more", None),
)
BY_ID = {r.id: r for r in RULES}
if _ps is not None:
    BY_ID.update(_ps.BY_ID)

KEYWORDS = ("http/", "status", "eventid", "eventcode", "event_id", "4688", "4648", "4672", "4104", "4103",
            "powershell", "pwsh", "scriptblocktext", "frombase64string", "downloadstring",
            "4720", "4728", "4732", "4756", "4768", "4769", "4770", "4698", "7045", "4697", "ntlm v1",
            "sudo", "/dev/tcp", "/dev/udp", "nc ", "ncat", "netcat", "socat", "mkfifo", "pty.spawn", "/tmp/",
            "/dev/shm/", "/var/tmp/", "class_uid", "operation",
            # vault reads (op=read, secret paths), Sysmon process events, HTTP records without a
            # request line or a status word (pipe-separated, proxy result codes, JSON responseCode)
            "op=", "secret", "sysmon", "get ", "post ", "put ", "|get|", "|post|",
            "responsecode", "tcp_", "sc-status", "\"code\"")
_NON_HTTP_KW = (
    "eventid", "eventcode", "event_id", "4688", "4648", "4672", "4104", "4103",
    "powershell", "pwsh", "scriptblocktext", "frombase64string", "downloadstring",
    "4720", "4728", "4732", "4756", "4768", "4769", "4770", "4698", "7045", "4697", "ntlm v1",
    "sudo", "/dev/tcp", "/dev/udp", "nc ", "ncat", "netcat", "socat", "mkfifo", "pty.spawn",
    "/tmp/", "/dev/shm/", "/var/tmp/", "class_uid", "operation", "op=", "secret", "sysmon",
)
_CLF_FAST = re.compile(
    r'\[\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\]\s+'
    r'"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|PROPFIND|CONNECT|TRACE)\s+\S+\s+HTTP/\d(?:\.\d)?"\s+([1-5]\d\d)\s+(\d+|-)(?=\s|$)'
)
_REV = re.compile(r"/dev/(?:tcp|udp)/[\w.:-]+/\d+|\b(?:nc|ncat|netcat)\b[^\n;|&]*\s-[ce]\s"
                  r"|\bmkfifo\b.*\|\s*(?:nc|ncat|netcat)\b|\bsocat\b[^\n]*\bexec:|\bpty\.spawn\(", re.I)
_INTERP = re.compile(r"^(?:\S*/)?(?:sh|bash|dash|zsh|python[\d.]*|perl|ruby|php)$")


def _base(path):
    p = str(path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return p[:-4] if p.endswith(".exe") else p


def _program(cmd):
    """The program a command line runs, or the script its interpreter runs."""
    toks = str(cmd or "").strip().strip("\"'").split()
    if not toks:
        return ""
    if _INTERP.match(toks[0]) and len(toks) > 1 and not toks[1].startswith("-"):
        return toks[1]
    return toks[0]


def _windows(got, ids):
    eid = str(got.get("event_id") or "")
    rid = {"4648": "win.explicit", "4672": "win.privileges", "4720": "win.account", "4728": "win.group",
           "4732": "win.group", "4756": "win.group", "4698": "win.task", "7045": "win.service",
           "4697": "win.service"}.get(eid)
    if rid:
        ids.append(rid)
    if eid == "4769" and str(got.get("ticket_encryption") or "").lower() in RC4:
        ids.append("win.rc4")
    if eid == "4768" and str(got.get("preauth_type") or "").strip() == "0" \
            and str(got.get("status_code") or "0x0").strip().lower() in ("", "0x0", "0"):
        ids.append("win.kerb.asrep")
    ts = str(got.get("transmitted_services") or "").strip()
    if eid == "4769" and ts and ts != "-":
        ids.append("win.kerb.delegation")
    lm = str(got.get("lm_package") or "").strip().lower()
    if eid == "4624" and lm and ("ntlm v1" in lm or lm == "lm"):
        ids.append("win.kerb.ntlmv1")
    if (eid == "4688" or (eid == "1" and "sysmon" in str(got.get("channel") or "").lower())) \
            and _base(got.get("parent_process")) in WEB_PROCESSES and _base(got.get("process")) in SHELLS:
        ids.append("win.webshell")
    if _ps is not None and (got.get("command_line") or got.get("script_block") or _base(got.get("process")) in ("powershell", "pwsh", "powershell_ise")):
        ps_ids, _ = _ps.scan(
            "",
            process=str(got.get("process") or ""),
            parent_process=str(got.get("parent_process") or ""),
            command_line=str(got.get("command_line") or ""),
            script_block=str(got.get("script_block") or ""),
        )
        for pid in ps_ids:
            if pid not in ids:
                ids.append(pid)


def _commands(got):
    return [str(got[k]) for k in ("command", "command_line", "process") if got.get(k)]


def read(raw, *, wrapped=None):
    """{rules, status, bytes, secret} of one raw event: the semantic rules it matches, an HTTP response's status class
    (4 for 4xx ...) and size, and whether it is a read of a secret. Cheap for events no keyword points to."""
    raw = str(raw or "")
    out = _read(raw)
    if wrapped is None:
        wrapped = encoded.record_wrapper(raw)
    if not wrapped:
        return out
    texts = encoded.views(raw, records_only=True)
    next(texts)
    for text in texts:
        got = _read(text)
        out["rules"].extend(r for r in got["rules"] if r not in out["rules"])
        # Do not let decoded text replace metrics already parsed from the original record.
        for field in ("status", "bytes"):
            if out[field] is None:
                out[field] = got[field]
        out["secret"] |= got["secret"]
    return out


def _read(raw):
    out = {"rules": [], "status": None, "bytes": None, "secret": False}
    low = raw.lower()
    if not any(k in low for k in KEYWORDS):
        return out
    if " http/" in low and '"' in raw and "{" not in raw and not any(k in low for k in _NON_HTTP_KW):
        m = _CLF_FAST.search(raw)
        if m:
            st = int(m.group(1))
            out["status"] = st // 100 if 100 <= st < 600 else None
            raw_b = m.group(2)
            if raw_b != "-":
                sb = raw_b.lstrip("0") or "0"
                out["bytes"] = int(sb) if len(sb) <= 19 and int(sb) <= (1 << 63) - 1 else None
            else:
                out["bytes"] = None
            return out
    fam, got = families.read({"_raw": raw})
    got = got or {}
    name = fam.name if fam is not None else None
    ids = out["rules"]
    if name == "windows":
        _windows(got, ids)
    if name == "unix" and got.get("program") == "sudo" and got.get("action") == "command":
        ids.append("unix.sudo")
    cmds = [view for cmd in _commands(got) for view in encoded.views(cmd)] if name in ("unix", "windows") else []
    if any(_REV.search(c) for c in cmds):
        ids.append("unix.revshell")
    if any(_program(c).startswith(TMP_DIRS) for c in cmds):
        ids.append("unix.tmpexec")
    if name == "http":
        try:
            st = int(str(got.get("status") or "")[:3])
            out["status"] = st // 100 if 100 <= st < 600 else None
        except ValueError:
            pass
        try:
            raw_b = got.get("bytes_out")
            if raw_b not in (None, "", "-"):
                sb = str(raw_b).strip().lstrip("0") or "0"
                out["bytes"] = int(sb) if sb.isascii() and sb.isdecimal() and len(sb) <= 19 and int(sb) <= (1 << 63) - 1 else None
            else:
                out["bytes"] = None
        except ValueError:
            pass
    if name == "app":
        if str(got.get("action") or "").lower() == "read" and "secret" in str(
                got.get("url") or got.get("object") or "").lower():
            out["secret"] = True
        if '"class_uid"' in raw:
            try:
                d = json.loads(raw[raw.find("{"):])
            except ValueError:
                d = None
            if isinstance(d, dict) and d.get("class_uid") in OCSF_CLASSES and \
                    isinstance(d.get("severity_id"), int) and d["severity_id"] >= OCSF_HIGH:
                ids.append("ocsf.finding")
    return out


READS_FAMILIES = {
    "http": ("status", "bytes_out"),
    "windows": ("event_id", "command_line", "process", "script_block", "service", "task_name", "target_account"),
    "unix": ("program", "action", "command", "process"),
    "app": ("action", "url", "object"),
}
