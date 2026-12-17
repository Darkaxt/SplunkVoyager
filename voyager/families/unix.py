"""V4: Linux and Unix authentication, scheduled jobs, audit and host-agent logs."""
from __future__ import annotations

import json
import re
from ipaddress import ip_address

from voyager.families.base import Family, unwrap

_EXEC_SYSCALLS = frozenset({"execve", "execveat"})
_LOGIN_SESSION_ACTORS = frozenset({
    # SSH & remote login daemons
    "sshd", "sshd-session", "dropbear", "telnetd", "in.telnetd", "rlogind", "in.rlogind", "rshd", "in.rshd",
    # Local / console / session login programs
    "login", "agetty", "getty", "mingetty", "systemd-logind",
    # Display managers & session workers
    "gdm", "gdm-password", "gdm-session-worker", "gdm3",
    "lightdm", "sddm", "sddm-helper", "xdm", "kdm", "lxdm", "mdm", "slim", "greetd",
})


def process_purpose(program=None, process=None):
    """Shared process/program purpose classifier for Unix.facts() and Linux session indexing.
    Returns 'login', 'sudo', 'cron', or 'other'."""
    prog = str(program or "").strip().lower()
    proc = str(process or "").strip().rsplit("/", 1)[-1].lower()
    if prog in _LOGIN_SESSION_ACTORS or proc in _LOGIN_SESSION_ACTORS:
        return "login"
    if prog in ("sudo", "sudo-i") or proc in ("sudo", "sudoedit"):
        return "sudo"
    if prog in ("cron", "crond") or proc in ("cron", "crond"):
        return "cron"
    return "other"


def is_login_session_actor(program=None, process=None):
    """Positive allowlist of host login contexts (SSH/remote-login daemons, login, display managers).
    Privilege wrappers (su, sudo, runuser, pkexec), schedulers (cron), and unknown/missing actors
    never open or close a host login origin."""
    return process_purpose(program=program, process=process) == "login"


def _audit_syscall_name(raw_sc, arch=None):
    """Normalize an auditd SYSCALL name or resolve numeric x86_64/arm64 syscall numbers via unix_audit."""
    if raw_sc is None:
        return None
    s = str(raw_sc).strip()
    if not s or s == "?":
        return None
    if not s.lstrip("-").isdigit():
        return s.lower()
    arch_hex = str(arch or "").strip().lower().removeprefix("0x")
    from voyager.families import unix_audit
    try:
        resolved = unix_audit._SYSCALLS.get(arch_hex, {}).get(int(s))
    except ValueError:
        resolved = None
    return resolved or s.lower()

_HOST_PROGRAMS = frozenset({"sshd", "sshd-session", "sudo", "su", "cron", "crond", "systemd-logind", "sssd",
                            "sssd_be", "sssd_pam", "sssd_nss", "auditd", "hostd", "nodeagent"})
_HOST_AGENT_PROGRAMS = frozenset({"sssd", "sssd_be", "sssd_pam", "sssd_nss", "hostd", "nodeagent"})
_ACTIONS = {"accepted": "accepted", "authenticated": "accepted", "success": "accepted", "yes": "accepted",
            "failed": "failed", "failure": "failed", "denied": "failed", "no": "failed", "opened": "opened",
            "closed": "closed", "command": "command", "changed": "changed", "updated": "changed"}
_LEVEL = r"(?:TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|SEVERE|FATAL|CRITICAL)"
_APP = re.compile(rf"^(?:[\d-]{{6,10}}T\d\S{{0,40}}\s+)?(?:\[{_LEVEL}\]|{_LEVEL})(?:\s|[:|])", re.I)
_APP_KEYS = frozenset({"level", "severity", "logger", "log.level"})

_USER = r"([^\s():;]+)"
_SSH_AUTH = re.compile(rf"^(Accepted|Failed) \S+ for (?:invalid user )?{_USER} from (\S+) port (\d+)", re.I)
_SSH_SESSION = re.compile(rf"^Starting session: (command|shell|subsystem)(?: '([^'\n]+)'| ([^\n]+?))? for {_USER} from (\S+) port (\d+)")
_SSH_CLOSE_SESS = re.compile(rf"^Close session: user {_USER} from (\S+) port (\d+)")
_SSH_CONN = re.compile(r"^Connection from (\S+) port (\d+) on (\S+) port (\d+)\b")
_SSH_DISCONN = re.compile(rf"^Disconnected from (?:(?:authenticating|invalid) )?user {_USER} (\S+) port (\d+)")
_SSH_RECV_DISCONN = re.compile(r"^Received disconnect from (\S+) port (\d+):")
_SSH_CLOSED = re.compile(rf"^Connection (?:closed|reset) by (?:(?:authenticating|invalid) user )?{_USER} (\S+) port (\d+)")
_SSH_CLOSED_IP = re.compile(r"^Connection (?:closed|reset) by (\S+) port (\d+)\b")
_PAM = re.compile(
    rf"^pam_[\w]+\(([^:\s)]+):[^)]+\): session (opened|closed) for user {_USER}(?:\(uid=(\d+)\))?"
    rf"(?:\s+by\s+(?:{_USER})?(?:\(uid=(\d+)\))?)?"
)
_PAM_FAILURE = re.compile(r"^pam_[\w]+\(([^:\s)]+):[^)]+\): authentication failure\b")
# sudo message grammar (elastic/integrations 3b8ed43, packages/system/data_stream/auth/elasticsearch/ingest_pipeline/message.yml):
#   [sudo[pid]: ] <invoker> : [<error> ; ] [TTY=...] [PWD=...] [USER=...] [GROUP=...] [TSID=...] [COMMAND=...]
_SUDO_PREFIX = re.compile(r"^\s*sudo(?:\[\d+\])?:\s+", re.I)
_SUDO_HEAD = re.compile(r"^\s*([^\s:;()]+)\s*:\s*(.+)$")
_SUDO_COL = re.compile(r"^(TTY|PWD|CWD|USER|GROUP|TSID|ENV|CHROOT|ROLE|TYPE)=(.*)$")
_SUDO_CMD = re.compile(r"(?:^|;)\s*COMMAND=([^\n]+)$")
_BARE_PROG = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.-]*)(?:\[(\d+)\])?:\s+")
_CRON = re.compile(r"^\(([^)\s]+)\) CMD \(([^\n]*)\)$")
_LOGIND = re.compile(r"^New session \S+ of user ([^\s]+)\.$", re.I)
_USER_PID = re.compile(rf"^User {_USER} is on pid \d+\b", re.I)
_AUDIT = re.compile(r"^(?:node=(\S+) )?type=([A-Z][A-Z0-9_]+) +msg=audit\((\d+(?:\.\d+)?):\d+\):\s*")
_KV = re.compile(r'''(?<!\S)([A-Za-z_][\w-]*)=(?:"([^"\n]*)"|'([^'\n]*)'|([^\s]+))''')
_PLAIN_USER = re.compile(rf"\b(?:Authenticated|Accepted|Failed) user {_USER}", re.I)
_FROM = re.compile(r"\bfrom (\S+)(?: port (\d+))?", re.I)
# One JSON object per audit event, records as keys (SYSCALL, EXECVE, CWD, PATH[], PROCTITLE, USER_LOGIN ...), with
# names resolved in upper-case keys (AUID, UID); ID may appear in any key position (bounded structural check).
_AUDIT_JSON_ID = re.compile(r"^(\d+(?:\.\d+)?):\d+$")
_AUDIT_JSON_MAX = 65536
_AUDIT_PARTS = frozenset({"EXECVE", "CWD", "PATH", "PROCTITLE", "SOCKADDR", "ID"})
_UNSET = frozenset({"unset", "-1", "4294967295", ""})
_HOST_ACTION = re.compile(r"\b(authenticated|accepted|failed|denied|opened|closed|changed|updated)\b", re.I)


def _pairs(s):
    for key, double, single, bare in _KV.findall(s):
        yield key.lower(), double or single or bare


_HEX = re.compile(r"(?:[0-9A-Fa-f]{2})+")


def _unhex(value):
    """auditd writes a value with spaces or odd bytes as unquoted hex, NUL between arguments."""
    if not value or not _HEX.fullmatch(value):
        return value
    text = bytes.fromhex(value).replace(b"\0", b" ").decode("utf-8", "replace").strip()
    return text or None


def _address(value):
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _audit_json_obj(raw):
    """Bounded structural check for a coalesced auditd JSON object regardless of key order."""
    if not raw or len(raw) > _AUDIT_JSON_MAX or '"ID"' not in raw:
        return None, None
    s = raw.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None, None
    try:
        ev = json.loads(s, strict=False)
    except ValueError:
        return None, None
    if not isinstance(ev, dict):
        return None, None
    id_val = ev.get("ID")
    if not isinstance(id_val, str):
        return None, None
    m = _AUDIT_JSON_ID.fullmatch(id_val)
    return (ev, m[1]) if m else (None, None)


def _parse_sudo(raw, program="", explicit_prog=""):
    """Parse a sudo command or sudo error line (elastic/integrations 3b8ed43 system/auth message.yml)."""
    ep = explicit_prog.lower()
    if ep and ep != "sudo":
        return None
    if pm := _SUDO_PREFIX.match(raw):
        raw = raw[pm.end():]
        program = program or "sudo"
    m = _SUDO_HEAD.match(raw)
    if not m:
        return None
    invoker, rest = m.group(1), m.group(2)
    cm = _SUDO_CMD.search(rest)
    if cm:
        cmd = cm.group(1).strip() or None
        before = rest[:cm.start()].strip()
    else:
        cmd = None
        before = rest.strip()
    cols, errors = {}, []
    for seg in before.split(";"):
        seg = seg.strip()
        if not seg:
            continue
        km = _SUDO_COL.match(seg)
        if km:
            cols.setdefault(km.group(1), km.group(2).strip())
        else:
            errors.append(seg)
    if cmd is None:
        if not errors or not cols or (program.lower() != "sudo" and len(cols) < 2):
            return None
    elif not cols and program.lower() != "sudo" and ep != "sudo":
        # A bare payload without a sudo header needs at least one sudo column (TTY/PWD/USER/TSID/...).
        return None
    out = {"program": "sudo", "user": invoker, "action": "failed" if errors else "command"}
    if cmd:
        out["command"] = cmd
    for src_key, dst_key in (("USER", "target_account"), ("TTY", "tty"), ("TSID", "session")):
        if cols.get(src_key):
            out[dst_key] = cols[src_key]
    if cols.get("PWD") or cols.get("CWD"):
        out["cwd"] = cols.get("PWD") or cols.get("CWD")
    return out


class Unix(Family):
    name = "unix"
    signature = (
        '\\b(?:sshd|sshd-session|sudo|su|cron|CRON|crond|systemd-logind|sssd\\w*|auditd|hostd|nodeagent)\\[\\d+\\]:',
        '\\b(?:sshd|sudo|su|cron|crond|systemd-logind|sssd\\w*|auditd|hostd|nodeagent):\\s',
        '\\b(?:sshd|sudo|cron|crond|systemd-logind|sssd\\w*|auditd|hostd|nodeagent)\\s+\\d+\\s+-\\s',
        '\\bpam_\\w+\\([^)]+\\):',
        '\\b(?:Connection from|Disconnected from (?:(?:authenticating|invalid) )?user|Received disconnect from|Connection (?:closed|reset) by)\\s+\\S+\\s+port\\s+\\d+',
        '\\b(?:Starting|Close) session:\\s',
        '\\btype=[A-Z][A-Z0-9_]+ +msg=audit\\(',
        '[\\"\']ID[\\"\']\\s*:\\s*[\\"\']\\d+(?:\\.\\d+)?:\\d+[\\"\']',
    )
    version = 5
    fields = ("time", "host", "program", "pid", "user", "src_ip", "src_port", "action", "command", "process",
              "audit_type", "syscall", "uid", "actor", "target_account", "tty", "session", "cwd")
    identity_fields = ("user", "src_ip", "host")
    identity_field_event_types = {
        "src_ip": frozenset({"accepted", "failed", "opened", "closed",
                             "USER_LOGIN", "USER_AUTH", "USER_START", "USER_END"}),
    }
    aliases = {
        "time": ["time", "timestamp", "@timestamp"],
        "host": ["host", "hostname", "syslog.host"],
        "program": ["program", "syslog.program"],
        "pid": ["pid"],
        "user": ["username", "user.name"],
        "src_ip": ["src_ip", "source.ip"],
        "src_port": ["src_port", "source.port"],
        "action": ["action", "event.action"],
        "command": ["command_line", "process.command_line"],
        "process": ["process.name", "process.executable"],
    }
    envelope_fields = {"time": "time", "host": "host", "program": "program", "pid": "pid"}
    text_labels = frozenset({"sshd", "PAM", "sudo", "cron", "logind", "host agent", "auditd"})

    def parse(self, raw, fmt, pairs):
        payload, _, payload_pairs, head = unwrap(raw, fmt, pairs)
        if _APP.match(payload) or any(k.lower() in _APP_KEYS for k, _ in payload_pairs):
            return {}, {}, []
        explicit_prog = (head.get("program") or "").lower() if head else ""
        self._explicit_prog = explicit_prog
        try:
            f, src, unmapped = super().parse(raw, fmt, pairs)
        finally:
            self._explicit_prog = ""
        if head and head.get("program") and src.get("program", "").startswith("text:"):
            f["program"], src["program"] = head["program"], "text: envelope"
        program = f.get("program", "").lower()
        if program in _HOST_AGENT_PROGRAMS and "audit_type" not in f:
            # Plain account and address readings apply only to host-agent daemons, never sudo/sshd/cron.
            for k, v in self._host_fields(payload):
                if v and k not in f:
                    f[k], src[k] = v, "text: host agent"
        if "src_ip" in f:
            address = _address(f["src_ip"])
            if address:
                f["src_ip"] = address
            else:
                del f["src_ip"], src["src_ip"]
        if sudo := _parse_sudo(payload, program, explicit_prog):
            # sudo's USER= names the account the command runs as; the record's user is who ran sudo (spec R3)
            f["user"], src["user"] = sudo["user"], "text: sudo"
            f["action"], src["action"] = sudo["action"], "text: sudo"
            for k, v in sudo.items():
                if k not in f:
                    f[k], src[k] = v, "text: sudo"
        if "action" in f:
            action = _ACTIONS.get(f["action"].lower())
            if action:
                f["action"] = action
            else:
                del f["action"], src["action"]
        return f, src, unmapped

    @staticmethod
    def _host_fields(raw):
        if "=" in raw:
            for k, v in _pairs(raw):
                if k in ("user", "ruser", "acct") and v not in ("", "-", "?", "none", "null"):
                    yield "user", v
                elif k in ("rhost", "addr") and v:
                    yield "src_ip", v
        if m := _PLAIN_USER.search(raw):
            yield "user", m[1]
        if m := _FROM.search(raw):
            yield "src_ip", m[1]
            yield "src_port", m[2]
        if m := _HOST_ACTION.search(raw):
            yield "action", m[1]

    def text_fields(self, raw, fmt):
        ev, when = _audit_json_obj(raw)
        if ev is not None:
            yield from self._audit_json(ev, when)
            return
        if fmt == "json":
            return
        if fmt not in ("text", "syslog", "kv"):
            return
        if m := _AUDIT.match(raw):
            yield from self._audit(raw, m)
            return
        explicit = getattr(self, "_explicit_prog", "")
        bare_prog, bare_pid = None, None
        if not explicit and (bm := _BARE_PROG.match(raw)) and bm[1].lower() in _HOST_PROGRAMS:
            bare_prog, bare_pid = bm[1], bm[2]
            raw = raw[bm.end():]
        ep = explicit or (bare_prog or "").lower()
        is_ssh = ep in ("", "sshd", "sshd-session")
        is_pam = ep == "" or ep in _HOST_PROGRAMS
        if is_ssh and (m := _SSH_AUTH.match(raw)):
            label, program = "sshd", "sshd"
            values = zip(("action", "user", "src_ip", "src_port"), m.groups())
        elif is_ssh and (m := _SSH_SESSION.match(raw)):
            label, program = "sshd", "sshd"
            kind, qcmd, ucmd, user, ip, port = m.groups()
            values = zip(("action", "command", "user", "src_ip", "src_port"),
                         ("command" if kind == "command" else "opened", qcmd or ucmd, user, ip, port))
        elif is_ssh and (m := _SSH_CLOSE_SESS.match(raw)):
            label, program = "sshd", "sshd"
            values = [("action", "closed"), *zip(("user", "src_ip", "src_port"), m.groups())]
        elif is_ssh and (m := _SSH_CONN.match(raw)):
            label, program = "sshd", "sshd"
            values = [("action", "opened"), ("src_ip", m[1]), ("src_port", m[2])]
        elif is_ssh and (m := _SSH_DISCONN.match(raw)):
            label, program = "sshd", "sshd"
            values = [("action", "closed"), *zip(("user", "src_ip", "src_port"), m.groups())]
        elif is_ssh and (m := _SSH_RECV_DISCONN.match(raw)):
            label, program = "sshd", "sshd"
            values = [("action", "closed"), ("src_ip", m[1]), ("src_port", m[2])]
        elif is_ssh and (m := _SSH_CLOSED.match(raw)):
            label, program = "sshd", "sshd"
            values = [("action", "closed"), *zip(("user", "src_ip", "src_port"), m.groups())]
        elif is_ssh and (m := _SSH_CLOSED_IP.match(raw)):
            label, program = "sshd", "sshd"
            values = [("action", "closed"), ("src_ip", m[1]), ("src_port", m[2])]
        elif is_pam and (m := _PAM.match(raw)):
            label, program = "PAM", m[1]
            values = zip(("action", "user", "uid", "actor"), m.groups()[1:5])
        elif is_pam and (m := _PAM_FAILURE.match(raw)):
            label, program, values = "PAM", m[1], [("action", "failed")]
        elif ep in ("", "sudo") and (sudo := _parse_sudo(raw, bare_prog or "", ep)):
            label, program = "sudo", "sudo"
            values = [(k, v) for k, v in sudo.items() if k != "program"]
        elif ep in ("", "cron", "crond") and (m := _CRON.match(raw)):
            label, program = "cron", "cron"
            values = [("action", "command"), ("user", m[1]), ("command", m[2])]
        elif ep in ("", "systemd-logind") and (m := _LOGIND.match(raw)):
            label, program, values = "logind", "systemd-logind", [("action", "opened"), ("user", m[1])]
        elif (is_ssh or ep in _HOST_AGENT_PROGRAMS) and (m := _USER_PID.match(raw)):
            label, program, values = "host agent", "sshd", [("user", m[1])]
        else:
            return
        # Supply a program for distinctive bare payloads, but preserve an explicit header.
        if bare_prog or program:
            yield label, "program", bare_prog or program
        if bare_pid:
            yield label, "pid", bare_pid
        for k, v in values:
            if v:
                yield label, k, v

    @staticmethod
    def _audit_json(ev, when):
        kinds = [k for k, v in ev.items() if isinstance(v, dict) and k not in _AUDIT_PARTS and k.isupper()]
        if not kinds:
            return
        kind = "SYSCALL" if "SYSCALL" in kinds else kinds[0]
        rec = ev[kind]
        execve, title = ev.get("EXECVE"), ev.get("PROCTITLE")
        # Prefer EXECVE.ARGV (complete command with all arguments) over PROCTITLE.ARGV (kernel-truncated at ~128 bytes)
        argv = (execve.get("ARGV") if isinstance(execve, dict) and execve.get("ARGV") else None) or (
            title.get("ARGV") if isinstance(title, dict) and title.get("ARGV") else None)
        command = " ".join(str(a) for a in argv) if isinstance(argv, list) else rec.get("cmd")
        has_execve = isinstance(execve, dict) and bool(execve)
        syscall = _audit_syscall_name(rec.get("SYSCALL") or rec.get("syscall"), rec.get("arch"))
        if has_execve and (not syscall or syscall.isdigit()):
            syscall = "execve"
        user = next((str(rec[k]) for k in ("AUID", "UID", "acct") if str(rec.get(k, "")) not in _UNSET), None)
        uid = rec.get("uid", rec.get("auid"))
        for k, v in (("audit_type", kind), ("syscall", syscall), ("time", when), ("pid", rec.get("pid")),
                     ("uid", None if uid is None else str(uid)), ("user", user),
                     ("process", rec.get("exe") or rec.get("comm")), ("command", command),
                     ("src_ip", rec.get("addr")), ("action", rec.get("success") or rec.get("res"))):
            if v is not None and str(v) not in ("", "?"):
                yield "auditd", k, str(v)

    @staticmethod
    def _audit(raw, match):
        host, audit_type, when = match.groups()
        pairs, names, bare = {}, {}, set()      # raw fields; names ENRICHED resolves (AUID="jdoe"); unquoted keys

        def take(s):
            for key, double, single, value in _KV.findall(s):
                if key.isupper() and len(key) > 1:
                    names.setdefault(key, double or single or value)
                else:
                    k = key.lower()
                    pairs.setdefault(k, double or single or value)
                    if value and pairs[k] == value:
                        bare.add(k)
        take(raw[match.end():])
        if "msg" in pairs:
            take(pairs["msg"])
        user = next((v for v in (names.get("AUID"), pairs.get("acct"), names.get("UID")) if v not in _UNSET and v),
                    None)
        command = _unhex(pairs["cmd"]) if "cmd" in bare else pairs.get("cmd")
        if audit_type == "EXECVE":
            argv = [pairs[f"a{i}"] for i in range(int(pairs.get("argc", "0") or 0)) if f"a{i}" in pairs]
            command = " ".join(argv) or None
        elif audit_type == "PROCTITLE" and "proctitle" in pairs:
            command = _unhex(pairs["proctitle"]) if "proctitle" in bare else pairs["proctitle"]
        syscall = (_audit_syscall_name(names.get("SYSCALL") or pairs.get("syscall"), pairs.get("arch"))
                   if audit_type == "SYSCALL" else None)
        for k, v in (("host", host), ("audit_type", audit_type), ("syscall", syscall), ("time", when),
                     ("pid", pairs.get("pid")), ("uid", pairs.get("uid") or pairs.get("auid")), ("user", user),
                     ("process", pairs.get("exe") or pairs.get("comm")), ("command", command),
                     ("src_ip", pairs.get("addr")), ("action", pairs.get("res") or pairs.get("success"))):
            if v and v != "?":
                yield "auditd", k, v

    def recognised(self, f):
        return bool(f.get("audit_type") or (f.get("program", "").lower() in _HOST_PROGRAMS
                    and any(k in f for k in ("user", "src_ip", "action", "command"))))

    def event_type(self, f):
        return f.get("audit_type") or f.get("action")

    def facts(self, f):
        user, ip, host = f.get("user"), f.get("src_ip"), f.get("host")
        if not user:
            return []
        out = []
        at = f.get("audit_type")
        act = f.get("action")
        purpose = process_purpose(f.get("program"), f.get("process"))
        is_auth = (at in ("USER_LOGIN", "USER_AUTH", "USER_START")) if at else True
        if is_auth and is_login_session_actor(f.get("program"), f.get("process")) and act in ("accepted", "opened"):
            if host:
                out.append(("account", user, "logged-on-to", "host", host.lower()))
            if ip:
                out.append(("ip", ip, "logged-on-as", "account", user))
        if f.get("command") and host:
            if at == "SYSCALL":
                sc = str(f.get("syscall") or "").lower()
                if act == "accepted" and sc in _EXEC_SYSCALLS:
                    out.append(("account", user, "ran-command-on", "host", host.lower()))
            elif at == "USER_CMD":
                if act == "accepted" and purpose == "sudo":
                    out.append(("account", user, "requested-sudo-on", "host", host.lower()))
            elif not at and act == "command":
                rel = "requested-sudo-on" if purpose == "sudo" else "ran-command-on"
                out.append(("account", user, rel, "host", host.lower()))
        return out
