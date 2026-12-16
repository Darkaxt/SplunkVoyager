"""Module 4, Linux & Unix Execution (docs/modules/linux.md): a typed module (4i) over the Linux auditd and
Unix execution, privilege-change and session records the pull already reads (the unix family).

Answers four analyst questions: what ran on which host, under which login vs effective identities, where the
session came from (only on explicit session linkage, never by time or PID alone), and whether the operation
succeeded. Keeps SSH logins, sudo requests, observed process launches, file PATH touches, and socket connect
attempts distinct.

Semantics are adapted from the pinned upstreams:
- elastic/go-libaudit 7bf7b5b (reassembler.go, aucoalesce/coalesce.go, auparse/{hex,sockaddr,zaudit_syscalls}.go)
  via voyager/families/unix_audit.py;
- ocsf/ocsf-schema 8f2d17b (events/system/{process_activity,file_activity}.json);
- elastic/integrations 3b8ed43 (packages/auditd, packages/system/data_stream/auth).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import posixpath
import re
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict, defaultdict

from voyager import common
from voyager.analyzers.base import Analyzer, record_text
from voyager.analyzers.incident import evidence as ev_mask
from voyager.families import unix_audit
from voyager.families.envelope import envelope

# Audit record kinds assembled via unix_audit.AuditAssembler vs standalone session-origin audit records
_AUDIT_GROUP_TYPES = frozenset({"SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE", "SOCKADDR", "EOE"})
_AUDIT_SESSION_TYPES = frozenset({"USER_LOGIN", "USER_START", "USER_END"})
_AUDIT_TYPES = _AUDIT_GROUP_TYPES | _AUDIT_SESSION_TYPES
_EXEC_SYSCALLS = frozenset({"execve", "execveat"})
_PRIV_SYSCALLS = frozenset({"setuid", "setreuid", "setresuid"})
_FILE_SYSCALLS = frozenset({
    "openat", "open", "creat", "rename", "renameat", "renameat2",
    "unlink", "unlinkat", "symlink", "symlinkat", "link", "linkat", "chmod", "fchmodat",
})
_WRITE_NAMETYPES = frozenset({"CREATE", "DELETE"})

# Record-shape prefilter (#49): structured Unix/audit syntax only (never bare words in prose).
_SYSLOG_SEP = r"(?:(?:\[\d+\])?:\s+|\s+(?:\d+|-)\s+\S+\s+(?:-|\[[^\]]*\])\s+)"
_SHAPE_PARTS = (
    r"(?:^|[\s>])(?:node=\S+\s+)?type=[A-Z][A-Z0-9_]+\s+msg=audit\(",
    r'"ID"\s*:\s*"\d+(?:\.\d+)?:\d+"',
    rf"(?:\bsudo{_SYSLOG_SEP}|\A\s*)[^\s:;()]+\s*:(?:[^;\n]*;)*\s*(?:COMMAND|USER|TSID)=",
    r"\bpam_\w+\((?:su|sudo|sudo-i|sshd|login):[^)]+\):",
    rf"(?:\b(?:cron|crond){_SYSLOG_SEP}|\A)\([^)\s]+\)\s+CMD\s*\(",
    rf"(?:\b(?:sshd|sshd-session){_SYSLOG_SEP}|\A)(?:(?:Accepted|Failed)\s+\S+\s+for\s+|(?:Starting|Close)\s+session:\s)",
    rf"(?:\bsystemd-logind{_SYSLOG_SEP}|\A)New session\s+\S+\s+of user\s",
    r'"(?:syslog\.)?program"\s*:\s*"(?:sshd|sshd-session|sudo|su|cron|crond|auditd|systemd-logind)"',
)
SHAPE = "(?i)" + "|".join(f"(?:{p})" for p in _SHAPE_PARTS)
OWN = SHAPE

_AUDIT_JSON = re.compile(r'^\{\s*"ID"\s*:\s*"(\d+(?:\.\d+)?):(\d+)"')
_SUDO_LINE = re.compile(r"^\s*([^\s:;]+)\s*:(.*)\bCOMMAND=([^\n]+)$")
_SUDO_KV = re.compile(r"\b(TTY|PWD|USER|TSID|GROUP)=([^;\n]+)")
_PAM_BY = re.compile(r"\bby\s+([^\s(]+)(?:\(uid=(\d+)\))?", re.I)
_PAM_USER = re.compile(r"for\s+user\s+([^\s(]+)(?:\(uid=(\d+)\))?", re.I)
_SECRET_FLAGS = frozenset({
    "--password", "--passwd", "--pass", "--pwd", "--secret", "--token",
    "--api-key", "--apikey", "--auth-token", "--client-secret", "--access-key", "-p",
})
_SECRET_FLAG_RE = re.compile(
    r"""(?i)((?:^|\s)(?:--(?:password|passwd|pass|pwd|secret|token|api-?key|auth-?token|client-?secret|access-?key)|-p)\s+)"""
    r"""(?:"[^"]*"|'[^']*'|\S+)"""
)
_UNSET = frozenset({"", "-", "?", "(null)", "(none)", "unset", "-1", "4294967295"})
_CLOSED_CAP = 4096


def _address(v):
    """Validate and normalize an IPv4/IPv6 address; invalid values return None and never enter claims."""
    s = str(v or "").strip()
    if not s or s.lower() in _UNSET:
        return None
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        return None


def _clean(v):
    s = str(v or "").strip()
    return None if s.lower() in _UNSET else s


def _int_id(v):
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    if not re.fullmatch(r"\d{1,10}", s):
        return None
    n = int(s)
    return n if 0 <= n < 0xFFFFFFFF else None


def _signed_int(v):
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    return int(s) if re.fullmatch(r"-?\d{1,19}", s) else None


def _record_key(r):
    """Origin-scoped record identity (leaves frozen base.record_key untouched): plain and decoded copies
    of one record from the same origin share one key; two hosts or texts stay distinct."""
    text = f"{r['idx']}\x1f{r['st']}\x1f{r['host']}\x1f{record_text(r)}"
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def _mask_command_str(text):
    """Mask space-separated secret flags plus all credentials handled by the shared incident masker."""
    if not text:
        return ""
    masked = _SECRET_FLAG_RE.sub(r"\1****", str(text))
    return ev_mask.mask(masked)


def _mask_argv(args):
    """Mask secret flag values arg-by-arg (handling multi-word secret arguments) before joining."""
    if not args:
        return None
    out = []
    i = 0
    while i < len(args):
        arg = str(args[i]).replace("\0", " ")
        if arg.lower() in _SECRET_FLAGS and i + 1 < len(args):
            out.append(arg)
            out.append("****")
            i += 2
        else:
            out.append(arg)
            i += 1
    return _mask_command_str(" ".join(out))


def _resolve_path(path, cwd):
    """Normalize an absolute path, or resolve a relative path ONLY against a trusted absolute cwd."""
    if not path:
        return None
    p = str(path)
    if p.startswith("/"):
        return posixpath.normpath(p)
    if cwd and str(cwd).startswith("/"):
        return posixpath.normpath(posixpath.join(str(cwd), p))
    return None


def _persistence_category(abs_path):
    """Classify a resolved absolute persistence path into its Linux persistence category, or None."""
    if not abs_path or not abs_path.startswith("/"):
        return None
    p = posixpath.normpath(abs_path)
    if p == "/etc/crontab" or p.startswith(("/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/",
                                           "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/")):
        return "cron"
    if p.startswith(("/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/")) or (
            "/.config/systemd/user/" in p):
        return "systemd unit"
    if p.endswith(("/.ssh/authorized_keys", "/.ssh/authorized_keys2")):
        return "authorized_keys"
    if p in ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc") or p.startswith("/etc/profile.d/") or (
            posixpath.basename(p) in (".profile", ".bash_profile", ".bashrc", ".bash_login", ".zshrc", ".zprofile")):
        return "shell profile"
    return None


def _actor_label(actor):
    """Human-readable login vs effective identity, never inventing a username from a bare UID."""
    login = actor.get("login_user")
    auid, uid, euid = actor.get("auid"), actor.get("uid"), actor.get("euid")
    who = login or (f"uid {uid}" if uid is not None else f"auid {auid}" if auid is not None
                    else f"euid {euid}" if euid is not None else "unknown user")
    parts = []
    if login and auid is not None:
        parts.append(f"login {login} (auid {auid})")
    elif login:
        parts.append(f"login {login}")
    elif auid is not None:
        parts.append(f"auid {auid}")
    if uid is not None:
        parts.append(f"uid {uid}")
    if euid is not None:
        parts.append(f"euid {euid}")
    return who, ", ".join(parts) if parts else "identity not logged"


def _effective_differs(actor):
    auid, euid = actor.get("auid"), actor.get("euid")
    if auid is not None and euid is not None and auid != euid:
        return True
    uid = actor.get("uid")
    return uid is not None and euid is not None and uid != euid


def _and(items):
    items = list(items)
    if not items:
        return ""
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _extract_execve_args(group):
    """Extract ordered EXECVE/PROCTITLE args from an AuditGroup using unix_audit's own helpers."""
    execve_pairs, title_pairs = {}, {}
    for kind, content in group.records:
        if kind == "EXECVE":
            p, conflict = unix_audit._pairs(content)
            if not conflict and not execve_pairs:
                execve_pairs = p
        elif kind == "PROCTITLE":
            p, conflict = unix_audit._pairs(content)
            if not conflict and not title_pairs:
                title_pairs = p
    return unix_audit._argv(execve_pairs, title_pairs)


def _parse_coalesced_json(text):
    """Parse one coalesced auditd JSON object into the same normalized shape as unix_audit.coalesce()."""
    m = _AUDIT_JSON.match(text)
    if not m:
        return None
    when, serial_s = m.groups()
    try:
        obj = json.loads(text, strict=False)
    except ValueError:
        return None
    if not isinstance(obj, dict) or not isinstance(obj.get("SYSCALL"), dict):
        return None
    sc = obj["SYSCALL"]
    action = _clean(sc.get("syscall"))
    if action and action.isascii() and action.isdecimal():
        action = unix_audit._SYSCALLS.get(_clean(sc.get("arch")), {}).get(_signed_int(action))
    elif action is None:
        action = "execve" if isinstance(obj.get("EXECVE"), dict) else None
    execve = obj.get("EXECVE") if isinstance(obj.get("EXECVE"), dict) else {}
    title = obj.get("PROCTITLE") if isinstance(obj.get("PROCTITLE"), dict) else {}
    argv = execve.get("ARGV") if isinstance(execve.get("ARGV"), list) and execve.get("ARGV") else (
        title.get("ARGV") if isinstance(title.get("ARGV"), list) and title.get("ARGV") else None
    )
    command = _mask_argv(argv) if argv else (_mask_command_str(sc.get("cmd")) if _clean(sc.get("cmd")) else None)
    cwd_obj = obj.get("CWD") if isinstance(obj.get("CWD"), dict) else {}
    paths = []
    raw_paths = obj.get("PATH")
    if isinstance(raw_paths, list):
        for p in raw_paths:
            if isinstance(p, dict) and _clean(p.get("name")):
                paths.append([str(p["name"]), _clean(p.get("nametype"))])
    elif isinstance(raw_paths, dict) and _clean(raw_paths.get("name")):
        paths.append([str(raw_paths["name"]), _clean(raw_paths.get("nametype"))])
    sock = obj.get("SOCKADDR") if isinstance(obj.get("SOCKADDR"), dict) else {}
    dest = None
    if action == "connect":
        saddr = _clean(sock.get("saddr"))
        if saddr:
            dest = unix_audit._address({"saddr": (saddr, True)})
        elif _address(sock.get("addr")) and _int_id(sock.get("port")) is not None:
            dest = (_address(sock.get("addr")), _int_id(sock.get("port")))
    suc = str(sc.get("success") or "").strip().lower()
    outcome = {"yes": "success", "no": "failure"}.get(suc)
    return {
        "when": when,
        "serial": int(serial_s),
        "node": _clean(obj.get("node") or sc.get("node")),
        "reason": "json",
        "truncated": False,
        "incomplete": False,
        "actor": {
            "login_user": _clean(sc.get("AUID")),
            "auid": _int_id(sc.get("auid")),
            "uid": _int_id(sc.get("uid")),
            "euid": _int_id(sc.get("euid")),
        },
        "process": {
            "pid": _int_id(sc.get("pid")),
            "ppid": _int_id(sc.get("ppid")),
            "exe": _clean(sc.get("exe") or sc.get("comm")),
            "cwd": _clean(cwd_obj.get("cwd")),
        },
        "command": command,
        "session": {"id": _int_id(sc.get("ses")), "tty": _clean(sc.get("tty"))},
        "action": action,
        "outcome": outcome,
        "exit": _signed_int(sc.get("exit")),
        "paths": paths,
        "destination": list(dest) if dest else None,
    }


def _parse_audit_session_line(text):
    """Parse an auditd USER_LOGIN / USER_START / USER_END record for explicit audit session-origin linkage."""
    payload, _ = envelope(text)
    m = unix_audit._HEADER.match(payload)
    if not m:
        return None
    node, kind, when, serial = m.groups()
    if kind not in _AUDIT_SESSION_TYPES:
        return None
    pairs, _ = unix_audit._pairs(payload[m.end():])
    inner = {}
    if "msg" in pairs and pairs["msg"][0]:
        inner, _ = unix_audit._pairs(pairs["msg"][0])
    merged = {**inner, **pairs}
    ses = unix_audit._id(merged, "ses")
    auid = unix_audit._id(merged, "auid")
    user = unix_audit._value(merged, "AUID") or unix_audit._value(inner, "acct") or unix_audit._value(merged, "acct")
    raw_addr = unix_audit._value(inner, "addr") or unix_audit._value(merged, "addr")
    addr = _address(raw_addr)
    res_raw = (unix_audit._value(inner, "res") or unix_audit._value(merged, "res") or "").lower()
    outcome = {"success": "success", "failed": "failure", "fail": "failure"}.get(res_raw)
    term = unix_audit._value(inner, "terminal") or unix_audit._value(merged, "terminal")
    return {
        "kind": kind,
        "node": node,
        "when": when,
        "serial": int(serial),
        "t": float(when),
        "ses": ses,
        "auid": auid,
        "user": user,
        "src_ip": addr,
        "raw_addr": raw_addr,
        "terminal": term,
        "outcome": outcome,
    }


class Linux(Analyzer):
    name = "linux"
    title = "Linux & Unix Execution"
    description = "processes run, identities, session origins, privilege changes, and persistence touches on Linux and Unix hosts"
    listed = False
    consumes = {"unix": None}
    keeps = ("audit_group", "exec_cmd", "priv_change", "session_auth")
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without the host, identity, syscall, command, or valid address the module needs"

    def __init__(self):
        self._asm = None
        self._clock = 0.0
        self._ev_meta = {}
        self._closed_eoe = OrderedDict()

    def begin(self, con, run):
        self._asm = unix_audit.AuditAssembler(timeout=60.0, max_pending=256)
        self._clock = 0.0
        self._ev_meta = {}
        self._closed_eoe = OrderedDict()

    def close(self, con, run):
        self._asm = None
        self._ev_meta = {}
        self._closed_eoe = OrderedDict()

    @staticmethod
    def _typed(r):
        f = r["fields"]
        at = f.get("audit_type")
        if at:
            if at in _AUDIT_TYPES or _AUDIT_JSON.match(record_text(r)):
                return "audit"
            return None
        prog = str(f.get("program") or "").lower()
        act = str(f.get("action") or "").lower()
        if prog == "sudo" and act in ("command", "opened", "closed", "failed"):
            return "sudo"
        if prog == "su" and act in ("opened", "closed", "failed"):
            return "su"
        if prog in ("cron", "crond") and act == "command":
            return "cron"
        if prog in ("sshd", "sshd-session") and act in ("accepted", "failed", "command", "opened", "closed"):
            return "sshd"
        if prog == "systemd-logind" and act == "opened":
            return "logind"
        return None

    def wants(self, r):
        return super().wants(r) and self._typed(r) is not None

    def observe(self, con, run, r):
        if self._asm is None:
            self.begin(con, run)
        if r["t"] is not None:
            t_ev = float(r["t"])
            if t_ev > self._clock:
                self._clock = t_ev
        kind = self._typed(r)
        if kind == "audit":
            return self._observe_audit(con, run, r)
        if kind == "sudo":
            return self._observe_sudo(con, run, r)
        if kind == "su":
            return self._observe_su(con, run, r)
        if kind == "cron":
            return self._observe_cron(con, run, r)
        if kind in ("sshd", "logind"):
            return self._observe_session(con, run, r, kind)
        return False

    def commit(self, con, run):
        if self._asm is not None:
            for g in self._asm.finish():
                self._emit_audit_group(con, run, g)
        self._asm = unix_audit.AuditAssembler(timeout=60.0, max_pending=256)
        self._ev_meta = {}
        self._closed_eoe = OrderedDict()

    def _record_lacking(self, con, run):
        con.execute(
            "INSERT INTO an_cov VALUES (?,?,?,'','lacking',1) "
            "ON CONFLICT (analyzer, run, family, event_type, view) DO UPDATE SET n = n + 1",
            (self.name, run, ""),
        )

    def _observe_audit(self, con, run, r):
        text = record_text(r)
        if _AUDIT_JSON.match(text):
            parsed = _parse_coalesced_json(text)
            if parsed is None:
                return "lacking"
            host = parsed["node"] or r["host"] or ""
            t_ev = float(parsed["when"]) if parsed.get("when") else r["t"]
            if t_ev is None:
                return "lacking"
            body = {
                "key": [f"{r['idx']}\x1f{r['st']}\x1f{r['host']}", parsed["node"], parsed["when"], parsed["serial"]],
                "host": host, "t": t_ev, "reason": "json", "truncated": False, "incomplete": False,
                "actor": parsed["actor"], "process": parsed["process"], "command": parsed["command"],
                "session": parsed["session"], "action": parsed["action"], "outcome": parsed["outcome"],
                "exit": parsed["exit"], "paths": parsed["paths"], "destination": parsed["destination"],
                "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
                "parts": [[r["eid"].hex(), r["ref"].hex()]],
            }
            pr = (parsed["actor"].get("login_user") or "").lower() or None
            ses = parsed["session"].get("id")
            keys = {"principal": pr, "session": self.scoped(con, "audit_ses", f"{host.lower()}:{ses}") if ses is not None else None}
            self.keep(con, run, r, "audit_group", body, keys)
            return True

        at = r["fields"].get("audit_type")
        if at in _AUDIT_SESSION_TYPES:
            sess = _parse_audit_session_line(text)
            if sess is None:
                return "lacking"
            # USER_LOGIN with a non-empty unparseable addr is lacking; never keep invalid IPs
            if sess["raw_addr"] and sess["src_ip"] is None:
                return "lacking"
            host = sess["node"] or r["fields"].get("host") or r["host"] or ""
            body = {
                "source_kind": "audit_session", "audit_type": sess["kind"], "host": host, "t": sess["t"],
                "user": sess["user"], "auid": sess["auid"], "audit_ses": sess["ses"],
                "src_ip": sess["src_ip"], "terminal": sess["terminal"], "outcome": sess["outcome"],
                "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
            }
            pr = (sess["user"] or "").lower() or None
            keys = {"principal": pr,
                    "session": self.scoped(con, "audit_ses", f"{host.lower()}:{sess['ses']}") if sess["ses"] is not None else None}
            self.keep(con, run, r, "session_auth", body, keys)
            return True

        if at not in _AUDIT_GROUP_TYPES:
            return False

        stream = f"{run}\x1f{r['idx']}\x1f{r['st']}\x1f{r['host']}"
        payload, _ = envelope(text)
        hm = unix_audit._HEADER.match(payload)
        if hm is None:
            return "lacking"
        node, kind, when, serial = hm.groups()
        gkey = (stream, node, when, int(serial))
        content = payload[hm.end():]
        # Guard against duplicate late parts arriving after EOE already closed this exact audit key
        if gkey in self._closed_eoe:
            if kind == "EOE" or (kind, content) in self._closed_eoe[gkey]:
                return True
            # Genuinely new late part after EOE: record incompleteness without emitting a second finding
            self._record_lacking(con, run)
            return True

        ev_id = f"{r['eid'].hex()}:{r['ref'].hex()}"
        self._ev_meta[ev_id] = r
        ready = self._asm.add(text, source=stream, evidence=ev_id, now=self._clock)
        for g in ready:
            self._emit_audit_group(con, run, g)
            if g.reason == "eoe":
                self._closed_eoe[g.key] = set(g.records.keys())
                while len(self._closed_eoe) > _CLOSED_CAP:
                    self._closed_eoe.popitem(last=False)
        return True

    def _emit_audit_group(self, con, run, group):
        if not group.records:
            return
        obs = unix_audit.coalesce(group, mask_command=_mask_command_str)
        args = _extract_execve_args(group)
        if args and (obs["process"]["exe"] or obs["action"]):
            obs["command"] = _mask_argv(args)
        ev_ids = list(group.records.values())
        lead_r = self._ev_meta.get(ev_ids[0])
        if lead_r is None:
            return
        part_refs = []
        seen_pr = set()
        for eid_str in ev_ids:
            pr = self._ev_meta.get(eid_str)
            if pr is not None:
                pair = (pr["eid"].hex(), pr["ref"].hex())
                if pair not in seen_pr:
                    seen_pr.add(pair)
                    part_refs.append(list(pair))
        node = group.key[1]
        # Native audit node ALWAYS wins over reporting/relay host
        host = node or lead_r["host"] or ""
        try:
            t_ev = float(group.key[2])
        except ValueError:
            t_ev = lead_r["t"]
        if obs["incomplete"] or obs["truncated"]:
            self._record_lacking(con, run)
        # Drop any non-IP destination (defensive)
        dest = obs["destination"]
        if dest is not None:
            dip = _address(dest[0])
            dest = [dip, int(dest[1])] if dip else None
        body = {
            "key": [f"{lead_r['idx']}\x1f{lead_r['st']}\x1f{lead_r['host']}", node, group.key[2], group.key[3]],
            "host": host, "t": t_ev, "reason": obs["reason"], "truncated": obs["truncated"],
            "incomplete": obs["incomplete"], "actor": obs["actor"], "process": obs["process"],
            "command": obs["command"], "session": obs["session"], "action": obs["action"],
            "outcome": obs["outcome"], "exit": obs["exit"],
            "paths": [list(p) for p in obs["paths"]], "destination": dest,
            "idx": lead_r["idx"], "st": lead_r["st"],
            "rec": hashlib.sha1(
                f"{lead_r['idx']}\x1f{lead_r['st']}\x1f{host}\x1f{group.key[2]}\x1f{group.key[3]}".encode("utf-8", "replace")
            ).hexdigest()[:16],
            "parts": part_refs,
        }
        pr_user = (obs["actor"].get("login_user") or "").lower() or None
        ses = obs["session"].get("id")
        keys = {"principal": pr_user,
                "session": self.scoped(con, "audit_ses", f"{host.lower()}:{ses}") if ses is not None else None}
        self.keep(con, run, lead_r, "audit_group", body, keys)

    def _observe_sudo(self, con, run, r):
        f = r["fields"]
        text = record_text(r)
        payload, head = envelope(text)
        host = f.get("host") or (head or {}).get("host") or r["host"] or ""
        t_ev = common.to_epoch(f.get("time")) if f.get("time") else None
        t_ev = r["t"] if t_ev is None else t_ev
        if t_ev is None:
            return "lacking"
        act = str(f.get("action") or "").lower()
        if act == "command" or (act == "failed" and not payload.lower().startswith("pam_")):
            invoker = _clean(f.get("user"))
            cmd_raw = _clean(f.get("command"))
            if not invoker or (act == "command" and not cmd_raw):
                return "lacking"
            meta = {}
            sm = _SUDO_LINE.match(payload)
            if sm:
                for k, v in _SUDO_KV.findall(sm.group(2)):
                    meta[k.upper()] = v.strip()
            body = {
                "kind": "sudo", "host": host, "t": t_ev, "actor": invoker,
                "target_user": _clean(f.get("target_account") or meta.get("USER")),
                "tty": _clean(f.get("tty") or meta.get("TTY")),
                "cwd": _clean(f.get("cwd") or meta.get("PWD")),
                "tsid": _clean(f.get("session") or meta.get("TSID")),
                "command": _mask_command_str(cmd_raw) if cmd_raw else None,
                "outcome": "failed" if act == "failed" else "requested",
                "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
            }
            self.keep(con, run, r, "priv_change", body, {"principal": invoker.lower()})
            return True
        # PAM sudo session opened/closed/failed
        return self._observe_pam_priv(con, run, r, "sudo", payload, host, t_ev)

    def _observe_su(self, con, run, r):
        f = r["fields"]
        text = record_text(r)
        payload, head = envelope(text)
        host = f.get("host") or (head or {}).get("host") or r["host"] or ""
        t_ev = common.to_epoch(f.get("time")) if f.get("time") else None
        t_ev = r["t"] if t_ev is None else t_ev
        if t_ev is None:
            return "lacking"
        return self._observe_pam_priv(con, run, r, "su", payload, host, t_ev)

    def _observe_pam_priv(self, con, run, r, prog, payload, host, t_ev):
        f = r["fields"]
        act = str(f.get("action") or "").lower()
        target = _clean(f.get("user"))
        target_uid = _int_id(f.get("uid"))
        um = _PAM_USER.search(payload)
        if um:
            target = target or _clean(um.group(1))
            if target_uid is None and um.group(2) is not None:
                target_uid = _int_id(um.group(2))
        bm = _PAM_BY.search(payload)
        actor = _clean(f.get("actor")) or (_clean(bm.group(1)) if bm else None)
        actor_uid = _int_id(bm.group(2)) if bm and bm.group(2) is not None else None
        if act != "failed" and not target:
            return "lacking"
        body = {
            "kind": prog, "host": host, "t": t_ev, "actor": actor, "actor_uid": actor_uid,
            "target_user": target, "target_uid": target_uid, "outcome": act,
            "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
        }
        pr = (actor or target or "").lower() or None
        self.keep(con, run, r, "priv_change", body, {"principal": pr})
        return True

    def _observe_cron(self, con, run, r):
        f = r["fields"]
        _, head = envelope(record_text(r))
        host = f.get("host") or (head or {}).get("host") or r["host"] or ""
        t_ev = common.to_epoch(f.get("time")) if f.get("time") else None
        t_ev = r["t"] if t_ev is None else t_ev
        user = _clean(f.get("user"))
        cmd = _clean(f.get("command"))
        if t_ev is None or not user or not cmd:
            return "lacking"
        body = {
            "kind": "cron", "host": host, "t": t_ev, "user": user,
            "command": _mask_command_str(cmd), "src_ip": None,
            "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
        }
        self.keep(con, run, r, "exec_cmd", body, {"principal": user.lower()})
        return True

    def _observe_session(self, con, run, r, kind):
        f = r["fields"]
        _, head = envelope(record_text(r))
        host = f.get("host") or (head or {}).get("host") or r["host"] or ""
        t_ev = common.to_epoch(f.get("time")) if f.get("time") else None
        t_ev = r["t"] if t_ev is None else t_ev
        if t_ev is None:
            return "lacking"
        act = str(f.get("action") or "").lower()
        user = _clean(f.get("user"))
        src_ip = _address(f.get("src_ip"))
        if kind == "sshd" and act == "command":
            cmd = _clean(f.get("command"))
            if not user or not cmd:
                return "lacking"
            body = {
                "kind": "sshd_command", "host": host, "t": t_ev, "user": user,
                "command": _mask_command_str(cmd), "src_ip": src_ip,
                "src_port": _int_id(f.get("src_port")),
                "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
            }
            self.keep(con, run, r, "exec_cmd", body, {"principal": user.lower()})
            return True
        if kind == "sshd" and f.get("src_ip") and src_ip is None:
            return "lacking"
        body = {
            "source_kind": kind, "host": host, "t": t_ev, "user": user, "action": act,
            "src_ip": src_ip, "src_port": _int_id(f.get("src_port")), "audit_ses": None,
            "outcome": "success" if act in ("accepted", "opened") else ("failure" if act == "failed" else act),
            "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
        }
        self.keep(con, run, r, "session_auth", body, {"principal": user.lower() if user else None})
        return True

    # ------------------------------------------------------------------ findings
    def _dedup_observations(self, entities_dir):
        """Deduplicate plain and decoded copies of each kept observation while preserving distinct occurrences
        and collecting every copy's proof refs."""
        audit_by_key = {}
        other_by_key = {}
        for o in self.observations(entities_dir):
            b = o["body"]
            if o["kind"] == "audit_group":
                # Stable audit key: (idx, st, host, audit_when, serial) -> one finding regardless of encoding copies
                gk = (b["idx"], b["st"], (b.get("host") or "").lower(), str(b["key"][2]), int(b["key"][3]))
                refs = {(e, rf) for e, rf in (b.get("parts") or ())}
                refs.add((o["eid"].hex(), o["ref"].hex() if o["ref"] else ""))
                cur = audit_by_key.get(gk)
                if cur is None:
                    audit_by_key[gk] = {"o": o, "refs": refs}
                else:
                    cur["refs"].update(refs)
                    # Prefer a complete EOE/JSON copy over an incomplete duplicate copy of the same audit key
                    if cur["o"]["body"].get("incomplete") and not b.get("incomplete"):
                        cur["o"] = o
            else:
                ok = (o["kind"], b["idx"], b["st"], b["rec"], b.get("t", o["t"]))
                g = other_by_key.setdefault(ok, {"o": o, "events": Counter(), "refs": set()})
                g["events"][o["eid"]] += 1
                g["refs"].add((o["eid"].hex(), o["ref"].hex() if o["ref"] else ""))

        audits = [dict(g["o"], refs=tuple(sorted(g["refs"]))) for g in audit_by_key.values()]
        others = []
        for g in other_by_key.values():
            base_o = dict(g["o"], refs=tuple(sorted(g["refs"])))
            others += [dict(base_o, occ=k) for k in range(max(g["events"].values()))]
        audits.sort(key=lambda o: (o["body"]["t"], o["body"]["host"], o["body"]["key"][3], o["body"]["rec"]))
        others.sort(key=lambda o: (o["body"]["t"], o["kind"], o["body"]["rec"], o["occ"]))
        return audits, others

    @staticmethod
    def _build_session_index(others):
        """Index explicit audit USER_LOGIN/USER_START sessions by (host_lower, audit_ses) sorted by time.
        Never indexes sshd logins without an explicit audit session ID (no linking by PID/time alone)."""
        by_hs = defaultdict(list)
        for o in others:
            if o["kind"] != "session_auth":
                continue
            b = o["body"]
            if b.get("source_kind") != "audit_session":
                continue
            if b.get("audit_ses") is None or not b.get("src_ip") or b.get("outcome") != "success":
                continue
            by_hs[((b.get("host") or "").lower(), int(b["audit_ses"]))].append(o)
        index = {}
        for k, rows in by_hs.items():
            rows.sort(key=lambda o: (o["body"]["t"], o["body"]["rec"]))
            index[k] = (rows, [o["body"]["t"] for o in rows])
        return index

    @staticmethod
    def _lookup_session_origin(sess_ix, host, ses_id, t_ev):
        """Return (ip, relation, obs) for an explicit audit session match on the same trusted host:
        relation is 'before' when login_t < t_ev (strictly earlier), 'same' when login_t == t_ev, else None."""
        if ses_id is None or not host:
            return None
        entry = sess_ix.get((host.lower(), int(ses_id)))
        if not entry:
            return None
        rows, times = entry
        lo = bisect_left(times, t_ev)
        if lo > 0:
            best = rows[lo - 1]
            return best["body"]["src_ip"], "before", best
        hi = bisect_right(times, t_ev)
        if hi > lo:
            same_ips = sorted({rows[i]["body"]["src_ip"] for i in range(lo, hi)})
            if len(same_ips) == 1:
                return same_ips[0], "same", rows[lo]
        return None

    def findings(self, entities_dir):
        audits, others = self._dedup_observations(entities_dir)
        sess_ix = self._build_session_index(others)
        out = []
        for o in audits:
            out.extend(self._audit_findings(o, sess_ix))
        exec_groups = defaultdict(list)
        priv_groups = defaultdict(list)
        for o in others:
            b = o["body"]
            if o["kind"] == "exec_cmd":
                gk = (b["idx"], b["st"], (b.get("host") or "").lower(), b["kind"],
                      (b.get("user") or "").lower(), b.get("src_ip") or "")
                exec_groups[gk].append(o)
            elif o["kind"] == "priv_change":
                gk = (b["idx"], b["st"], (b.get("host") or "").lower(), b["kind"],
                      (b.get("actor") or "").lower(), (b.get("target_user") or "").lower(),
                      b.get("outcome") or "")
                priv_groups[gk].append(o)
        for grp in exec_groups.values():
            out.append(self._exec_cmd_finding(grp))
        for grp in priv_groups.values():
            f = self._priv_finding(grp)
            if f is not None:
                out.append(f)
        out.sort(key=lambda f: (f["t0"], f["rule"], f["title"]))
        return out

    @staticmethod
    def _proof_group(what, idx, st, t0, t1, refs, count=None):
        recs = [{"eid": e, "ref": rf} for e, rf in refs if rf]
        return {
            "what": what,
            "source": f"{idx} · {st}" if idx and st else (st or idx),
            "count": count if count is not None else max(1, len(recs)),
            "t0": t0,
            "t1": t1,
            "records": recs,
        }

    def _audit_findings(self, o, sess_ix):
        b = o["body"]
        action = b.get("action")
        host = b.get("host") or "unknown host"
        t = b["t"]
        actor = b.get("actor") or {}
        proc = b.get("process") or {}
        sess = b.get("session") or {}
        who, id_desc = _actor_label(actor)
        accounts = [actor["login_user"]] if actor.get("login_user") else []
        hosts = [host] if b.get("host") else []
        addresses = []
        proof = [self._proof_group("Linux audit records", b["idx"], b["st"], t, t, o["refs"])]

        sess_bits = []
        if sess.get("id") is not None:
            sess_bits.append(f"ses {sess['id']}")
        if sess.get("tty"):
            sess_bits.append(f"tty {sess['tty']}")
        origin = self._lookup_session_origin(sess_ix, b.get("host"), sess.get("id"), t)
        if origin is not None:
            o_ip, o_rel, o_obs = origin
            addresses.append(o_ip)
            if o_rel == "before":
                sess_bits.append(f"session origin {o_ip}")
            else:
                sess_bits.append(f"session login from {o_ip} at the same instant")
            proof.append(self._proof_group(
                "audit session login records", o_obs["body"]["idx"], o_obs["body"]["st"],
                o_obs["body"]["t"], o_obs["body"]["t"], o_obs["refs"],
            ))
        sess_txt = "; ".join(sess_bits)

        outcome = b.get("outcome")
        out_txt = ("succeeded" if outcome == "success" else "failed" if outcome == "failure" else "outcome not logged")
        if b.get("exit") is not None:
            out_txt += f" (exit {b['exit']})"
        inc_txt = f"; incomplete audit group (closed by {b['reason']})" if b.get("incomplete") or b.get("truncated") else ""

        def common_bits():
            bits = []
            if proc.get("exe"):
                bits.append(f"exe {proc['exe']}")
            if proc.get("pid") is not None:
                pid_s = f"pid {proc['pid']}"
                if proc.get("ppid") is not None:
                    pid_s += f" (ppid {proc['ppid']})"
                bits.append(pid_s)
            if proc.get("cwd"):
                bits.append(f"cwd {proc['cwd']}")
            bits.append(id_desc)
            if sess_txt:
                bits.append(sess_txt)
            bits.append(out_txt)
            return bits

        results = []

        # 1) Process execution (execve / execveat)
        if action in _EXEC_SYSCALLS:
            exe = proc.get("exe") or "process"
            as_eff = (f" as euid {actor['euid']}"
                      if _effective_differs(actor) and actor.get("euid") is not None else "")
            verb = "failed to run" if outcome == "failure" else "ran"
            title = f"{who} {verb} {exe}{as_eff} on {host}"
            bits = ([f"command: {b['command']}"] if b.get("command") else []) + common_bits()
            sev = "medium" if (_effective_differs(actor) or actor.get("euid") == 0) else "low"
            results.append({
                "rule": "linux.exec", "severity": sev, "title": title,
                "t0": t, "t1": t, "count": 1, "accounts": accounts, "hosts": hosts,
                "addresses": list(dict.fromkeys(addresses)),
                "criterion": "observed Linux auditd process execution (SYSCALL execve/execveat with identity and outcome)",
                "detail": "; ".join(bits) + inc_txt, "idx": b["idx"], "st": b["st"], "proof": proof,
            })

        # 2) Explicit privilege change syscall (setuid / setreuid / setresuid)
        if action in _PRIV_SYSCALLS:
            title = f"{who} called {action} on {host}"
            bits = [f"syscall {action}"] + common_bits()
            sev = "medium" if outcome == "success" else "low"
            results.append({
                "rule": "linux.privilege", "severity": sev, "title": title,
                "t0": t, "t1": t, "count": 1, "accounts": accounts, "hosts": hosts,
                "addresses": list(dict.fromkeys(addresses)),
                "criterion": "explicit Linux auditd set-ID privilege syscall (not inferred from differing UIDs alone)",
                "detail": "; ".join(bits) + inc_txt, "idx": b["idx"], "st": b["st"], "proof": proof,
            })

        # 3) Persistence path touch (file-modifying syscall + PATH nametype CREATE/DELETE, NEVER NORMAL)
        if action in _FILE_SYSCALLS and b.get("paths"):
            touched = []
            for raw_p, nametype in b["paths"]:
                if nametype not in _WRITE_NAMETYPES:
                    continue
                resolved = _resolve_path(raw_p, proc.get("cwd"))
                cat = _persistence_category(resolved)
                if cat is not None:
                    touched.append((cat, resolved, nametype))
            if touched:
                cats = list(dict.fromkeys(c for c, _, _ in touched))
                verb = "failed to touch" if outcome == "failure" else "touched"
                if len(touched) == 1:
                    title = f"{who} {verb} {touched[0][0]} persistence path {touched[0][1]} on {host}"
                else:
                    title = f"{who} {verb} persistence paths ({', '.join(cats)}) on {host}"
                p_list = ", ".join(f"{c}: {p} ({nt})" for c, p, nt in touched)
                nts = {nt for _, _, nt in touched}
                file_label = ("file created (content not seen)" if nts == {"CREATE"}
                              else "file deleted (content not seen)" if nts == {"DELETE"}
                              else "file created/deleted (content not seen)")
                bits = [f"syscall {action}", f"paths: {p_list}"] + common_bits() + [file_label]
                sev = "high" if outcome == "success" and not b.get("incomplete") else "medium"
                results.append({
                    "rule": "linux.persistence", "severity": sev, "title": title,
                    "t0": t, "t1": t, "count": 1, "accounts": accounts, "hosts": hosts,
                    "addresses": list(dict.fromkeys(addresses)),
                    "criterion": "Linux auditd file-modifying syscall with PATH CREATE/DELETE on a persistence path",
                    "detail": "; ".join(bits) + inc_txt, "idx": b["idx"], "st": b["st"], "proof": proof,
                })

        # 4) Outbound socket connect attempt (connect syscall + valid SOCKADDR; never called traffic)
        if action == "connect" and b.get("destination"):
            dip, dport = b["destination"]
            all_addrs = list(dict.fromkeys(addresses + [dip]))
            verb = "failed outbound socket connect" if outcome == "failure" else "attempted outbound socket connect"
            title = f"{who} {verb} to {dip}:{dport} from {host}"
            bits = [f"destination {dip}:{dport}"] + common_bits() + [
                "connect attempt only (no traffic seen)"
            ]
            results.append({
                "rule": "linux.socket_attempt", "severity": "low", "title": title,
                "t0": t, "t1": t, "count": 1, "accounts": accounts, "hosts": hosts,
                "addresses": all_addrs,
                "criterion": "Linux auditd connect syscall with SOCKADDR destination (connect attempt, not traffic)",
                "detail": "; ".join(bits) + inc_txt, "idx": b["idx"], "st": b["st"], "proof": proof,
            })

        return results

    @staticmethod
    def _cmd_summary(cmds):
        uniq = list(dict.fromkeys(c for c in cmds if c))
        if not uniq:
            return None
        if len(uniq) == 1:
            return f"command: {uniq[0]}"
        shown = ", ".join(uniq[:3])
        extra = f" and {len(uniq) - 3} more" if len(uniq) > 3 else ""
        return f"commands: {shown}{extra}"

    def _exec_cmd_finding(self, grp):
        o = grp[0]
        b = o["body"]
        host = b.get("host") or "unknown host"
        t0 = min(x["body"]["t"] for x in grp)
        t1 = max(x["body"]["t"] for x in grp)
        refs = tuple(sorted({ref for x in grp for ref in x["refs"]}))
        cnt = len(grp)
        user = b["user"]
        hosts = [host] if b.get("host") else []
        addrs = [b["src_ip"]] if b.get("src_ip") else []
        proof = [self._proof_group(f"Unix {b['kind']} records", b["idx"], b["st"], t0, t1, refs, count=cnt)]
        cmd_s = self._cmd_summary([x["body"].get("command") for x in grp])
        if b["kind"] == "sshd_command":
            src = f" from {b['src_ip']}" if b.get("src_ip") else ""
            title = f"{user} ran SSH command on {host}{src}"
            bits = ([cmd_s] if cmd_s else []) + [f"user {user}"]
            if b.get("src_ip"):
                p_s = f":{b['src_port']}" if b.get("src_port") is not None else ""
                bits.append(f"session origin {b['src_ip']}{p_s} (direct sshd session record)")
            return {
                "rule": "linux.exec", "severity": "medium", "title": title,
                "t0": t0, "t1": t1, "count": cnt, "accounts": [user], "hosts": hosts, "addresses": addrs,
                "criterion": "SSH daemon logged direct forced command execution with session source",
                "detail": "; ".join(bits), "idx": b["idx"], "st": b["st"], "proof": proof,
            }
        # cron scheduled command
        title = f"Cron ran command for {user} on {host}"
        detail = f"{cmd_s}; user {user}; cron started it (exit not logged)"
        return {
            "rule": "linux.exec", "severity": "low", "title": title,
            "t0": t0, "t1": t1, "count": cnt, "accounts": [user], "hosts": hosts, "addresses": [],
            "criterion": "cron logged scheduled command dispatch for an account",
            "detail": detail, "idx": b["idx"], "st": b["st"], "proof": proof,
        }

    def _priv_finding(self, grp):
        o = grp[0]
        b = o["body"]
        host = b.get("host") or "unknown host"
        t0 = min(x["body"]["t"] for x in grp)
        t1 = max(x["body"]["t"] for x in grp)
        refs = tuple(sorted({ref for x in grp for ref in x["refs"]}))
        cnt = len(grp)
        hosts = [host] if b.get("host") else []
        proof = [self._proof_group(f"Unix {b['kind']} records", b["idx"], b["st"], t0, t1, refs, count=cnt)]
        if b["kind"] == "sudo" and b.get("outcome") in ("requested", "failed") and (
                b.get("outcome") == "requested" or b.get("actor")):
            actor = b["actor"]
            tgt = b.get("target_user")
            failed = b.get("outcome") == "failed"
            verb = "failed sudo" if failed else "requested sudo"
            title = f"{actor} {verb} as {tgt} on {host}" if tgt else f"{actor} {verb} on {host}"
            bits = []
            cmd_s = self._cmd_summary([x["body"].get("command") for x in grp])
            if cmd_s:
                bits.append(cmd_s)
            bits.append(f"invoker {actor}")
            if tgt:
                bits.append(f"target user {tgt}")
            ttys = list(dict.fromkeys(x["body"].get("tty") for x in grp if x["body"].get("tty")))
            cwds = list(dict.fromkeys(x["body"].get("cwd") for x in grp if x["body"].get("cwd")))
            tsids = list(dict.fromkeys(x["body"].get("tsid") for x in grp if x["body"].get("tsid")))
            if ttys:
                bits.append(f"tty {', '.join(ttys[:3])}")
            if cwds:
                bits.append(f"cwd {', '.join(cwds[:3])}")
            if tsids:
                bits.append(f"tsid {', '.join(tsids[:3])}")
            bits.append("sudo denied (command did not run)" if failed
                        else "sudo allowed (command run not confirmed)")
            accts = list(dict.fromkeys([x for x in (actor, tgt) if x]))
            return {
                "rule": "linux.privilege", "severity": "medium", "title": title,
                "t0": t0, "t1": t1, "count": cnt, "accounts": accts, "hosts": hosts, "addresses": [],
                "criterion": ("sudo logged a failed privileged command attempt" if failed
                              else "sudo logged a privileged command request (distinct from command exit)"),
                "detail": "; ".join(bits), "idx": b["idx"], "st": b["st"], "proof": proof,
            }
        # PAM su / sudo session opened or auth failure (skip routine closed)
        act = b.get("outcome")
        if act == "closed":
            return None
        prog = b["kind"]
        actor, tgt = b.get("actor"), b.get("target_user")
        accts = list(dict.fromkeys([x for x in (actor, tgt) if x]))
        if act == "failed":
            title = f"{prog} authentication failed on {host}"
            bits = [f"{prog} PAM authentication failure"]
            if actor:
                bits.append(f"actor {actor}")
            if tgt:
                bits.append(f"target {tgt}")
            sev = "medium"
        else:
            if actor and tgt:
                title = f"{actor} switched to {tgt} via {prog} on {host}"
            elif tgt:
                title = f"{prog} session opened for {tgt} on {host}"
            else:
                return None
            bits = [f"{prog} PAM session opened"]
            if tgt:
                bits.append(f"target {tgt}" + (f" (uid {b['target_uid']})" if b.get("target_uid") is not None else ""))
            if actor:
                bits.append(f"by {actor}" + (f" (uid {b['actor_uid']})" if b.get("actor_uid") is not None else ""))
            sev = "medium" if (tgt == "root" or b.get("target_uid") == 0) else "low"
        return {
            "rule": "linux.privilege", "severity": sev, "title": title,
            "t0": t0, "t1": t1, "count": cnt, "accounts": accts, "hosts": hosts, "addresses": [],
            "criterion": f"PAM logged a {prog} privilege session event",
            "detail": "; ".join(bits), "idx": b["idx"], "st": b["st"], "proof": proof,
        }

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Linux()
