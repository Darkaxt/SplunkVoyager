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

from voyager import common, pivot_graph
from voyager.analyzers.base import Analyzer, record_text
from voyager.analyzers.incident import evidence as ev_mask
from voyager.families import unix as unix_fam, unix_audit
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
    rf"(?:\bsudo{_SYSLOG_SEP}[^\s:;()]+\s*:(?:[^;\n]*;)*\s*(?:COMMAND|USER|TSID)=|\A\s*[^\s:;()]+\s*:(?:[^;\n]*;)*\s*(?:TTY|PWD|CWD|USER|GROUP|TSID)=[^;\n]*;(?:[^;\n]*;)*\s*(?:COMMAND|USER|TSID)=)",
    r"\bpam_\w+\((?:su|sudo|sudo-i|sshd|login):[^)]+\):",
    rf"(?:\b(?:cron|crond){_SYSLOG_SEP}|\A)\([^)\s]+\)\s+CMD\s*\(",
    rf"(?:\b(?:sshd|sshd-session){_SYSLOG_SEP}|\A)(?:(?:Accepted|Failed)\s+\S+\s+for\s+|(?:Starting|Close)\s+session:\s)",
    rf"(?:\bsystemd-logind{_SYSLOG_SEP}|\A)New session\s+\S+\s+of user\s",
    r'"(?:syslog\.)?program"\s*:\s*"(?:sshd|sshd-session|sudo|su|cron|crond|auditd|systemd-logind)"',
)
SHAPE = "(?i)" + "|".join(f"(?:{p})" for p in _SHAPE_PARTS)
OWN = SHAPE

_AUDIT_JSON_ID = re.compile(r"^(\d+(?:\.\d+)?):(\d+)$")
_AUDIT_JSON_MAX = 65536
_SUDO_LINE = re.compile(r"^\s*(?:sudo(?:\[\d+\])?:\s+)?([^\s:;()]+)\s*:(.*)\bCOMMAND=([^\n]+)$", re.I)
_SUDO_KV = re.compile(r"\b(TTY|PWD|USER|TSID|GROUP)=([^;\n]+)")
_PAM_BY = re.compile(r"\bby\s+([^\s(]+)(?:\(uid=(\d+)\))?", re.I)
_PAM_USER = re.compile(r"for\s+user\s+([^\s(]+)(?:\(uid=(\d+)\))?", re.I)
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


def _part_fp(kind, content):
    """Compact 16-char fingerprint of one audit part (keeps no raw log text)."""
    return hashlib.sha1(f"{kind}\x1f{content}".encode("utf-8", "replace")).hexdigest()[:16]


def _mask_command_str(text):
    """Mask command strings using ONLY the shared incident/pivot_graph masking policy."""
    if not text:
        return ""
    return ev_mask.mask(str(text))


def _mask_argv(args):
    """Mask an argument vector preserving arg boundaries via the shared pivot_graph flag/user policy + ev_mask.mask."""
    if not args:
        return None
    masked = pivot_graph.mask_secret_argv(args, "****")
    return ev_mask.mask(" ".join(ev_mask.mask(a) for a in masked))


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


def _is_audit_json(text):
    """Fast bounded check for a coalesced auditd JSON object regardless of key order."""
    if not text or len(text) > _AUDIT_JSON_MAX or '"ID"' not in text:
        return False
    s = text.strip()
    return s.startswith("{") and s.endswith("}")


def _parse_coalesced_json(text):
    """Parse one coalesced auditd JSON object (any key order) into the normalized shape of unix_audit.coalesce()."""
    if not _is_audit_json(text):
        return None
    try:
        obj = json.loads(text.strip(), strict=False)
    except ValueError:
        return None
    if not isinstance(obj, dict) or not isinstance(obj.get("SYSCALL"), dict):
        return None
    id_val = obj.get("ID")
    if not isinstance(id_val, str):
        return None
    m = _AUDIT_JSON_ID.fullmatch(id_val)
    if not m:
        return None
    when, serial_s = m.groups()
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
    proc = (unix_audit._value(inner, "exe") or unix_audit._value(merged, "exe")
            or unix_audit._value(inner, "comm") or unix_audit._value(merged, "comm"))
    return {
        "kind": kind,
        "node": node,
        "when": when,
        "serial": int(serial),
        "t": float(when),
        "ses": ses,
        "auid": auid,
        "user": user,
        "process": proc,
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
        self._pending_meta = {}
        self._pending_refs = {}
        self._closed_eoe = OrderedDict()
        self._closed_extra_refs = defaultdict(set)

    def begin(self, con, run):
        self._asm = unix_audit.AuditAssembler(timeout=60.0, max_pending=256)
        self._clock = 0.0
        self._pending_meta = {}
        self._pending_refs = {}
        self._closed_eoe = OrderedDict()
        self._closed_extra_refs = defaultdict(set)

    def close(self, con, run):
        self._asm = None
        self._pending_meta = {}
        self._pending_refs = {}
        self._closed_eoe = OrderedDict()
        self._closed_extra_refs = defaultdict(set)

    @staticmethod
    def _typed(r):
        f = r["fields"]
        at = f.get("audit_type")
        if at:
            if at in _AUDIT_TYPES or _is_audit_json(record_text(r)):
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

    def _flush_closed_ref(self, con, gkey):
        extra = self._closed_extra_refs.pop(gkey, None)
        entry = self._closed_eoe.get(gkey)
        if not extra or not entry:
            return
        row = con.execute("SELECT body FROM an_obs WHERE rowid = ?", (entry["rowid"],)).fetchone()
        if not row:
            return
        body = json.loads(row[0])
        merged = sorted({(e, rf) for e, rf in (body.get("parts") or ())} | extra)
        body["parts"] = [list(p) for p in merged]
        con.execute("UPDATE an_obs SET body = ? WHERE rowid = ?",
                    (json.dumps(body, sort_keys=True, default=str), entry["rowid"]))

    def commit(self, con, run):
        if self._asm is not None:
            for g in self._asm.finish():
                self._emit_audit_group(con, run, g)
        for gkey in list(self._closed_extra_refs):
            self._flush_closed_ref(con, gkey)
        self._asm = unix_audit.AuditAssembler(timeout=60.0, max_pending=256)
        self._pending_meta = {}
        self._pending_refs = {}
        self._closed_eoe = OrderedDict()
        self._closed_extra_refs = defaultdict(set)

    def _record_lacking(self, con, run):
        con.execute(
            "INSERT INTO an_cov VALUES (?,?,?,'','lacking',1) "
            "ON CONFLICT (analyzer, run, family, event_type, view) DO UPDATE SET n = n + 1",
            (self.name, run, ""),
        )

    def _observe_audit(self, con, run, r):
        text = record_text(r)
        if _is_audit_json(text):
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
            # Record lacking if a login-session non-USER_END record has a non-IP hostname addr, but still keep the
            # observation (with src_ip=None) so new logins invalidate prior origins without inventing an IP.
            if (sess["kind"] != "USER_END" and sess["raw_addr"] and sess["src_ip"] is None
                    and unix_fam.is_login_session_actor(process=sess["process"])):
                self._record_lacking(con, run)
            host = sess["node"] or r["fields"].get("host") or r["host"] or ""
            body = {
                "source_kind": "audit_session", "audit_type": sess["kind"], "host": host, "t": sess["t"],
                "user": sess["user"], "auid": sess["auid"], "audit_ses": sess["ses"],
                "process": sess["process"], "src_ip": sess["src_ip"], "terminal": sess["terminal"],
                "outcome": sess["outcome"], "idx": r["idx"], "st": r["st"], "rec": _record_key(r),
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
        ref_pair = (r["eid"].hex(), r["ref"].hex())
        # Guard against duplicate late parts arriving after EOE already closed this exact audit key
        if gkey in self._closed_eoe:
            if kind == "EOE":
                return True
            if _part_fp(kind, content) in self._closed_eoe[gkey]["fps"]:
                self._closed_extra_refs[gkey].add(ref_pair)
                return True
            # Genuinely new late part after EOE: record incompleteness without emitting a second finding
            self._record_lacking(con, run)
            return True

        if kind != "EOE":
            self._pending_meta.setdefault(gkey, {
                "eid": r["eid"], "ref": r["ref"], "t": r["t"],
                "idx": r["idx"], "st": r["st"], "host": r["host"], "view": r["view"],
            })
            self._pending_refs.setdefault(gkey, set()).add(ref_pair)
        ev_id = f"{ref_pair[0]}:{ref_pair[1]}"
        ready = self._asm.add(text, source=stream, evidence=ev_id, now=self._clock)
        for g in ready:
            row_id = self._emit_audit_group(con, run, g)
            if g.reason == "eoe" and row_id is not None:
                self._closed_eoe[g.key] = {
                    "fps": frozenset(_part_fp(k, c) for k, c in g.records.keys()),
                    "rowid": row_id,
                }
                while len(self._closed_eoe) > _CLOSED_CAP:
                    old_key = next(iter(self._closed_eoe))
                    self._flush_closed_ref(con, old_key)
                    self._closed_eoe.pop(old_key, None)
        return True

    def _emit_audit_group(self, con, run, group):
        lead_r = self._pending_meta.pop(group.key, None)
        merged_refs = self._pending_refs.pop(group.key, set())
        if not group.records or lead_r is None:
            return None
        obs = unix_audit.coalesce(group, mask_argv=_mask_argv)
        for eid_str in group.records.values():
            if ":" in eid_str:
                e_hex, r_hex = eid_str.split(":", 1)
                merged_refs.add((e_hex, r_hex))
        part_refs = [list(pair) for pair in sorted(merged_refs)]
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
        return con.execute("SELECT last_insert_rowid()").fetchone()[0]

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
    def _actor_compatible(s_auid, s_user, e_auid, e_user):
        """Return True iff a session record actor (s_auid, s_user) is compatible with an audit event actor."""
        if s_auid is not None and e_auid is not None and s_auid != e_auid:
            return False
        su = (s_user or "").lower() or None
        eu = (e_user or "").lower() or None
        if su and eu and su != eu:
            return False
        if (s_auid is None and su) and (e_auid is not None and not eu):
            return False
        if (e_auid is None and eu) and (s_auid is not None and not su):
            return False
        return True

    @staticmethod
    def _build_start_timeline(rows):
        """Build a compact sorted start timeline (times, [(ip_or_None, rep_or_None), ...]): O(k log k) time, O(k) space.
        Any timestamp with 2+ distinct IPs or an addr=? USER_LOGIN collapses immediately to (None, None) so lookups
        never store or copy tied IP sets."""
        by_t = defaultdict(list)
        for o in rows:
            by_t[o["body"]["t"]].append(o)
        times = sorted(by_t)
        cohorts = []
        for t in times:
            chosen = ""
            rep = None
            for o in by_t[t]:
                ip = o["body"].get("src_ip")
                if not ip:
                    chosen, rep = None, None
                    break
                if chosen == "":
                    chosen, rep = ip, o
                elif chosen != ip:
                    chosen, rep = None, None
                    break
            cohorts.append((None if chosen == "" else chosen, rep))
        return times, cohorts

    @staticmethod
    def _query_start_timeline(tl, t_ev):
        """Return (before_cohort, same_cohort) as (t, ip_or_None, rep_or_None) or None in O(log k)."""
        times, cohorts = tl
        lo = bisect_left(times, t_ev)
        before = None
        if lo > 0:
            ip, rep = cohorts[lo - 1]
            before = (times[lo - 1], ip, rep)
        same = None
        if lo < len(times) and times[lo] == t_ev:
            ip, rep = cohorts[lo]
            same = (t_ev, ip, rep)
        return before, same

    @classmethod
    def _build_session_index(cls, others):
        """Index explicit audit USER_LOGIN/USER_START/USER_END sessions by (host_lower, audit_ses) using per-actor
        start timelines and sorted end timestamps: strictly O(N log N) time and O(N) space across all actor shapes."""
        by_hs = defaultdict(list)
        for o in others:
            if o["kind"] != "session_auth":
                continue
            b = o["body"]
            if b.get("source_kind") != "audit_session":
                continue
            if b.get("audit_ses") is None or b.get("outcome") != "success":
                continue
            if not unix_fam.is_login_session_actor(program=b.get("program"), process=b.get("process")):
                continue
            at = b.get("audit_type")
            if at in ("USER_END", "USER_LOGIN") or (at == "USER_START" and b.get("src_ip")):
                by_hs[((b.get("host") or "").lower(), int(b["audit_ses"]))].append(o)
        index = {}
        for k, rows in by_hs.items():
            s_pair, s_auid_anon, s_user_anon = defaultdict(list), defaultdict(list), defaultdict(list)
            s_auid_any, s_user_any = defaultdict(list), defaultdict(list)
            s_wild, s_all = [], []
            e_pair, e_auid_anon, e_user_anon = defaultdict(list), defaultdict(list), defaultdict(list)
            e_auid_any, e_user_any = defaultdict(list), defaultdict(list)
            e_wild, e_all = [], []
            for o in rows:
                b = o["body"]
                auid = b.get("auid")
                u = (b.get("user") or "").lower() or None
                t = b["t"]
                if b.get("audit_type") == "USER_END":
                    e_all.append(t)
                    if auid is not None:
                        e_auid_any[auid].append(t)
                    if u is not None:
                        e_user_any[u].append(t)
                    if auid is not None and u is not None:
                        e_pair[(auid, u)].append(t)
                    elif auid is not None:
                        e_auid_anon[auid].append(t)
                    elif u is not None:
                        e_user_anon[u].append(t)
                    else:
                        e_wild.append(t)
                else:
                    s_all.append(o)
                    if auid is not None:
                        s_auid_any[auid].append(o)
                    if u is not None:
                        s_user_any[u].append(o)
                    if auid is not None and u is not None:
                        s_pair[(auid, u)].append(o)
                    elif auid is not None:
                        s_auid_anon[auid].append(o)
                    elif u is not None:
                        s_user_anon[u].append(o)
                    else:
                        s_wild.append(o)
            index[k] = {
                "s_pair": {pk: cls._build_start_timeline(rs) for pk, rs in s_pair.items()},
                "s_auid_anon": {a: cls._build_start_timeline(rs) for a, rs in s_auid_anon.items()},
                "s_user_anon": {u: cls._build_start_timeline(rs) for u, rs in s_user_anon.items()},
                "s_auid_any": {a: cls._build_start_timeline(rs) for a, rs in s_auid_any.items()},
                "s_user_any": {u: cls._build_start_timeline(rs) for u, rs in s_user_any.items()},
                "s_wild": cls._build_start_timeline(s_wild) if s_wild else None,
                "s_all": cls._build_start_timeline(s_all) if s_all else None,
                "e_pair": {pk: sorted(ts) for pk, ts in e_pair.items()},
                "e_auid_anon": {a: sorted(ts) for a, ts in e_auid_anon.items()},
                "e_user_anon": {u: sorted(ts) for u, ts in e_user_anon.items()},
                "e_auid_any": {a: sorted(ts) for a, ts in e_auid_any.items()},
                "e_user_any": {u: sorted(ts) for u, ts in e_user_any.items()},
                "e_wild": sorted(e_wild),
                "e_all": sorted(e_all),
            }
        return index

    @staticmethod
    def _merge_singletons(cands):
        """Merge singleton cohort entries (t, ip_or_None, rep_or_None) without copying sets.
        Returns (ip, rep, ambiguous)."""
        ip, rep = None, None
        for _, c_ip, c_rep in cands:
            if c_ip is None:
                return None, None, True
            if ip is None:
                ip, rep = c_ip, c_rep
            elif ip != c_ip:
                return None, None, True
        return ip, rep, False

    @classmethod
    def _lookup_session_origin(cls, sess_ix, host, ses_id, t_ev, e_auid=None, e_user=None):
        """Return (ip, relation, obs) for an explicit, active, actor-compatible audit session match on the same
        trusted host. Strictly earlier unique origin returns 'before'; ambiguous boundaries, ties, addr=? logins,
        or closed sessions (including same-timestamp login+end or end at t_ev) return None."""
        if ses_id is None or not host:
            return None
        bucket = sess_ix.get((host.lower(), int(ses_id)))
        if not bucket:
            return None
        eu = (e_user or "").lower() or None
        if e_auid is not None and eu is not None:
            start_tls = (
                bucket["s_pair"].get((e_auid, eu)),
                bucket["s_auid_anon"].get(e_auid),
                bucket["s_user_anon"].get(eu),
                bucket["s_wild"],
            )
            end_lists = (
                bucket["e_pair"].get((e_auid, eu)),
                bucket["e_auid_anon"].get(e_auid),
                bucket["e_user_anon"].get(eu),
                bucket["e_wild"],
            )
        elif e_auid is not None:
            start_tls = (bucket["s_auid_any"].get(e_auid), bucket["s_wild"])
            end_lists = (bucket["e_auid_any"].get(e_auid), bucket["e_wild"])
        elif eu is not None:
            start_tls = (bucket["s_user_any"].get(eu), bucket["s_wild"])
            end_lists = (bucket["e_user_any"].get(eu), bucket["e_wild"])
        else:
            start_tls = (bucket["s_all"],)
            end_lists = (bucket["e_all"],)

        last_end = None
        for end_ts in end_lists:
            if end_ts:
                idx = bisect_right(end_ts, t_ev)
                if idx > 0 and (last_end is None or end_ts[idx - 1] > last_end):
                    last_end = end_ts[idx - 1]

        def _eff_end(c_rep):
            eff = last_end
            if c_rep is None:
                return eff
            if e_auid is None and eu is not None:
                c_auid = c_rep["body"].get("auid")
                extra = bucket["e_auid_anon"].get(c_auid) if c_auid is not None else None
                if extra:
                    ix = bisect_right(extra, t_ev)
                    if ix > 0 and (eff is None or extra[ix - 1] > eff):
                        eff = extra[ix - 1]
            elif eu is None and e_auid is not None:
                c_user = (c_rep["body"].get("user") or "").lower() or None
                extra = bucket["e_user_anon"].get(c_user) if c_user else None
                if extra:
                    ix = bisect_right(extra, t_ev)
                    if ix > 0 and (eff is None or extra[ix - 1] > eff):
                        eff = extra[ix - 1]
            return eff

        befores, sames = [], []
        for tl in start_tls:
            if tl is None:
                continue
            b_c, s_c = cls._query_start_timeline(tl, t_ev)
            if b_c is not None:
                befores.append(b_c)
            if s_c is not None:
                sames.append(s_c)

        # Require strictly later than any compatible USER_END (<= t_ev); same-timestamp login+end or end at t_ev clears.
        valid_before = [c for c in befores if (eff := _eff_end(c[2])) is None or c[0] > eff]
        valid_same = [c for c in sames if (eff := _eff_end(c[2])) is None or c[0] > eff]

        b_ip, b_rep, b_ambig = None, None, False
        if valid_before:
            best_t = max(c[0] for c in valid_before)
            b_ip, b_rep, b_ambig = cls._merge_singletons([c for c in valid_before if c[0] == best_t])

        if valid_same:
            s_ip, s_rep, s_ambig = cls._merge_singletons(valid_same)
            if s_ambig or s_ip is None:
                return None
            if valid_before:
                if b_ambig or b_ip != s_ip:
                    return None
                return b_ip, "before", b_rep
            return s_ip, "same", s_rep
        if sames:
            # A start existed at t_ev but was closed by an end at t_ev -> ambiguous boundary
            return None
        if valid_before and not b_ambig and b_ip is not None and b_rep is not None:
            return b_ip, "before", b_rep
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
                # Collapse only true repeats; keep every distinct command and SSH client port separate.
                gk = (b["idx"], b["st"], (b.get("host") or "").lower(), b["kind"],
                      (b.get("user") or "").lower(), b.get("src_ip") or "", b.get("src_port"),
                      b.get("command") or "")
                exec_groups[gk].append(o)
            elif o["kind"] == "priv_change":
                # Collapse only true repeats; preserve every command + session (tty/cwd/tsid) association.
                if b["kind"] == "sudo":
                    gk = (b["idx"], b["st"], (b.get("host") or "").lower(), "sudo",
                          (b.get("actor") or "").lower(), (b.get("target_user") or "").lower(),
                          b.get("outcome") or "", b.get("command") or "",
                          b.get("tty") or "", b.get("cwd") or "", b.get("tsid") or "")
                else:
                    gk = (b["idx"], b["st"], (b.get("host") or "").lower(), b["kind"],
                          (b.get("actor") or "").lower(), b.get("actor_uid"),
                          (b.get("target_user") or "").lower(), b.get("target_uid"),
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
        origin = self._lookup_session_origin(
            sess_ix, b.get("host"), sess.get("id"), t,
            e_auid=actor.get("auid"), e_user=actor.get("login_user"),
        )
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
            verb = ("ran" if outcome == "success"
                    else "failed to run" if outcome == "failure"
                    else "attempted to run")
            title = f"{who} {verb} {exe}{as_eff} on {host}"
            bits = ([f"command: {b['command']}"] if b.get("command") else []) + common_bits()
            sev = "medium" if (outcome == "success" and (_effective_differs(actor) or actor.get("euid") == 0)) else "low"
            results.append({
                "rule": "linux.exec", "severity": sev, "title": title,
                "outcome": outcome or "unknown",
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
                "outcome": outcome or "unknown",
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
                verb = ("touched" if outcome == "success"
                        else "failed to modify" if outcome == "failure"
                        else "attempted to modify")
                if len(touched) == 1:
                    title = f"{who} {verb} {touched[0][0]} persistence path {touched[0][1]} on {host}"
                else:
                    title = f"{who} {verb} persistence paths ({', '.join(cats)}) on {host}"
                p_list = ", ".join(f"{c}: {p} ({nt})" for c, p, nt in touched)
                nts = {nt for _, _, nt in touched}
                if outcome == "success":
                    file_label = ("file created (content not seen)" if nts == {"CREATE"}
                                  else "file deleted (content not seen)" if nts == {"DELETE"}
                                  else "file created/deleted (content not seen)")
                elif outcome == "failure":
                    file_label = ("file change failed (not created)" if nts == {"CREATE"}
                                  else "file delete failed (not deleted)" if nts == {"DELETE"}
                                  else "file change failed")
                else:
                    file_label = "file change attempted (outcome and content not seen)"
                bits = [f"syscall {action}", f"paths: {p_list}"] + common_bits() + [file_label]
                sev = "high" if outcome == "success" and not b.get("incomplete") else "medium" if outcome is None else "low"
                results.append({
                    "rule": "linux.persistence", "severity": sev, "title": title,
                    "outcome": outcome or "unknown",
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
                "outcome": "failure" if outcome == "failure" else "attempt",
                "t0": t, "t1": t, "count": 1, "accounts": accounts, "hosts": hosts,
                "addresses": all_addrs,
                "criterion": "Linux auditd connect syscall with SOCKADDR destination (connect attempt, not traffic)",
                "detail": "; ".join(bits) + inc_txt, "idx": b["idx"], "st": b["st"], "proof": proof,
            })

        return results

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
        if b["kind"] == "sshd_command":
            src = f" from {b['src_ip']}" if b.get("src_ip") else ""
            title = f"{user} ran SSH command on {host}{src}"
            bits = ([f"command: {b['command']}"] if b.get("command") else []) + [f"user {user}"]
            if b.get("src_ip"):
                p_s = f":{b['src_port']}" if b.get("src_port") is not None else ""
                bits.append(f"session origin {b['src_ip']}{p_s} (direct sshd session record)")
            return {
                "rule": "linux.exec", "severity": "medium", "title": title, "outcome": "success",
                "t0": t0, "t1": t1, "count": cnt, "accounts": [user], "hosts": hosts, "addresses": addrs,
                "criterion": "SSH daemon logged direct forced command execution with session source",
                "detail": "; ".join(bits), "idx": b["idx"], "st": b["st"], "proof": proof,
            }
        # cron scheduled command
        title = f"Cron ran command for {user} on {host}"
        detail = f"command: {b['command']}; user {user}; cron started it (exit not logged)"
        return {
            "rule": "linux.exec", "severity": "low", "title": title, "outcome": "success",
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
            if b.get("command"):
                bits.append(f"command: {b['command']}")
            bits.append(f"invoker {actor}")
            if tgt:
                bits.append(f"target user {tgt}")
            if b.get("tty"):
                bits.append(f"tty {b['tty']}")
            if b.get("cwd"):
                bits.append(f"cwd {b['cwd']}")
            if b.get("tsid"):
                bits.append(f"tsid {b['tsid']}")
            bits.append("sudo denied (command did not run)" if failed
                        else "sudo allowed (command run not confirmed)")
            accts = list(dict.fromkeys([x for x in (actor, tgt) if x]))
            return {
                "rule": "linux.privilege", "severity": "medium", "title": title,
                "outcome": "failure" if failed else "attempt",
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
            "outcome": "failure" if act == "failed" else "success",
            "t0": t0, "t1": t1, "count": cnt, "accounts": accts, "hosts": hosts, "addresses": [],
            "criterion": f"PAM logged a {prog} privilege session event",
            "detail": "; ".join(bits), "idx": b["idx"], "st": b["st"], "proof": proof,
        }

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Linux()
