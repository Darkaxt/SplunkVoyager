"""Canonical command evidence model (Stage A: A1 + A2) shared by report, workspace, PDF, workbook and digest.

Separates explicit-credential attempts, unlinked executions, process launch instances, same-event proofs,
distinct command fingerprints, unknowns, suspicious variants, and observed outcomes. Never infers a successful
logon or remote execution from an explicit-credential attempt (4648). Never surfaces reversible encoded secrets
or derives executables/destinations from unmasked input. Deterministic IDs (CG-*, CV-*, CI-*, EX-*) for B/C.
"""
from array import array
from itertools import groupby
from voyager.analyzers.anomalies import encoded as codec
from .command_spool import Instances, KeySet, Variants, VariantStore, volume
import hashlib
import html
from urllib.parse import unquote
import math
import re
import statistics
from collections import defaultdict

from voyager.analyzers.incident.evidence import mask as _mask_text
from voyager.analyzers.incident.win_match import _norm_host, _norm_pid, _short_proc

ATTEMPT_ONLY_OUTCOME = "attempt only (not proof of logon or remote execution)"
EXECUTION_OBSERVED_OUTCOME = "process launch observed (execution telemetry, no remote outcome proven)"


_ENC_HINT = re.compile(r"(?i)\bfrombase64string\s*\(|(?<!\S)-encodedcommand\b")
_SHORT_HINT = re.compile(r"(?i)(?<!\S)-(?:e|ec|en|enc)(?=\s|$)")
_PS_NAMES = {'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe'}


def _powershell(text, process=''):
    # Match the executable token, not a program name in ordinary arguments.
    if _short_proc(process).lower() in _PS_NAMES:
        return True
    text = text.lstrip()
    if not text:
        return False
    token = text[1:].partition(text[0])[0] if text[0] in "'\"" else text.split(None, 1)[0]
    return _short_proc(token).lower() in _PS_NAMES


_PCT_RE = re.compile(r"%[A-Za-z_][A-Za-z_0-9]*%|(?:%[0-9a-fA-F]{2})+")
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{28,}={0,2})(?![A-Za-z0-9+/_-])")
_SECRET_ARG_RE = re.compile(
    r"(?i)(?:^|[\s;,&|])(?:/|-|--)?(password|passwd|pwd|pass|secret|token|apikey|api_key|access_token|auth|credential)\b"
    r"(?:\s*[:=]\s*|\s+)(?:'[^']*'|\"[^\"]*\"|[^\s'\"]+)"
)
_URL_RE = re.compile(r"https?://([^\s\"'<>|;)]+)", re.I)
_UNC_RE = re.compile(r"\\\\([A-Za-z0-9_.-]+)\\[^\s\"']+")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_LONG_HEX_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{12,}\b")
_NUM_TOKEN_RE = re.compile(r"\b\d{5,}\b")

_SUSPICIOUS_PATTERNS = (
    ("hidden_or_bypass", re.compile(r"(?i)(?:-w(?:indowstyle)?\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass|-nop\b.*-w\s+h)")),
    ("download_cradle", re.compile(r"(?i)(?:invoke-expression|\biex\b|downloadstring|downloadfile|bitsadmin\s+/transfer|certutil\s+-urlcache)")),
    ("credential_access", re.compile(r"(?i)(?:sekurlsa|lsadump|comsvcs\.dll.*minidump|ntdsutil|vssadmin\s+create\s+shadow|reg\s+save\s+hklm\\(?:sam|system|security))")),
    ("remote_exec_tool", re.compile(r"(?i)(?:\bpsexec\b|\bwmic\b.*process\s+call\s+create|\bwinrs\b|invoke-command\s+-computername)")),
)


def _hid(prefix: str, *parts) -> str:
    raw = "\x1f".join(str(p or "") for p in parts).encode("utf-8", "replace")
    return f"{prefix}-{hashlib.blake2b(raw, digest_size=6).hexdigest()}"


def _scrub(text: str, scrubber=None) -> str:
    if not text:
        return ""
    out = _mask_text(str(text))
    if scrubber is not None:
        out = str(scrubber(out))
    out = _SECRET_ARG_RE.sub(lambda m: f" -{m.group(1)} [masked]", out)
    return out


def _url_view(text):
    # Windows variable references are not percent escapes. Decode contiguous
    # byte runs together so a multibyte character never straddles a boundary.
    def decode(match):
        return match[0] if match[0].endswith('%') else unquote(match[0])

    normalized = _PCT_RE.sub(decode, text)
    if normalized != text and '+' in text:
        # Form encoding can mix + and %20 as separators. Replace before decoding
        # so a literal plus escaped as %2B stays a plus.
        normalized = _PCT_RE.sub(decode, text.replace('+', ' '))
    return normalized


def _display(text, scrubber, process=""):
    normalized = _url_view(text) if '%' in text else text
    if codec._HTML.search(text) or (normalized != text and normalized != text.replace('+', ' ').replace('%20', ' ')):
        return "[encoded payload]"
    if normalized != text and (_scrub(normalized, scrubber) != normalized or _ENC_HINT.search(normalized)
                               or (_powershell(normalized, process) and _SHORT_HINT.search(normalized))):
        return "[encoded payload]"
    # Match carriers directly; the general record helper limits its input size.
    text = codec._BASE64.sub(" [encoded payload]", text)
    ps = _powershell(text, process)
    text = codec._PS_BLOB.sub(lambda m: " [encoded payload]" if ps or _ENC_HINT.match(m[0]) else m[0], text)
    if 'frombase64string' in text.lower():
        text = codec._PS_ASSIGN.sub(' [encoded payload]', text)
    text = _B64_TOKEN_RE.sub(lambda m: m[0] if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", m[0])
                             else "[encoded payload]", text)
    return _scrub(text, scrubber)


def _decode_token(token, preferred):
    # Each non-final piece ends on a complete base64 quantum. Decode text only
    # after joining bytes, preserving UTF-8/UTF-16 characters across boundaries.
    data = bytearray()
    for pos in range(0, len(token), 16384):
        piece = token[pos:pos + 16384]
        block = codec.base64_bytes(piece, len(piece))
        if block is None:
            return ''
        data.extend(block)
    return codec._text_bytes(data, preferred)


def _decoded_views(text, status, process):
    pending = [(text, process)]
    seen = {text}
    while pending:
        part, image = pending.pop()
        shell = _powershell(part, image)
        hints = (_ENC_HINT, _SHORT_HINT) if shell else (_ENC_HINT,)
        for hint in hints:
            for marker in hint.finditer(part):
                status['encoded'] = True
                if not codec._PS_BLOB.match(part, marker.start()):
                    status['incomplete'] = True
        if '%' in part or '&' in part:
            normalized = _url_view(part)
            if '�' in normalized and normalized != part:
                status['incomplete'] = True
            normalized = codec._HTML.sub(lambda m: html.unescape(m[0]), normalized)
            if normalized not in seen:
                seen.add(normalized)
                pending.append((normalized, image))
                yield ('spacing' if normalized == part.replace('+', ' ').replace('%20', ' ') else 'url_encoded'), normalized, image
        marked = set()
        for pattern in (codec._PS_BLOB, codec._BASE64, _B64_TOKEN_RE):
            for match in pattern.finditer(part):
                if pattern is codec._PS_BLOB and not shell and not _ENC_HINT.match(match[0]):
                    continue
                ix = 1 if match[1] else 2
                if match.span(ix) in marked:
                    continue
                marked.add(match.span(ix))
                ps = pattern is codec._PS_BLOB and ix == 2
                decoded = _decode_token(match[ix], 'utf-16le' if ps else 'utf-8')
                if not decoded:
                    if pattern is not _B64_TOKEN_RE:
                        status['incomplete'] = True
                    continue
                if decoded not in seen:
                    seen.add(decoded)
                    pending.append((decoded, ''))
                    yield ('powershell_base64' if ps else 'base64'), decoded, ''
        if any(not codec._BASE64.match(part, hint.start()) for hint in codec._BASE64_PREFIX.finditer(part)):
            status['incomplete'] = True


def decode_and_mask_command(raw_cmd: str, scrubber=None, *, process="") -> dict:
    """Scan complete commands and nested carriers, exposing only scrubbed views."""
    s = str(raw_cmd or "").strip()
    status = {'incomplete': False, 'encoded': False}
    views, kinds = {}, {}
    for kind, decoded, image in _decoded_views(s, status, process):
        if kind != 'spacing':
            kinds[kind] = None
        views[_display(decoded, scrubber, image)] = None
    encoded = bool(kinds or status['encoded'] or codec._BASE64.search(s))
    command_masked = _display(s, scrubber, process)
    reasons = [label for label, pat in _SUSPICIOUS_PATTERNS
               if pat.search(command_masked) or any(pat.search(view) for view in views)]
    if encoded:
        reasons.append('encoded_command')
    return {
        'command_masked': command_masked, 'encoded': encoded, 'encoding_kind': '+'.join(kinds),
        'decoded_masked': '\n'.join(views), 'suspicious_reasons': reasons, 'scan_incomplete': status['incomplete'],
    }


def _executable_of(cmd_masked: str, process_masked: str = "") -> str:
    """Derive executable strictly from masked process/command; safely handles malformed lone quotes."""
    if process_masked:
        p = _short_proc(str(process_masked)).strip().strip("'\"").lower()
        if p:
            return p
    s = str(cmd_masked or "").strip()
    if not s:
        return "unknown"
    if s[0] in ("'", '"'):
        end = s.find(s[0], 1)
        inner = s[1:end] if end > 1 else s[1:]
        parts = inner.split()
        tok = parts[0] if parts else ""
    else:
        parts = s.split()
        tok = parts[0] if parts else ""
    tok = tok.strip("'\"")
    return _short_proc(tok).strip().lower() if tok else "unknown"


def _extract_destinations(cmd_masked: str) -> list:
    s = str(cmd_masked or "")
    out = []
    for m in _URL_RE.finditer(s):
        host = m.group(1).split("/", 1)[0].split("@")[-1].split(":")[0].strip().lower()
        if host and host not in out:
            out.append(host)
    for m in _UNC_RE.finditer(s):
        host = m.group(1).strip().lower()
        if host and host not in out:
            out.append(host)
    for m in _IP_RE.finditer(s):
        ip = m.group(0)
        if ip not in out:
            out.append(ip)
    return out


def _structural_template(cmd_masked: str, executable: str) -> str:
    """Normalize volatile IDs/timestamps while preserving executable, flags, subcommands, and shape."""
    s = " ".join(str(cmd_masked or "").strip().split())
    if not s:
        return executable
    s = re.sub(r"\[encoded-redacted:[^\]]+\]", "<encoded>", s)
    s = _GUID_RE.sub("<guid>", s)
    s = _LONG_HEX_RE.sub("<hex>", s)
    s = _NUM_TOKEN_RE.sub("<num>", s)
    return s.lower()


class _TimingAcc:
    """Streaming timing accumulator: never drops exact first/last or late timestamps."""

    def __init__(self):
        self.first_t = None
        self.last_t = None
        self.count = 0
        self._samples = array("d")

    def add(self, t):
        if t is None:
            return
        ft = float(t)
        self.count += 1
        self.first_t = ft if self.first_t is None else min(self.first_t, ft)
        self.last_t = ft if self.last_t is None else max(self.last_t, ft)
        # Decimating timestamps multiplies apparent intervals. Keep one float per proof.
        self._samples.append(ft)

    def summary(self) -> dict:
        if self.count == 0 or self.first_t is None:
            return {"first_t": None, "last_t": None, "span_s": 0.0, "periodicity": "unknown", "cadence": "no timestamps"}
        span_s = max(0.0, self.last_t - self.first_t)
        if self.count < 2:
            return {"first_t": self.first_t, "last_t": self.last_t, "span_s": 0.0, "periodicity": "single", "cadence": "single observation"}
        clean = sorted(self._samples)
        nonzero = [clean[i] - clean[i - 1] for i in range(1, len(clean)) if clean[i] > clean[i - 1]]
        if not nonzero:
            return {"first_t": self.first_t, "last_t": self.last_t, "span_s": round(span_s, 1),
                    "periodicity": "burst", "cadence": f"burst ({self.count} at same second)"}
        med = statistics.median(nonzero)
        in_band = sum(1 for d in nonzero if abs(d - med) <= max(5.0, 0.35 * med))
        if self.count >= 3 and med >= 10.0 and (in_band / len(nonzero)) >= 0.7:
            periodicity = "periodic"
            if med >= 3600:
                cadence = f"~every {med / 3600:.1f}h (periodic)"
            elif med >= 60:
                cadence = f"~every {med / 60:.1f}m (periodic)"
            else:
                cadence = f"~every {med:.0f}s (periodic)"
        elif span_s <= 60.0 and self.count >= 3:
            periodicity = "burst"
            cadence = f"burst ({self.count} in {int(math.ceil(span_s)) or 1}s)"
        else:
            periodicity = "irregular"
            cadence = f"irregular ({self.count} over {int(math.ceil(span_s))}s)"
        return {
            "first_t": self.first_t,
            "last_t": self.last_t,
            "span_s": round(span_s, 1),
            "median_interval_s": round(med, 1),
            "periodicity": periodicity,
            "cadence": cadence,
        }


def _iter_explicit_observations(exps, explicit_meta, linked_refs):
    """Stream explicit-credential linked command proofs without copying into a second list."""
    for row in exps:
        ex_id = _hid(
            "EX",
            row.get("target_server"),
            row.get("target_info"),
            row.get("subject_account"),
            row.get("target_account"),
            row.get("process"),
            ",".join(sorted(row.get("hosts") or ())),
        )
        explicit_meta[ex_id] = row
        for c in (row.get("commands") or ()):
            ref = str(c.get("ref") or "")
            if ref:
                linked_refs.add(ref)
            host = _norm_host(c.get("host") or (row.get("hosts") or [""])[0])
            pid = _norm_pid(c.get("pid") or "")
            t_val = float(c["t"]) if c.get("t") is not None else None
            yield {
                "command": str(c.get("command") or "").strip(),
                "command_fp": str(c.get("command_id") or ""),
                "_origin_hash": c.pop("_origin_hash", ""),
                "session_id": c.pop("_local_session", ""),
                "attempt_times": c.pop("_attempts", None),
                "_proof": c,
                "process": str(row.get("process") or ""),
                "host": host,
                "pid": pid,
                "t": t_val,
                "event_t": float(c["event_t"]) if c.get("event_t") is not None else t_val,
                "source": str(c.get("source") or "kerberos"),
                "ref": ref,
                "caller": str(row.get("subject_account") or "").strip(),
                "supplied_identity": str(row.get("target_account") or "").strip(),
                "destination": str(row.get("target_server") or "").strip(),
                "linked": True,
                "explicit_id": ex_id,
                "count": max(1, int(c.get("count") or 1)),
                "how": str(c.get("how") or "process launch"),
            }


def _iter_actions_launches(ed, linked_refs):
    """Stream compatible retained execution launches from actions store using kerberos._launch_of."""
    if ed is None:
        return
    try:
        from voyager.analyzers.base import Analyzer
        from voyager.analyzers.incident.kerberos import _launch_of
        obs_iter = Analyzer().observations(ed, "action", analyzer="actions")
    except Exception:
        return
    for o in obs_iter:
        b = o.get("body") or {}
        action = str(b.get("action") or "")
        if action not in ("1", "4688", "execve", "EXECVE", "process_start"):
            continue
        ref = bytes(o["ref"]).hex() if isinstance(o.get("ref"), (bytes, bytearray)) else str(o.get("ref") or "")
        if ref and ref in linked_refs:
            continue
        flds = b.get("fields") or {}
        got = dict(flds, event_id=action, channel="sysmon" if action == "1" else flds.get("channel") or "")
        lau = _launch_of(got, b.get("host") or "")
        if lau is not None:
            host, pid, _, cmd, proc = lau
        elif action in ("execve", "EXECVE", "process_start"):
            host = _norm_host(flds.get("computer") or b.get("host") or "")
            pid = _norm_pid(flds.get("pid") or flds.get("process_id") or "")
            cmd = str(flds.get("command_line") or flds.get("command") or b.get("command") or "").strip()
            proc = str(flds.get("process") or flds.get("image") or "").strip()
        else:
            continue
        if not cmd:
            continue
        yield {
            "command": cmd,
            "command_fp": hashlib.sha256(b["command_fp"].encode()).hexdigest()[:16] if b.get("command_fp") else "",
            "process": proc,
            "host": host,
            "pid": pid,
            "t": float(o["t"]) if o.get("t") is not None else None,
            "event_t": None,
            "source": str(b.get("source") or "actions"),
            "family": str(b.get("family") or "windows"),
            "action": action, "session_id": lau[2] if lau else "",
            "_run": str(o.get("run") or ""),
            "ref": ref,
            "caller": str(flds.get("subject_account") or flds.get("user") or flds.get("subject_user") or "").strip(),
            "supplied_identity": "",
            "destination": "",
            "linked": False,
            "explicit_id": "",
            "count": 1,
            "how": "retained process launch",
        }


def _reconciled_actions(ed, linked_refs):
    # Actions are time-ordered. Reconcile only an isolated cross-provider pair sharing
    # the keyed original command and image, never two precise timestamps by proximity.
    observations = _iter_actions_launches(ed, linked_refs)
    for second, rows in groupby(observations, lambda x: math.floor(x["t"]) if x["t"] is not None else None):
        coarse = {}
        for row in rows:
            if second is None or not row["command_fp"] or not row["process"] or not row["pid"]:
                yield row
                continue
            key = row["host"], row["pid"], row["command_fp"], row["process"].lower()
            if row["t"] == second or key in coarse:
                coarse.setdefault(key, []).append(row)
            else:
                yield row
        for pair in coarse.values():
            if len(pair) == 2 and {r["action"] for r in pair} == {"4688", "1"} and all(
                    len({r[k].lower() for r in pair if r[k]}) <= 1 for k in ("session_id", "caller")):
                row = pair[-1]
                row["precision_pair"] = pair[0]["t"] != row["t"]
                row["other_source"] = pair[0]["source"]
                yield row
            else:
                yield from pair


def _iter_linux_launches(ed):
    """Stream actual successful Linux audit_group execve/execveat launches into command_evidence."""
    if ed is None:
        return
    try:
        from voyager.analyzers.base import Analyzer
        obs_iter = Analyzer().observations(ed, "audit_group", analyzer="linux")
    except Exception:
        return
    for o in Analyzer().observations(ed, "exec_cmd", analyzer="linux"):
        b = o.get("body") or {}
        cmd = str(b.get("command") or "").strip()
        if cmd:
            yield {"command": cmd, "command_fp": "", "process": "", "host": _norm_host(b.get("host") or ""),
                   "pid": "", "t": b.get("t", o.get("t")), "event_t": None, "family": "linux",
                   "source": " · ".join(x for x in (b.get("idx"), b.get("st"), b.get("kind")) if x) or "linux",
                   "ref": str(b.get("rec") or o.get("ref") or ""), "caller": str(b.get("user") or ""),
                   "supplied_identity": "", "destination": "", "linked": False, "explicit_id": "",
                   "count": 1, "how": "command record", "record_only": True}
    for o in obs_iter:
        b = o.get("body") or {}
        action = str(b.get("action") or "").lower()
        if action not in ("execve", "execveat"):
            continue
        outcome = str(b.get("outcome") or "").lower()
        exit_code = b.get("exit")
        if outcome != "success" or (exit_code is not None and exit_code != 0):
            continue
        proc_obj = b.get("process") if isinstance(b.get("process"), dict) else {}
        host = _norm_host(b.get("host") or "")
        pid = _norm_pid(proc_obj.get("pid") or "")
        exe = str(proc_obj.get("exe") or "").strip()
        cmd = str(b.get("command") or "").strip()
        if not host or (not cmd and not exe):
            continue
        t_raw = b.get("t") if b.get("t") is not None else o.get("t")
        t_val = float(t_raw) if t_raw is not None else None
        actor = b.get("actor") if isinstance(b.get("actor"), dict) else {}
        caller = str(actor.get("login_user") or "").strip()
        ref = bytes(o["ref"]).hex() if isinstance(o.get("ref"), (bytes, bytearray)) else str(o.get("ref") or b.get("rec") or "")
        src = " · ".join(x for x in (b.get("idx"), b.get("st")) if x) or "linux"
        yield {
            "command": cmd or exe,
            "command_fp": "",
            "process": exe or "unknown",
            "host": host,
            "pid": pid,
            "t": t_val,
            "event_t": None,
            "source": src,
            "family": "linux",
            "_run": str(o.get("run") or ""),
            "ref": ref,
            "caller": caller,
            "supplied_identity": "",
            "destination": "",
            "linked": False,
            "explicit_id": "",
            "count": 1,
            "how": "retained process launch",
        }


def _iter_episode_commands(out_eps):
    """Stream compatible unlinked execution commands from episode events."""
    for ep in (out_eps or ()):
        ep_hosts = [str(h).strip() for h in (ep.get("hosts") or ()) if h]
        ep_src = str(ep.get("source") or "episode")
        for i, ev in enumerate(ep.get("events") or ()):
            t_ev = ev[0] if len(ev) > 0 else ep.get("t")
            h_ev = ev[1] if len(ev) > 1 and ev[1] else (ep_hosts[0] if ep_hosts else "")
            flds = ev[4] if len(ev) > 4 and isinstance(ev[4], dict) else {}
            cmd = str(flds.get("command") or flds.get("command_line") or "").strip()
            if not cmd:
                continue
            yield {
                "command": cmd,
                "command_fp": str(flds.get("command_fp") or ""),
                "process": str(flds.get("process") or flds.get("image") or ""),
                "host": _norm_host(h_ev),
                "pid": _norm_pid(flds.get("pid") or flds.get("process_id") or ""),
                "t": float(t_ev) if t_ev is not None else None,
                "event_t": None,
                "source": ep_src,
                "ref": f"{ep.get('id') or ep.get('n') or 'ep'}:{i}",
                "_exhibit": ev,
                "witness": str(ep.get("id") or ep.get("n") or ""),
                "record_only": True,
                "caller": str(flds.get("user") or "").strip(),
                "supplied_identity": "",
                "destination": "",
                "linked": False,
                "explicit_id": "",
                "count": 1,
                "how": "episode reference",
            }


def _duplicate(state, obs, host, cmd_fp):
    dedup_key = (host, obs["pid"], obs["t"], obs["ref"] or cmd_fp, obs["linked"], obs["explicit_id"])
    if dedup_key in state["seen_obs"]:
        return True
    state["seen_obs"].add(dedup_key)
    if obs["how"] != "same event" and not obs.get("record_only") and obs["pid"] and obs["t"] is not None:
        launch = host, obs["pid"], obs["t"]
        if not obs["linked"] and (launch, cmd_fp) in state["seen_launches"]:
            return True
        state["seen_launches"].add((launch, cmd_fp))
    return False


def _add_proof(state, v, obs, inst_id, is_launch):
    db, v_id, g_id = state["db"], v["variant_id"], v["group_id"]
    host, origin, cmd_fp = v["host"], v["provenance"], v["command_fp"]
    if obs["linked"]:
        v["attempts"] += obs["count"]
    elif is_launch:
        v["executions"] += obs["count"]
    else:
        v["records"] += obs["count"]
    if inst_id not in v["instances"]:
        if db is None:
            v["_timing"].add(obs["t"])
        else:
            v["instances"].observed = obs["t"]
        inst_rec = {
            "instance_id": inst_id,
            "host": host,
            "pid": obs["pid"],
            "launch_t": obs["t"] if is_launch else None,
            "event_t": obs["t"] if obs.get("record_only") else obs["event_t"],
            "session_id": obs.get("session_id", ""),
            "source": origin,
            "ref": obs["ref"],
            "how": obs["how"],
            "is_launch": is_launch,
        }
        if obs.get("family"):
            inst_rec["family"] = obs["family"]
        if obs.get("_origin_hash"):
            inst_rec["_origin_hash"] = obs["_origin_hash"]
        if obs.get("_run"):
            inst_rec["_run"] = obs["_run"]
        v["instances"][inst_id] = inst_rec
    if obs.get("attempt_times"):
        inst_rec = v["instances"][inst_id]
        inst_rec["attempt_times"] = sorted(set(obs["attempt_times"]) | set(inst_rec.get("attempt_times", ())))
        v["instances"][inst_id] = inst_rec
    if obs["explicit_id"]:
        ex_id = obs["explicit_id"]
        v["explicit_ids"].add(ex_id)
        state["ex_variants"][ex_id].add(v_id)
        state["ex_groups"][ex_id].add(g_id)
        state["ex_fps"][ex_id].add(cmd_fp)
        if is_launch:
            state["ex_launch_instances"].setdefault(ex_id, KeySet(db, ex_id) if db is not None else set()).add(inst_id)
        else:
            state["ex_same_event"].setdefault(ex_id, KeySet(db, "same" + ex_id) if db is not None else set()).add(inst_id)


def _ingest_observation(state, obs, scrubber):
    """Ingest one streamed observation into state with cross-source dedup and protected masking."""
    dec = decode_and_mask_command(obs["command"], scrubber, process=obs["process"])
    masked_cmd = dec["command_masked"]
    if "_proof" in obs:
        obs["_proof"]["command"] = masked_cmd
    # Only the report exhibit is changed, not the retained source record. A summary
    # or escaped request copy must not restore a carrier hidden in the command cell.
    exhibit = obs.get("_exhibit")
    if exhibit and obs["command"] != masked_cmd:
        fields = exhibit[4]
        for key, text in fields.items():
            if isinstance(text, str) and key in ("command", "command_line", "script_block"):
                fields[key] = _display(text, scrubber, obs["process"])
        if isinstance(exhibit, list):
            for i in (2, 3):
                if isinstance(exhibit[i], str):
                    exhibit[i] = _display(exhibit[i].replace(obs["command"], masked_cmd), scrubber)
    masked_proc = _scrub(obs["process"], scrubber)
    cmd_fp = obs["command_fp"] or _hid("FP", masked_cmd, dec["decoded_masked"])

    host = obs["host"] or "unknown"
    if _duplicate(state, obs, host, cmd_fp):
        return

    exe = _executable_of(masked_cmd, masked_proc)
    dests = _extract_destinations(masked_cmd)
    dest = _scrub(obs["destination"], scrubber) or (dests[0] if dests else "")
    caller = _scrub(obs["caller"], scrubber)
    supplied = _scrub(obs["supplied_identity"], scrubber)
    origin = obs["source"] or "unknown"
    tmpl = _structural_template(masked_cmd, exe)

    scope = obs["explicit_id"] or ("record" if obs.get("record_only") else "launch")
    g_id = _hid("CG", exe, tmpl, host, caller, dest, scope)
    v_id = _hid("CV", g_id, cmd_fp, supplied, origin)
    db = state["db"]
    is_launch = obs["how"] != "same event" and not obs.get("record_only")
    outcome = ATTEMPT_ONLY_OUTCOME if obs["linked"] else EXECUTION_OBSERVED_OUTCOME
    if obs.get("record_only"):
        outcome = "Command recorded; process launch and completion unconfirmed."
    inst_id = _hid("CI", host, obs["pid"] or "nopid", obs["t"] if obs["t"] is not None else "notime",
                   cmd_fp, "L" if is_launch else "S", obs["ref"] if not obs["pid"] or obs["t"] is None else "")

    v = state["variants"].get(v_id)
    if v is None:
        v = {
            "variant_id": v_id,
            "group_id": g_id,
            "command_fp": cmd_fp,
            "executable": exe,
            "command_masked": masked_cmd,
            "template": tmpl,
            "encoded": dec["encoded"],
            "scan_incomplete": dec["scan_incomplete"],
            "encoding_kind": dec["encoding_kind"],
            "decoded_masked": dec["decoded_masked"],
            "suspicious": bool(dec["suspicious_reasons"]),
            "suspicious_reasons": list(dec["suspicious_reasons"]),
            "is_exception": False,
            "host": host,
            "caller": caller,
            "supplied_identity": supplied,
            "destination": dest,
            "provenance": origin,
            "how": obs["how"],
            "linked": obs["linked"],
            "observed_outcome": outcome,
            "attempts": 0,
            "executions": 0,
            "records": 0,
            "process_instances": 0,
            "same_event_proofs": 0,
            "first_t": None,
            "last_t": None,
            "explicit_ids": set(),
            "instances": Instances(db, v_id, g_id) if db is not None else {},
            "_timing": _TimingAcc(),
        }

    _add_proof(state, v, obs, inst_id, is_launch)
    if db is not None:
        state["variants"].put(v, obs["t"])
    else:
        state["variants"][v_id] = v

    g = state["groups"].get(g_id)
    if g is None:
        g = state["groups"][g_id] = {
            "group_id": g_id,
            "executable": exe,
            "template": tmpl,
            "host": host,
            "caller": caller,
            "supplied_identities": set(),
            "destination": dest,
            "provenances": set(),
            "linked": obs["linked"],
            "observed_outcome": ATTEMPT_ONLY_OUTCOME if obs["linked"] else EXECUTION_OBSERVED_OUTCOME,
            "attempts": 0,
            "executions": 0,
            "records": 0,
            "explicit_ids": set(),
            "_variant_ids": set(),
            "witnesses": set(),
            "precision_pairs": 0,
            "_launch_instances": KeySet(db, g_id) if db is not None else set(),
            "_same_event": KeySet(db, "same" + g_id) if db is not None else set(),
            "_fps": KeySet(db, "fp" + g_id) if db is not None else set(),
            "_dominant": 0,
            "_timing": _TimingAcc(),
        }
    if is_launch or not g["_launch_instances"]:
        g["observed_outcome"] = outcome
    if obs["linked"]:
        g["attempts"] += obs["count"]
    elif is_launch:
        g["executions"] += obs["count"]
    else:
        g["records"] += obs["count"]
    if obs.get("other_source"):
        g["provenances"].add(obs["other_source"])
        g["precision_pairs"] += int(obs["precision_pair"])
    if obs.get("witness"):
        g["witnesses"].add(obs["witness"])
    if supplied:
        g["supplied_identities"].add(supplied)
    if origin:
        g["provenances"].add(origin)
    if obs["explicit_id"]:
        g["explicit_ids"].add(obs["explicit_id"])
    g["_dominant"] = max(g["_dominant"], volume(v))
    if db is None:
        g["_variant_ids"].add(v_id)
    g["_fps"].add(cmd_fp)
    if is_launch:
        g["_launch_instances"].add(inst_id)
    elif obs["linked"]:
        g["_same_event"].add(inst_id)
    if obs["t"] is not None:
        g["_timing"].add(obs["t"])


def rare_variant(count, dominant):
    return dominant >= 3 and count <= max(1, dominant // 5)


def _finalize_groups(state):
    """Compare each variant to its own template, not an unrelated repeated command."""
    variants_by_id = state["variants"]
    groups_out = []

    for g_id, g in state["groups"].items():
        if state["db"] is not None:
            v_list = Variants(state["db"], g_id)
        else:
            v_list = [variants_by_id[vid] for vid in g["_variant_ids"]]
            v_list.sort(key=lambda x: (-volume(x), x["_timing"].first_t is None,
                                       x["_timing"].first_t or 0.0, x["variant_id"]))
        dom_vol = g["_dominant"]
        suspicious = 0
        incomplete = False
        changes, exceptions = [], []

        for idx, v in enumerate(v_list):
            if state["db"] is not None:
                clock = _TimingAcc()
                for t, in state["db"].execute('SELECT observed FROM proof WHERE variant=?', (v["variant_id"],)):
                    clock.add(t)
            else:
                clock = v.pop("_timing")
            t_info = clock.summary()
            suspicious += int(v["suspicious"])
            incomplete |= v["scan_incomplete"]
            if isinstance(v["instances"], dict):
                v["instances"] = sorted(v["instances"].values(), key=lambda x: (x["launch_t"] is None, x["launch_t"] or 0, x["instance_id"]))
            for inst in v["instances"]:
                v["process_instances"] += int(inst["is_launch"])
                v["same_event_proofs"] += int(inst["how"] == "same event")
            v["explicit_ids"] = sorted(v["explicit_ids"])
            v["first_t"] = t_info["first_t"]
            v["last_t"] = t_info["last_t"]
            v["timing"] = t_info
            vol = volume(v)
            is_rare = rare_variant(vol, dom_vol)
            if is_rare:
                v["is_exception"] = True
                exceptions.append(v["variant_id"])
            if state["db"] is not None:
                variants_by_id.finish(v)
            if idx > 0 and (state["db"] is None or g["linked"] or is_rare or v["suspicious"]):
                changes.append(f"variant {v['variant_id']} ({vol}x)")

        timing = g["_timing"].summary()
        groups_out.append({
            "group_id": g_id,
            "executable": g["executable"],
            "template": g["template"],
            "host": g["host"],
            "caller": g["caller"],
            "supplied_identities": sorted(g["supplied_identities"]),
            "destination": g["destination"],
            "provenance": sorted(g["provenances"]),
            "linked": g["linked"],
            "observed_outcome": g["observed_outcome"],
            "attempts": g["attempts"],
            "executions": g["executions"],
            "records": g["records"],
            "witnesses": sorted(g["witnesses"]),
            "precision_pairs": g["precision_pairs"],
            "process_instances": len(g["_launch_instances"]),
            "same_event_proofs": len(g["_same_event"]),
            "distinct_commands": len(g["_fps"]),
            "dominant_volume": g["_dominant"],
            "scan_incomplete": incomplete,
            "suspicious_variants": suspicious,
            "exception_variants": len(exceptions),
            "first_t": timing["first_t"],
            "last_t": timing["last_t"],
            "span_s": timing["span_s"],
            "periodicity": timing["periodicity"],
            "cadence": timing["cadence"],
            "changes": changes,
            "exceptions": exceptions,
            "explicit_ids": sorted(g["explicit_ids"]),
            "variants": v_list,
        })

    groups_out.sort(key=lambda x: (-x["suspicious_variants"], -x["exception_variants"],
                                   -volume(x), x["group_id"]))
    return groups_out


def _attach_explicit_summaries(state, explicit_meta):
    """Attach compact command_summary to each explicit_targets row in place."""
    variants_by_id = state["variants"]
    linked_attempts_total = 0
    unresolved_attempts_total = 0
    explicit_links = []

    for ex_id, row in explicit_meta.items():
        linked_n = sum(int(c.get("count") or 0) for c in (row.get("commands") or ()))
        gap_n = sum(int(g.get("count") or 0) for g in (row.get("command_gaps") or ()))
        linked_attempts_total += linked_n
        unresolved_attempts_total += gap_n
        v_ids = sorted(state["ex_variants"].get(ex_id, ()))
        g_ids = sorted(state["ex_groups"].get(ex_id, ()))
        inst_n = len(state["ex_launch_instances"].get(ex_id, ()))
        same_n = len(state["ex_same_event"].get(ex_id, ()))
        fp_n = len(state["ex_fps"].get(ex_id, ()))
        susp_n = sum(1 for vid in v_ids if variants_by_id[vid]["suspicious"])
        exc_n = sum(1 for vid in v_ids if variants_by_id[vid]["is_exception"])
        gap_reasons = sorted({str(g.get("reason") or "") for g in (row.get("command_gaps") or ()) if g.get("reason")})
        parts = [f"{int(row.get('count') or 0):,} attempts"]
        if inst_n:
            parts.append(f"{inst_n:,} process instances")
        if same_n:
            parts.append(f"{same_n:,} same-event proof")
        if fp_n:
            parts.append(f"{fp_n:,} distinct commands")
        if gap_n:
            parts.append(f"{gap_n:,} unresolved")
        if susp_n:
            parts.append(f"{susp_n:,} suspicious")
        if exc_n:
            parts.append(f"{exc_n:,} exception")
        summary = {
            "explicit_id": ex_id,
            "attempts": int(row.get("count") or 0),
            "linked_attempts": linked_n,
            "unresolved_attempts": gap_n,
            "process_instances": inst_n,
            "same_event_proofs": same_n,
            "distinct_commands": fp_n,
            "group_ids": g_ids,
            "variant_ids": v_ids,
            "suspicious_variants": susp_n,
            "exception_variants": exc_n,
            "observed_outcome": ATTEMPT_ONLY_OUTCOME,
            "has_gaps": bool(gap_n or row.get("launch_history_gap")),
            "gap_reasons": gap_reasons,
            "unmatched_count": len(row.get("unmatched") or ()),
            "preview": " · ".join(parts),
        }
        row["command_summary"] = summary
        explicit_links.append(summary)
    return explicit_links, linked_attempts_total, unresolved_attempts_total


def build_command_evidence(ed, kerberos_analysis, out_eps=None, *, scrubber=None, cmask=None, proof_db=None) -> dict:
    """Build the canonical Stage A command_evidence model and attach compact command_summary to each
    kerberos_analysis['explicit_targets'] row in place."""
    ka = kerberos_analysis if isinstance(kerberos_analysis, dict) else {}
    exps = ka.get("explicit_targets") or []
    active_scrubber = scrubber or cmask
    explicit_meta = {}
    def keys(scope):
        return KeySet(proof_db, scope) if proof_db is not None else set()
    linked_refs = keys("refs")
    state = {
        "db": proof_db,
        "variants": VariantStore(proof_db) if proof_db is not None else {},
        "groups": {},
        "seen_obs": keys("obs"),
        "seen_launches": keys("launch"),
        "ex_variants": defaultdict(set),
        "ex_groups": defaultdict(set),
        "ex_fps": defaultdict(set),
        "ex_launch_instances": {},
        "ex_same_event": {},
    }

    for obs in _iter_explicit_observations(exps, explicit_meta, linked_refs):
        _ingest_observation(state, obs, active_scrubber)
    for row in exps:
        for proof in row.get("unmatched") or ():
            if proof.get("command"):
                proof["command"] = decode_and_mask_command(proof["command"], active_scrubber, process=row.get("process"))["command_masked"]
    for obs in _reconciled_actions(ed, linked_refs):
        _ingest_observation(state, obs, active_scrubber)
    for obs in _iter_linux_launches(ed):
        _ingest_observation(state, obs, active_scrubber)
    for obs in _iter_episode_commands(out_eps):
        _ingest_observation(state, obs, active_scrubber)

    groups_out = _finalize_groups(state)
    explicit_links, linked_attempts_total, unresolved_attempts_total = _attach_explicit_summaries(state, explicit_meta)
    distinct = (proof_db.execute('SELECT count(DISTINCT fp) FROM variants').fetchone()[0] if proof_db is not None
                else len({v["command_fp"] for v in state["variants"].values()}))

    return {
        "version": 1,
        "stats": {
            "groups": len(groups_out),
            "variants": len(state["variants"]),
            "distinct_commands": distinct,
            "linked_groups": sum(1 for g in groups_out if g["linked"]),
            "records": sum(g["records"] for g in groups_out),
            "unlinked_executions": sum(g["executions"] for g in groups_out if not g["linked"]),
            "unlinked_launches": sum(g["process_instances"] for g in groups_out if not g["linked"]),
            "linked_attempts": linked_attempts_total,
            "unresolved_attempts": unresolved_attempts_total,
            "suspicious_variants": sum(g["suspicious_variants"] for g in groups_out),
            "exception_variants": sum(g["exception_variants"] for g in groups_out),
        },
        "explicit_links": explicit_links,
        "groups": groups_out,
    }


WORKBOOK_COLS = [
    "Group ID", "Variant ID", "Linked", "Host", "Executable", "Caller", "Supplied Identity",
    "Destination", "Attempts", "Executions", "Process Instances", "Same-Event Proofs", "First (UTC)", "Last (UTC)",
    "Timing", "Suspicious", "Exception", "Provenance", "Masked Command", "Observed Outcome", "Explicit Refs",
    "Assessment Category", "Security Risk", "Malicious Likelihood", "Operational Abnormality",
    "Evidence Confidence", "Observed Impact", "Plausible Explanation", "Missing Evidence", "Unconfirmed Records",
]


def workbook_rows(command_evidence, command_db=None, protect=None):
    """Yield compact workbook rows from the canonical command_evidence model (no per-attempt duplication)."""
    from voyager.analyzers.anomalies.report import utc
    for g in (command_evidence or {}).get("groups") or ():
        a = g.get("assessment") or {}
        imp = a.get("observed_impact") or {}
        variants = g.get("variants") or ()
        if not variants and g.get("variant_count") and command_db is not None and protect is not None:
            # Apply the same deep mask as workspace.save, one omitted routine row at a time.
            from voyager import cred_seeds
            variants = (cred_seeds.mask_data(row, protect) for row in Variants(command_db, g["group_id"]))
        for v in variants:
            yield [
                g.get("group_id") or "",
                v.get("variant_id") or "",
                "yes" if v.get("linked") else "no",
                v.get("host") or "",
                v.get("executable") or "",
                v.get("caller") or "",
                v.get("supplied_identity") or "",
                v.get("destination") or "",
                int(v.get("attempts") or 0),
                int(v.get("executions") or 0),
                int(v.get("process_instances") or 0),
                int(v.get("same_event_proofs") or 0),
                utc(v.get("first_t")) if v.get("first_t") is not None else "",
                utc(v.get("last_t")) if v.get("last_t") is not None else "",
                (v.get("timing") or {}).get("cadence") or g.get("cadence") or "",
                ", ".join(v.get("suspicious_reasons") or ()) if v.get("suspicious") else "no",
                "yes" if v.get("is_exception") else "no",
                v.get("provenance") or "",
                v.get("command_masked") or "",
                v.get("observed_outcome") or "",
                ", ".join(v.get("explicit_ids") or ()),
                a.get("category") or "",
                a.get("security_risk") or "",
                a.get("malicious_likelihood") or "",
                a.get("operational_abnormality") or "",
                a.get("evidence_confidence") or "",
                imp.get("status") or "",
                a.get("most_plausible") or "",
                "; ".join(a.get("missing_evidence") or ()),
                int(v.get("records") or 0),
            ]
