"""Module 9, Mail Transport & Messaging (docs/modules/mail.md): built-in typed analyzer (4i) over
Mail family records (voyager/families/mail.py v3: 30-column CSV message tracking rows, split-subject
CSV tails, KV/JSON mail records, and Sendmail/MTA sm.* JSON).

Answers: where outbound external mail exfiltration occurred (`mail.exfil`), where envelope/header
sender spoofing occurred (`mail.spoofing`), where high-recipient phishing fan-out occurred
(`mail.fanout`), and where SMTP relay/rejection bursts occurred (`mail.relay_failure`). Correlates
multi-event mail lifecycles (`RECEIVE` -> `SEND`/`DELIVER`/`FAIL`/`DEFER`) per recipient in a
single disk-backed streaming pass using shared typed-module scaffolding (zero `fetchall()`).

Pinned public reuse:
- ocsf/ocsf-schema 8f2d17b: events/application/{email_activity,email_file_activity}.json
- elastic/integrations 3b8ed43: mail-transport / SMTP / message-tracking field mappings
- SigmaHQ/sigma & splunk/security_content 7cb440e: external exfil, spoofing, fan-out & relay-failure rules
"""
from __future__ import annotations

import json
import sqlite3
from collections import deque

from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record
from voyager.analyzers.mail.emit import (
    _ExfilBurstAgg,
    _FailBurstAgg,
    _evaluate_message,
)
from voyager.analyzers.mail.state import (
    EXFIL_BURST_BYTES,
    EXFIL_BURST_GAP,
    EXFIL_BURST_MIN,
    FAIL_BURST_GAP,
    FAIL_BURST_MIN,
    LIFECYCLE_GAP,
    _COMPATIBLE_EVENTS,
    _DELIVERY_EVENTS,
    _FAILURE_EVENTS,
    _LOCAL_MAILERS,
    _NEUTRAL_EVENTS,
    _SERVER_HANDIN_EVENTS,
    _MsgState,
    _base_domain,
    _clean_email,
    _client_host_of,
    _email_domain,
    _is_srs,
    _norm_id,
    _short_host,
    _split_emails,
    _status_disposition,
)
from voyager.analyzers.typed_common import (
    DEDUP_TABLES_SQL,
    GraphSink,
    ProofAgg,
    TypedScanMixin,
    detail_parts,
    int_or_none,
    ip,
    mask,
    record_obs_refs,
    refs_and_n,
    scan_temp_db,
)

# Order-independent, multiline-safe prefilter (A10: any non-alnum key separator + unquoted/quoted sm.*)
SHAPE = (
    r",(?:" + "|".join(sorted(_COMPATIBLE_EVENTS)) + r"),"
    r'|["\']?\b(?:event[^a-z0-9]?id|sender[^a-z0-9]?address|recipient[^a-z0-9]?address|'
    r'message[^a-z0-9]?id|network[^a-z0-9]?message[^a-z0-9]?id|return[^a-z0-9]?path|'
    r'message[^a-z0-9]?subject|recipient[^a-z0-9]?status|total[^a-z0-9]?bytes|'
    r'recipient[^a-z0-9]?count|directionality)["\']?\s*[=:]'
    r"|,(?:Incoming|Originating|Outgoing|Undefined),"
    r'|["\']sm["\']\s*:'
    r'|["\']?\bsm\.(?:qid|msgid|mailer|dsn|from|to|stat|sizeBytes|nrcpts)["\']?\s*[=:]'
    r"|,[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12},\d+(?:\.\d+){3}\s*$"
)

# Narrow unread_hint: explicit mail transport envelopes only
OWN = (
    r",(?:" + "|".join(sorted(_DELIVERY_EVENTS | _FAILURE_EVENTS | {"RECEIVE", "SUBMIT"})) + r"),"
    r'|["\']?\b(?:sender[^a-z0-9]?address|recipient[^a-z0-9]?address|network[^a-z0-9]?message[^a-z0-9]?id)["\']?\s*[=:]'
    r'|["\']sm["\']\s*:\s*\{'
    r'|["\']?\bsm\.(?:qid|msgid|dsn)["\']?\s*[=:]'
)


class MailAnalyzer(TypedScanMixin, Analyzer):
    name = "mail"
    title = "Mail Transport & Messaging"
    description = "Mail delivery correlation, outbound exfiltration, sender spoofing, phishing fan-out, and SMTP relay failures"
    listed = False
    consumes = {"mail": None}
    keeps = ("mail_delivery", "mail_anomaly")
    reads_fields = {
        "mail": (
            "time", "client_ip", "client_host", "server_ip", "server_host", "connector", "source",
            "event", "internal_id", "message_id", "network_message_id", "recipient", "recipient_status",
            "bytes", "recipient_count", "related_recipient", "subject", "sender", "return_path",
            "direction", "tenant", "original_client_ip", "original_server_ip", "traffic_type",
        ),
    }
    selection_version = 1
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without a timestamp for mail transport activity"

    @staticmethod
    def _route(f: dict) -> tuple[str | None, str]:
        ev = str(f.get("event") or "").strip().upper()
        st = str(f.get("recipient_status") or "").strip()
        if ev in _FAILURE_EVENTS or (ev in _DELIVERY_EVENTS and _status_disposition(st, is_mta=False) in ("perm_fail", "defer")):
            return "mail_anomaly", "fail"
        if ev in _DELIVERY_EVENTS:
            return "mail_delivery", "deliver"
        if ev in _NEUTRAL_EVENTS:
            return "mail_delivery", "neutral"
        if not ev:
            s = _clean_email(str(f.get("sender") or ""))
            rp = _clean_email(str(f.get("return_path") or ""))
            if s and rp and not _is_srs(rp):
                sb, rb = _base_domain(_email_domain(s)), _base_domain(_email_domain(rp))
                if sb and rb and sb != rb:
                    return "mail_anomaly", "tail"
        return None, ""

    def wants(self, r):
        if not super().wants(r):
            return False
        kind, _ = self._route(r["fields"])
        return kind is not None

    def compatible_in_store(self, con) -> bool:
        """Positive evidence check in mapper.db for scoped additive top-up."""
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "kind_fam" not in have:
            return False
        for (act,) in con.execute("SELECT DISTINCT action FROM kind_fam WHERE fam='mail'"):
            if (act or "").strip().upper() in _COMPATIBLE_EVENTS:
                return True
        return False

    def observe(self, con, run, r):
        f = r["fields"]
        kind, sub = self._route(f)
        if kind is None:
            return False
        if r["t"] is None:
            return "lacking"

        ev = str(f.get("event") or "").strip().upper()
        src = r.get("src") or {}
        is_mta = any(str(v).startswith("sm.") for v in src.values())
        sender = _clean_email(str(f.get("sender") or ""))
        return_path = _clean_email(str(f.get("return_path") or ""))
        rcpts = _split_emails(str(f.get("recipient") or "") + ";" + str(f.get("related_recipient") or ""))
        cip = ip(f.get("original_client_ip")) or ip(f.get("client_ip"))
        mid = mask(f.get("message_id"))
        nid = mask(f.get("network_message_id"))
        iid = mask(f.get("internal_id"))

        keys = {
            "principal": (sender or cip).lower() or None,
            "request": self.scoped(con, "mail", nid or mid or iid) if (nid or mid or iid) else None,
            "object": self.scoped(con, "email", rcpts[0]) if rcpts else None,
        }
        body = {
            "t": r["t"], "idx": r["idx"], "st": r["st"], "host": mask(r.get("host")),
            "rec": _record(r), "sub": sub, "event": ev, "is_mta": is_mta,
            "sender": mask(sender) if sender else "",
            "return_path": mask(return_path) if return_path else "",
            "recipients": [mask(x) for x in rcpts],
            "recipient_count": int_or_none(f.get("recipient_count"), nonneg=True),
            "bytes": int_or_none(f.get("bytes"), nonneg=True),
            "direction": str(f.get("direction") or "").strip(),
            "client_ip": ip(f.get("client_ip")),
            "original_client_ip": ip(f.get("original_client_ip")),
            "server_ip": ip(f.get("server_ip")),
            "original_server_ip": ip(f.get("original_server_ip")),
            "client_host": mask(f.get("client_host")),
            "server_host": mask(f.get("server_host")),
            "message_id": mid, "network_message_id": nid, "internal_id": iid,
            "subject": mask(f.get("subject")),
            "connector": mask(f.get("connector")),
            "tenant": mask(f.get("tenant")),
            "recipient_status": mask(f.get("recipient_status")),
            "source": mask(f.get("source")),
            "traffic_type": mask(f.get("traffic_type")),
        }
        self.keep(con, run, r, kind, body, keys)
        return True

    def _build_db(self, db: sqlite3.Connection, entities_dir) -> tuple[set[str], set[str], set[str]]:
        """Spool deduplicated observations into an indexed temp SQLite DB; return (org_domains, host_domains, mail_servers)."""
        db.executescript(
            "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, sub TEXT, corr_key TEXT, idx TEXT, st TEXT, "
            "host TEXT, net_id TEXT, msg_id TEXT, int_id TEXT, t REAL, rec TEXT, seq INTEGER, body TEXT);"
            + DEDUP_TABLES_SQL +
            "CREATE TABLE id_map(idx TEXT, st TEXT, host TEXT, int_id TEXT, t REAL, corr_key TEXT);"
            "CREATE TABLE egress_msg(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, sender TEXT, "
            "t REAL, bytes INTEGER, client_ip TEXT, client_hosts TEXT, ext_rcpts TEXT, was_single INTEGER, refs TEXT);"
            "CREATE TABLE bulk_spoof(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, s_base TEXT, "
            "r_base TEXT, t REAL, sender TEXT, return_path TEXT, client_ip TEXT, client_hosts TEXT, refs TEXT);"
            "CREATE TABLE fail_evt(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, host TEXT, "
            "grp_ip TEXT, grp_sender TEXT, dedup_key TEXT, t REAL, chost TEXT, status TEXT, refs TEXT, "
            "UNIQUE(idx, st, host, dedup_key));"
            "CREATE INDEX idx_id_map ON id_map(idx, st, host, int_id, t);"
            "CREATE INDEX idx_corr ON grp(corr_key, t, seq);"
            "CREATE INDEX idx_egress ON egress_msg(idx, st, sender, t, id);"
            "CREATE INDEX idx_bspoof ON bulk_spoof(idx, st, s_base, r_base, t, id);"
            "CREATE INDEX idx_fail ON fail_evt(idx, st, host, grp_ip, grp_sender, t, id);"
        )
        org_domains: set[str] = set()
        host_domains: set[str] = set()
        mail_servers: set[str] = set()
        seq = 0
        for o in self.observations(entities_dir):
            seq += 1
            okind, b = o["kind"], o["body"]
            self._collect_org_and_servers(b, org_domains, host_domains, mail_servers)
            nid, mid, iid = _norm_id(b["network_message_id"]), _norm_id(b["message_id"]), _norm_id(b["internal_id"])
            if nid:
                ckey = f"net\x1f{b['idx']}\x1f{b['st']}\x1f{nid}"
            elif mid and mid != iid:
                ckey = f"msg\x1f{b['idx']}\x1f{b['st']}\x1f{mid}"
            elif iid:
                ckey = f"int\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{iid}"
            else:
                ckey = f"rec\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            k = f"{okind}\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            db.execute(
                "INSERT OR IGNORE INTO grp(k, kind, sub, corr_key, idx, st, host, net_id, msg_id, int_id, "
                "t, rec, seq, body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (k, okind, b["sub"], ckey, b["idx"], b["st"], b["host"], nid, mid, iid,
                 b["t"], b["rec"], seq, json.dumps(b, sort_keys=True)),
            )
            record_obs_refs(db, k, o["eid"], o["ref"])

        db.execute(
            "INSERT INTO id_map(idx, st, host, int_id, t, corr_key) "
            "SELECT idx, st, host, int_id, t, corr_key FROM grp "
            "WHERE int_id != '' AND (corr_key LIKE 'net\x1f%' OR corr_key LIKE 'msg\x1f%')"
        )
        upd = db.cursor()
        for k_row, idx, st, host, int_id, t in db.execute(
            "SELECT k, idx, st, host, int_id, t FROM grp WHERE corr_key LIKE 'int\x1f%'"
        ):
            hit = upd.execute(
                "SELECT corr_key FROM id_map "
                "WHERE idx = ? AND st = ? AND host = ? AND int_id = ? AND ABS(t - ?) <= ? "
                "ORDER BY ABS(t - ?) ASC LIMIT 1",
                (idx, st, host, int_id, t, LIFECYCLE_GAP, t),
            ).fetchone()
            if hit:
                upd.execute("UPDATE grp SET corr_key = ? WHERE k = ?", (hit[0], k_row))
        return org_domains, host_domains, mail_servers

    @staticmethod
    def _collect_org_and_servers(b: dict, org_domains: set[str], host_domains: set[str],
                                 mail_servers: set[str]) -> None:
        """Collect mail-address org domains, logging-host inbound-only domains (A21), and mail server short names (#225)."""
        d = b["direction"]
        if d in ("Originating", "Outgoing") and b["sender"]:
            if bd := _base_domain(_email_domain(b["sender"])):
                org_domains.add(bd)
        elif d == "Incoming" or b["connector"].strip().lower() in _LOCAL_MAILERS:
            for r in b["recipients"]:
                if bd := _base_domain(_email_domain(r)):
                    org_domains.add(bd)
        h = b["host"]
        if h and not ip(h):
            mail_servers.add(_short_host(h))
            if "." in h:
                if bd := _base_domain(h):
                    host_domains.add(bd)
        sh = b["server_host"]
        if sh and not ip(sh) and (b["event"] in _SERVER_HANDIN_EVENTS or d == "Incoming"):
            mail_servers.add(_short_host(sh))

    def _pass_messages(self, db: sqlite3.Connection, sink: GraphSink,
                       org_domains: set[str], host_domains: set[str], mail_servers: set[str]) -> None:
        """Stream correlated message lifecycles in (corr_key, t, seq) order (#220, #223, #225)."""
        cur_ckey = None
        state = _MsgState()
        for k, ckey, body_s in db.execute("SELECT k, corr_key, body FROM grp ORDER BY corr_key, t, seq"):
            b = json.loads(body_s)
            refs, _ = refs_and_n(db, k, count_once=True)
            if ckey != cur_ckey or (state.t1 is not None and (b["t"] - state.t1) > LIFECYCLE_GAP):
                _evaluate_message(db, sink, state, org_domains, host_domains)
                state = _MsgState()
                cur_ckey = ckey
            state.add(b, refs, ckey, mail_servers)

            ev = b["event"]
            st_s = b["recipient_status"]
            is_fail = ev in _FAILURE_EVENTS or _status_disposition(st_s, is_mta=bool(b.get("is_mta"))) in ("perm_fail", "defer")
            if is_fail:
                cip = (b["original_client_ip"] or b["client_ip"]).lower()
                snd = b["sender"].lower()
                if cip or snd:
                    ch = _client_host_of(b, mail_servers)
                    rcpts = b["recipients"] or [""]
                    refs_json = json.dumps([list(r) for r in refs])
                    for rc in rcpts:
                        # A4 (#223): failure row counted once per (message id, recipient)
                        dkey = f"{ckey}\x1f{rc.lower()}" if not ckey.startswith("rec\x1f") else f"{k}\x1f{rc.lower()}"
                        db.execute(
                            "INSERT OR IGNORE INTO fail_evt(idx, st, host, grp_ip, grp_sender, dedup_key, t, chost, status, refs) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (b["idx"], b["st"], b["host"], cip, snd, dkey, b["t"], ch, st_s, refs_json),
                        )
        _evaluate_message(db, sink, state, org_domains, host_domains)

    @staticmethod
    def _pass_bulk_spoof(db: sqlite3.Connection, sink: GraphSink) -> None:
        """Emit one low-severity disk-aggregated finding per (source, sender_base, return_path_base) (#222, #224, A20)."""
        if not sink.want_findings:
            return
        cur_key = None
        agg: dict | None = None

        def _flush():
            nonlocal agg
            if agg is None:
                return
            idx, st, sb, rb = agg["key"]
            n = agg["count"]
            tparts = [
                ("text", "Sender/return-path domain mismatch: "),
                ("domain", sb), ("text", " vs "), ("domain", rb),
                ("text", f" ({n}x)"),
            ]
            detail, dparts = detail_parts([
                ("domain", "sender domain ", sb),
                ("domain", "return-path domain ", rb),
                ("account", "sample sender ", agg["sender"]),
                ("email", "sample return-path ", agg["rp"]),
                ("ip", "from ", agg["ip"]),
            ])
            sink.add_finding({
                "rule": "mail.spoofing", "severity": "low", "outcome": "unknown",
                "title": "".join(t for _, t in tparts), "title_parts": tparts,
                "t0": agg["proof"].t0, "t1": agg["proof"].t1, "count": n,
                "accounts": [agg["sender"]] if agg["sender"] else [],
                "addresses": [agg["ip"]] if agg["ip"] else [],
                "hosts": agg["hosts"], "idx": idx, "st": st,
                "criterion": "non-impersonating sender/return-path domain mismatch aggregated per domain pair",
                "detail": detail, "detail_parts": dparts,
                "values": {"domain": [sb, rb]},
                "proof": agg["proof"].to_proof("aggregated sender/return-path mismatch records"),
            })
            agg = None

        for idx, st, sb, rb, t, sender, rp, cip, chosts_s, refs_s in db.execute(
            "SELECT idx, st, s_base, r_base, t, sender, return_path, client_ip, client_hosts, refs "
            "FROM bulk_spoof ORDER BY idx, st, s_base, r_base, t, id"
        ):
            gkey = (idx, st, sb, rb)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
                agg = {"key": gkey, "count": 0, "sender": sender, "rp": rp, "ip": cip,
                       "hosts": [], "hosts_seen": set(), "proof": ProofAgg()}
            agg["count"] += 1
            for h in json.loads(chosts_s):
                if h not in agg["hosts_seen"]:
                    agg["hosts_seen"].add(h)
                    agg["hosts"].append(h)
            agg["proof"].add(idx, st, t, [tuple(x) for x in json.loads(refs_s)], default_src="mail")
        _flush()

    @staticmethod
    def _pass_exfil_bursts(db: sqlite3.Connection, sink: GraphSink) -> None:
        """O(N)-amortized rolling 3600s outbound volume burst using running ProofAgg only (#224, A9, A17)."""
        cur_key = None
        win: deque[tuple[float, int]] = deque()
        win_bytes = 0
        unpromoted: deque[tuple] = deque()
        active: _ExfilBurstAgg | None = None

        def _flush():
            nonlocal win_bytes, active
            if active is not None:
                active.emit(sink)
                active = None
            win.clear()
            win_bytes = 0
            unpromoted.clear()

        for idx, st, sender, t, nbytes, cip, chosts_s, rcpts_s, was_single, refs_s in db.execute(
            "SELECT idx, st, sender, t, bytes, client_ip, client_hosts, ext_rcpts, was_single, refs "
            "FROM egress_msg ORDER BY idx, st, sender, t, id"
        ):
            gkey = (idx, st, sender)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            item = (t, nbytes, cip, json.loads(chosts_s), json.loads(rcpts_s), bool(was_single),
                    [tuple(x) for x in json.loads(refs_s)])
            if active is not None and (t - active.last_t) > EXFIL_BURST_GAP:
                active.emit(sink)
                active = None
            while win and (t - win[0][0]) > EXFIL_BURST_GAP:
                _, old_b = win.popleft()
                win_bytes -= old_b
            while unpromoted and (t - unpromoted[0][0]) > EXFIL_BURST_GAP:
                unpromoted.popleft()
            win.append((t, nbytes))
            win_bytes += nbytes
            unpromoted.append(item)
            if len(win) >= EXFIL_BURST_MIN and win_bytes >= EXFIL_BURST_BYTES:
                if active is None:
                    active = _ExfilBurstAgg(idx, st, sender)
                while unpromoted:
                    active.add(unpromoted.popleft(), sink)
        _flush()

    @staticmethod
    def _pass_relay_failures(db: sqlite3.Connection, sink: GraphSink) -> None:
        """O(N)-amortized rolling 3600s SMTP failure burst using running ProofAgg only (#224)."""
        if not sink.want_findings:
            return
        cur_key = None
        win: deque[float] = deque()
        unpromoted: deque[tuple] = deque()
        active: _FailBurstAgg | None = None

        def _flush():
            nonlocal active
            if active is not None:
                active.emit(sink)
                active = None
            win.clear()
            unpromoted.clear()

        for idx, st, host, grp_ip, grp_sender, t, chost, status, refs_s in db.execute(
            "SELECT idx, st, host, grp_ip, grp_sender, t, chost, status, refs "
            "FROM fail_evt ORDER BY idx, st, host, grp_ip, grp_sender, t, id"
        ):
            gkey = (idx, st, host, grp_ip, grp_sender)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            item = (t, grp_ip, grp_sender, chost, status, [tuple(x) for x in json.loads(refs_s)])
            if active is not None and (t - active.last_t) > FAIL_BURST_GAP:
                active.emit(sink)
                active = None
            while win and (t - win[0]) > FAIL_BURST_GAP:
                win.popleft()
            while unpromoted and (t - unpromoted[0][0]) > FAIL_BURST_GAP:
                unpromoted.popleft()
            win.append(t)
            unpromoted.append(item)
            if len(win) >= FAIL_BURST_MIN:
                if active is None:
                    active = _FailBurstAgg(idx, st)
                while unpromoted:
                    active.add(unpromoted.popleft())
        _flush()

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        def _run(db: sqlite3.Connection, sink: GraphSink):
            org_domains, host_domains, mail_servers = self._build_db(db, entities_dir)
            self._pass_messages(db, sink, org_domains, host_domains, mail_servers)
            self._pass_bulk_spoof(db, sink)
            self._pass_exfil_bursts(db, sink)
            self._pass_relay_failures(db, sink)
        return scan_temp_db("sv-mail-", _run, want_findings=want_findings, want_facts=want_facts)


ANALYZER = MailAnalyzer()
