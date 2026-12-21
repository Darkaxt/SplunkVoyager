"""Module 10, Firewall, IPS & Non-DNS Flows (docs/modules/firewall.md): built-in typed analyzer (4i)
over Network v5 records (voyager/families/network.py: firewall KV/CEF/JSON/text session logs, IPS
and domain threat-object alerts, martian drops, address-policy blocks, and Zeek connection logs).

Answers: where IPS/threat alerts fired (`firewall.threat_alert`), where vertical port scans or
horizontal host sweeps ran (`firewall.port_scan`), where blocked-egress/policy-denial bursts
occurred (`firewall.deny_burst`), and where outbound external direct-IP flows bypassed DNS
(`firewall.direct_ip_flow`, emitted only when DNS telemetry exists and sharing Module 2 `dns`'s
exact flow clock and ownership semantics).

Pinned public reuse:
- ocsf/ocsf-schema 8f2d17b: events/network/network_activity.json, events/findings/detection_finding.json
- zeek/zeek 8cef11e: scripts/base/protocols/conn/main.zeek (conn_state scan/refused vs established)
- elastic/integrations 3b8ed43 & SigmaHQ/sigma: firewall/IDS action, threat, and port-scan rules
"""
from __future__ import annotations

import json
import sqlite3
from collections import OrderedDict, deque
from pathlib import Path

from voyager.analyzers import dns as dns_mod
from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record
from voyager.analyzers.firewall.common import (
    DENY_BURST_GAP,
    DENY_BURST_MIN,
    DIRECT_FLOW_GAP,
    SCAN_GAP,
    SCAN_MIN,
    DnsAnswerLookup,
    _canonical_port,
    _classify,
    _safe_counter,
)
from voyager.analyzers.firewall.emit import (
    _DenyBurstAgg,
    _DirectFlowAgg,
    _ScanAgg,
    _emit_threat_alert,
)
from voyager.analyzers.typed_common import (
    DEDUP_TABLES_SQL,
    SQLITE_INT_MAX,
    GraphSink,
    TypedScanMixin,
    ip,
    mask,
    record_obs_refs,
    refs_and_n,
    scan_temp_db,
)

# Order-independent, multiline-safe, linear-time prefilter (#236, #237 — zero unrestricted \S+!)
# Covers all Network src_ip aliases (KV/JSON/XML incl. saddr, id.orig_h, id_orig_h, source-address) and text forms.
SHAPE = (
    r'\b(?:saddr|src|source|id[^a-z0-9]?orig[^a-z0-9]?h|orig[^a-z0-9]?h)(?:[^a-z0-9]?(?:ip|addr|address))?["\']?\s*[=:>]\s*["\']?[0-9a-f.:[\]]{3,60}'
    r'|<(?:[a-z0-9_.-]{1,32}:)?(?:saddr|src|source|id[^a-z0-9]?orig[^a-z0-9]?h|orig[^a-z0-9]?h)(?:[^a-z0-9]?(?:ip|addr|address))?[\s/>]'
    r'|\bsrc\s+[0-9a-f.:[\]]{3,60}\s+sport\s+\d{1,5}\b'
    r'|\bsession\s+(?:created|closed|denied)\b'
    r'|\bfrom\s+[0-9a-f.:[\]]{3,60}\s+to\s+[0-9a-f.:[\]]{3,60}'
    r'|\[\d{1,5}\]\s+to\s+[0-9a-f.:[\]]{3,60}\[\d{1,5}\]'
    r'|\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?::\d{1,5})?\s+to\s+[0-9]{1,3}(?:\.[0-9]{1,3}){3}'
    r'|\bclient=[0-9a-f.:[\]]{3,60},?\s+local='
    r'|\bIP\s+[0-9a-f.:[\]]{3,60}\s+is\s+in\b'
    r'|\bmartian\s+source\s+[0-9a-f.:[\]]{3,60}\s+from\s+[0-9a-f.:[\]]{3,60}'
    r'|\bthreat_object_type["\']?\s*[=:>]'
    r'|"(?:source|destination)"\s*:\s*\{'
)

# Narrow unread_hint: explicit firewall/IPS/flow envelopes only (bounded tokens)
OWN = (
    r'\bsession\s+(?:created|closed|denied)\b'
    r'|\bmartian\s+source\s+[0-9a-f.:[\]]{3,60}\s+from\s+[0-9a-f.:[\]]{3,60}'
    r'|\bthreat_object_type["\']?\s*[=:]'
    r'|\bconn_state["\']?\s*[=:]'
    r'|\b(?:saddr|src(?:_?ip|_addr)?)=[^\s]{1,64}[\s\S]{0,120}\b(?:daddr|dst(?:_?ip|_addr)?)='
)


class FirewallAnalyzer(TypedScanMixin, Analyzer):
    name = "firewall"
    title = "Firewall, IPS & Non-DNS Flows"
    description = "Firewall/IPS threat alerts, denied-egress bursts, port/host scans, and direct-IP flows without DNS"
    listed = False
    consumes = {"network": None}
    keeps = ("fw_alert", "fw_deny_burst", "direct_ip_flow")
    reads_fields = {
        "network": (
            "time", "src_ip", "dest_ip", "src_port", "dest_port", "protocol", "action", "bytes",
            "rule", "user", "dns_type", "dns_rcode", "domain", "request_count",
            "threat_object_type", "risk_score", "direction", "service",
            "src_bytes", "dest_bytes", "src_payload_bytes", "dest_payload_bytes",
            "dest_packets", "conn_state", "conn_history",
        ),
    }
    selection_version = 1
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without a timestamp or source IP for firewall/flow activity"

    def wants(self, r):
        if not super().wants(r):
            return False
        return _classify(r["fields"]) is not None

    def compatible_in_store(self, con) -> bool:
        """Positive evidence check in mapper.db for scoped additive top-up."""
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "kind_fam" not in have:
            return False
        for (fields_s,) in con.execute("SELECT fields FROM kind_fam WHERE fam='network'"):
            if not fields_s:
                continue
            try:
                f = json.loads(fields_s)
            except (TypeError, ValueError):
                continue
            if isinstance(f, dict) and _classify(f) is not None:
                return True
        return False

    def observe(self, con, run, r):
        f = r["fields"]
        cls = _classify(f)
        if cls is None:
            return False
        t = dns_mod.effective_flow_time(f, r["t"])
        if t is None:
            return "lacking"

        src_ip, dst_ip = ip(f.get("src_ip")), ip(f.get("dest_ip"))
        user, dom, rule = mask(f.get("user")), mask(f.get("domain")), mask(f.get("rule"))
        keys = {
            "principal": (user or src_ip).lower() or None,
            "object": self.scoped(con, "ip", dst_ip) if dst_ip else (self.scoped(con, "domain", dom) if dom else None),
        }
        sb = _safe_counter(f.get("src_bytes"))
        if sb is None:
            sb = _safe_counter(f.get("src_payload_bytes"))
        db_b = _safe_counter(f.get("dest_bytes"))
        if db_b is None:
            db_b = _safe_counter(f.get("dest_payload_bytes"))
        raw_tot = _safe_counter(f.get("bytes"))
        if raw_tot is not None:
            tot_b: int | None = raw_tot
        elif sb is not None or db_b is not None:
            s_val = (sb or 0) + (db_b or 0)
            tot_b = s_val if s_val <= SQLITE_INT_MAX else None
        else:
            tot_b = None

        body = {
            "t": t, "idx": r["idx"], "st": r["st"], "host": mask(r.get("host")),
            "rec": _record(r), "sub": cls["sub"],
            "is_alert": cls["is_alert"], "is_deny": cls["is_deny"],
            "is_scan": cls["is_scan"], "is_direct_ip": cls["is_direct_ip"],
            "src_ip": src_ip, "dest_ip": dst_ip,
            "src_port": str(f.get("src_port") or "").strip(),
            "dest_port": str(f.get("dest_port") or "").strip(),
            "protocol": mask(f.get("protocol")), "action": mask(f.get("action")),
            "rule": rule, "user": user, "domain": dom, "service": mask(f.get("service")),
            "direction": str(f.get("direction") or "").strip(),
            "conn_state": str(f.get("conn_state") or "").strip(),
            "conn_history": str(f.get("conn_history") or "").strip(),
            "threat_object_type": mask(f.get("threat_object_type")),
            "risk_score": str(f.get("risk_score") or "").strip(),
            "request_count": str(f.get("request_count") or "").strip(),
            "bytes": tot_b, "src_bytes": sb, "dest_bytes": db_b,
            "dest_packets": _safe_counter(f.get("dest_packets")),
        }
        self.keep(con, run, r, cls["kind"], body, keys)
        return True

    def _load_dns_answers(self, db: sqlite3.Connection, entities_dir) -> bool:
        """Stream Module 2 (`dns`) answer intervals (including client identity) into temp `dns_ans` (#231, #238)."""
        mp = Path(entities_dir) / "mapper.db"
        if not mp.is_file():
            return False
        mcon = sqlite3.connect(str(mp))
        count = 0
        try:
            have = {r[0] for r in mcon.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "an_obs" not in have:
                return False
            for (body_s,) in mcon.execute("SELECT body FROM an_obs WHERE analyzer='dns' AND kind='dns_answer'"):
                try:
                    b = json.loads(body_s)
                except (TypeError, ValueError):
                    continue
                t0 = b.get("answered")
                client = ip(b.get("client"))
                if t0 is None or not client:
                    continue
                for ans in b.get("answers") or ():
                    if not ans:
                        continue
                    ip_s = ip(ans[0])
                    if not ip_s:
                        continue
                    ttl = ans[1] if len(ans) > 1 else None
                    t1 = dns_mod.answer_end(float(t0), ttl)
                    db.execute("INSERT INTO dns_ans(ip, client, t0, t1) VALUES (?,?,?,?)",
                               (ip_s, client, float(t0), t1))
                    count += 1
        finally:
            mcon.close()
        return count > 0

    def _build_db(self, db: sqlite3.Connection, entities_dir) -> bool:
        """Spool deduplicated observations into an indexed temp SQLite DB; return whether DNS telemetry exists."""
        db.executescript(
            "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, sub TEXT, "
            "is_alert INTEGER, is_deny INTEGER, is_scan INTEGER, is_direct INTEGER, "
            "idx TEXT, st TEXT, src_ip TEXT, dest_ip TEXT, dest_port TEXT, "
            "user TEXT, rule TEXT, conn_state TEXT, bytes INTEGER, t REAL, rec TEXT, seq INTEGER, body TEXT);"
            + DEDUP_TABLES_SQL +
            "CREATE TABLE dns_ans(ip TEXT, client TEXT, t0 REAL, t1 REAL);"
            "CREATE TABLE vscan_win(idx TEXT, st TEXT, src_ip TEXT, dest_ip TEXT, t0 REAL, t1 REAL);"
            "CREATE INDEX idx_alert ON grp(is_alert, idx, st, t, seq);"
            "CREATE INDEX idx_vscan ON grp(idx, st, src_ip, dest_ip, t, seq);"
            "CREATE INDEX idx_hscan ON grp(idx, st, src_ip, dest_port, t, seq);"
            "CREATE INDEX idx_direct ON grp(is_direct, dest_ip, idx, st, src_ip, sub, t, seq);"
            "CREATE INDEX idx_dns ON dns_ans(ip, t0, t1);"
            "CREATE INDEX idx_vsw ON vscan_win(idx, st, src_ip, dest_ip, t0, t1);"
        )
        seq = 0
        for o in self.observations(entities_dir):
            seq += 1
            okind, b = o["kind"], o["body"]
            # Backward-compatible flags for any pre-existing stored observations
            is_alert = int(b.get("is_alert", okind == "fw_alert"))
            is_deny = int(b.get("is_deny", okind == "fw_deny_burst" and b.get("sub") == "deny"))
            is_scan = int(b.get("is_scan", okind == "fw_deny_burst" and b.get("sub") == "scan_state"))
            is_direct = int(b.get("is_direct_ip", okind == "direct_ip_flow"))
            cport = _canonical_port(b.get("dest_port"))
            b_bytes = _safe_counter(b.get("bytes"))
            k = f"{okind}\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            db.execute(
                "INSERT OR IGNORE INTO grp(k, kind, sub, is_alert, is_deny, is_scan, is_direct, "
                "idx, st, src_ip, dest_ip, dest_port, user, rule, conn_state, bytes, t, rec, seq, body) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (k, okind, b["sub"], is_alert, is_deny, is_scan, is_direct,
                 b["idx"], b["st"], b["src_ip"], b["dest_ip"], cport,
                 b["user"], b["rule"], b["conn_state"], b_bytes, b["t"], b["rec"], seq,
                 json.dumps(b, sort_keys=True) if is_alert else ""),
            )
            record_obs_refs(db, k, o["eid"], o["ref"])
        return self._load_dns_answers(db, entities_dir)

    def _pass_alerts(self, db: sqlite3.Connection, sink: GraphSink) -> None:
        """Stream IPS/threat/martian alerts in chronological order (counted once per unique event: #223)."""
        for k, body_s in db.execute("SELECT k, body FROM grp WHERE is_alert = 1 ORDER BY idx, st, t, seq"):
            refs, _ = refs_and_n(db, k, count_once=True)
            _emit_threat_alert(sink, json.loads(body_s), refs)

    def _pass_scans(self, db: sqlite3.Connection, sink: GraphSink, *, horizontal: bool) -> None:
        """O(N) lazy disk-spooled rolling 3600s vertical/horizontal scan with unified (t, seq) watermark (#242, #244)."""
        if not sink.want_findings:
            return
        grp_col, tgt_col = ("dest_port", "dest_ip") if horizontal else ("dest_ip", "dest_port")
        q = (
            f"SELECT k, idx, st, src_ip, {grp_col}, {tgt_col}, user, rule, conn_state, t, seq FROM grp "
            f"WHERE (is_deny = 1 OR is_scan = 1) AND dest_ip != '' AND dest_port != '' "
            f"ORDER BY idx, st, src_ip, {grp_col}, t, seq"
        )
        prom_q = (
            f"SELECT k, {tgt_col}, user, rule, conn_state, t FROM grp "
            f"WHERE (is_deny = 1 OR is_scan = 1) AND dest_ip != '' AND dest_port != '' "
            f"AND idx = ? AND st = ? AND src_ip = ? AND {grp_col} = ? "
            f"AND (t, seq) > (?, ?) AND (t, seq) < (?, ?) ORDER BY t, seq"
        )
        prom = db.cursor()
        cur_key = None
        latest_tgt: OrderedDict[str, float] = OrderedDict()
        active: _ScanAgg | None = None
        wm: tuple[float, int] | None = None
        prev: tuple[float, int] | None = None

        def _flush():
            nonlocal active, wm, prev
            if active is not None:
                active.emit(sink, db)
                active = None
            latest_tgt.clear()
            wm = None
            prev = None

        for k, idx, st, src_ip, grp_val, tgt_val, user, rule, cs, t, seq in db.execute(q):
            gkey = (idx, st, src_ip, grp_val)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            latest_tgt[tgt_val] = t
            latest_tgt.move_to_end(tgt_val)
            while latest_tgt:
                old_k, old_t = next(iter(latest_tgt.items()))
                if (t - old_t) > SCAN_GAP:
                    del latest_tgt[old_k]
                else:
                    break
            if len(latest_tgt) >= SCAN_MIN:
                if active is not None and (t - active.last_t) > SCAN_GAP:
                    active.emit(sink, db)
                    active = None
                if active is None:
                    active = _ScanAgg(idx, st, src_ip, grp_val, horizontal=horizontal)
                if wm is None or wm != prev:
                    lo = (t - SCAN_GAP, -1)
                    if wm is not None and wm > lo:
                        lo = wm
                    for pk, ptgt, puser, prule, pcs, pt in prom.execute(
                        prom_q, (idx, st, src_ip, grp_val, lo[0], lo[1], t, seq),
                    ):
                        refs, _ = refs_and_n(db, pk, count_once=True)
                        active.add(pt, ptgt, puser, prule, pcs, refs)
                refs, _ = refs_and_n(db, k, count_once=True)
                active.add(t, tgt_val, user, rule, cs, refs)
                wm = (t, seq)
            prev = (t, seq)
        _flush()

    @staticmethod
    def _vscan_intervals(db: sqlite3.Connection, idx: str, st: str, src_ip: str, dst_ip: str) -> list[tuple[float, float]]:
        merged: list[list[float]] = []
        for t0, t1 in db.execute(
            "SELECT t0, t1 FROM vscan_win WHERE idx=? AND st=? AND src_ip=? AND dest_ip=? ORDER BY t0, t1",
            (idx, st, src_ip, dst_ip),
        ):
            if not merged or t0 > merged[-1][1]:
                merged.append([t0, t1])
            elif t1 > merged[-1][1]:
                merged[-1][1] = t1
        return [(a, b) for a, b in merged]

    def _pass_deny_bursts(self, db: sqlite3.Connection, sink: GraphSink) -> None:
        """O(N) lazy rolling 3600s policy-denial burst with continuous threshold, disjoint splitting & (t, seq) watermark (#234, #242, #243)."""
        if not sink.want_findings:
            return
        prom_q = (
            "SELECT k, dest_port, user, rule, t FROM grp "
            "WHERE is_deny = 1 AND idx = ? AND st = ? AND src_ip = ? AND dest_ip = ? "
            "AND (t, seq) > (?, ?) AND (t, seq) < (?, ?) ORDER BY t, seq"
        )
        prom = db.cursor()
        cur_key = None
        vscans: list[tuple[float, float]] = []
        vi = 0
        win_ts: deque[float] = deque()
        active: _DenyBurstAgg | None = None
        wm: tuple[float, int] | None = None
        prev: tuple[float, int] | None = None

        def _flush():
            nonlocal active, wm, prev, vi
            if active is not None:
                active.emit(sink)
                active = None
            win_ts.clear()
            wm = None
            prev = None
            vi = 0

        for k, idx, st, src_ip, dst_ip, dest_port, user, rule, t, seq in db.execute(
            "SELECT k, idx, st, src_ip, dest_ip, dest_port, user, rule, t, seq FROM grp "
            "WHERE is_deny = 1 ORDER BY idx, st, src_ip, dest_ip, t, seq"
        ):
            gkey = (idx, st, src_ip, dst_ip)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
                vscans = self._vscan_intervals(db, idx, st, src_ip, dst_ip) if dst_ip else []
            while vi < len(vscans) and vscans[vi][1] < t:
                vi += 1
            if vi < len(vscans) and vscans[vi][0] <= t <= vscans[vi][1]:
                if active is not None:
                    active.emit(sink)
                    active = None
                win_ts.clear()
                wm = (t, seq)
                prev = (t, seq)
                continue
            while win_ts and (t - win_ts[0]) > DENY_BURST_GAP:
                win_ts.popleft()
            win_ts.append(t)
            if len(win_ts) > DENY_BURST_MIN:
                win_ts.popleft()
            if len(win_ts) >= DENY_BURST_MIN:
                if active is not None and (t - active.last_t) > DENY_BURST_GAP:
                    active.emit(sink)
                    active = None
                if active is None:
                    active = _DenyBurstAgg(idx, st, src_ip, dst_ip)
                if wm is None or wm != prev:
                    lo = (t - DENY_BURST_GAP, -1)
                    if wm is not None and wm > lo:
                        lo = wm
                    for pk, pport, puser, prule, pt in prom.execute(
                        prom_q, (idx, st, src_ip, dst_ip, lo[0], lo[1], t, seq),
                    ):
                        refs, _ = refs_and_n(db, pk, count_once=True)
                        active.add(pt, pport, puser, prule, refs)
                refs, _ = refs_and_n(db, k, count_once=True)
                active.add(t, dest_port, user, rule, refs)
                wm = (t, seq)
            prev = (t, seq)
        _flush()

    def _pass_direct_ip(self, db: sqlite3.Connection, sink: GraphSink, *, has_dns_obs: bool) -> None:
        """Stream outcome-separated outbound direct-IP flows with O(N + M log N) shared DNS ownership (#231, #235, #238)."""
        if not has_dns_obs:
            return
        flow_cur = db.cursor()
        for dst_ip, min_t, max_t in db.execute(
            "SELECT dest_ip, MIN(t), MAX(t) FROM grp WHERE is_direct = 1 GROUP BY dest_ip ORDER BY dest_ip"
        ):
            lookup = DnsAnswerLookup(db, dst_ip, min_t, max_t)
            cur_key = None
            active: _DirectFlowAgg | None = None

            def _flush():
                nonlocal active
                if active is not None:
                    active.emit(sink)
                    active = None

            for k, sub, idx, st, src_ip, port, user, rule, cs, nbytes, t in flow_cur.execute(
                "SELECT k, sub, idx, st, src_ip, dest_port, user, rule, conn_state, bytes, t FROM grp "
                "WHERE is_direct = 1 AND dest_ip = ? ORDER BY idx, st, src_ip, sub, t, seq",
                (dst_ip,),
            ):
                if lookup.owns(src_ip, t):
                    continue
                gkey = (idx, st, src_ip, sub)
                if gkey != cur_key or (active is not None and (t - active.last_t) > DIRECT_FLOW_GAP):
                    _flush()
                    cur_key = gkey
                    active = _DirectFlowAgg(idx, st, src_ip, dst_ip, reached=(sub == "reached"))
                refs, _ = refs_and_n(db, k, count_once=True)
                active.add(t, nbytes, port, user, rule, cs, refs, sink)
            _flush()

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        def _run(db: sqlite3.Connection, sink: GraphSink):
            has_dns_obs = self._build_db(db, entities_dir)
            self._pass_alerts(db, sink)
            self._pass_scans(db, sink, horizontal=False)
            self._pass_scans(db, sink, horizontal=True)
            self._pass_deny_bursts(db, sink)
            self._pass_direct_ip(db, sink, has_dns_obs=has_dns_obs)
        return scan_temp_db("sv-firewall-", _run, want_findings=want_findings, want_facts=want_facts)


ANALYZER = FirewallAnalyzer()
