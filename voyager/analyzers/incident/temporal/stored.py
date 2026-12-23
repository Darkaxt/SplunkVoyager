"""Read-only reads of the stored case (mapper.db): auth facts, revocations in raw lines, and exact
witness times inside a bucket."""
from __future__ import annotations

import json
import sqlite3
import zlib
from pathlib import Path

from voyager.analyzers.incident.temporal.observations import _norm_session_id
from voyager.analyzers.incident.temporal.principals import (
    PrincipalResolver, _auth_revocation, _cached_auth_revocation, _parse_account_parts,
)
from voyager.analyzers.incident.temporal.vocab import (
    _REV_EIDS, OUTCOME_EFFECT, OUTCOME_FAILED, _has_rev_token, revocation_kind_from_fields,
)


def _extract_rev_from_raw(
    t_v,
    h_v,
    src_v: str,
    raw_v,
    out_list: list[dict],
    fam_mod_ref: list,
    proof_ref: str = "",
):
    """Streaming inline precheck + generic family parse for a single raw log line.
    Uses zero-allocation regex precheck so non-matching rows keep O(1) memory. A whole record that is encoded
    (explicit Base64, URL) is prechecked on its decoded views from the families' shared bounded decoder, the
    same views the family reader then parses (decoded once); plain lines without a wrapper stay a cheap no."""
    if not raw_v or t_v is None:
        return
    raw_s = raw_v if isinstance(raw_v, str) else str(raw_v)
    if not fam_mod_ref:
        from voyager import families as _fam
        fam_mod_ref.append(_fam)
    if not _has_rev_token(raw_s) and not any(map(_has_rev_token, fam_mod_ref[0].base.decoded_records(raw_s))):
        return
    fam, flds = fam_mod_ref[0].read({"_raw": raw_s})
    if not flds:
        return
    fam_name = getattr(fam, "name", "") if fam is not None else ""
    rev_k = revocation_kind_from_fields(fam_name or flds.get("channel"), flds)
    if not rev_k:
        return
    acct = str(
        flds.get("target_account") or flds.get("user") or flds.get("account")
        or flds.get("subject_account") or ""
    ).strip()
    dom = str(flds.get("target_domain") or flds.get("subject_domain") or "").strip()
    bare, _, _ = _parse_account_parts(acct, dom)
    if not bare:
        return
    host_v = str(flds.get("computer") or flds.get("host") or h_v or "").strip()
    sid_v = str(flds.get("target_sid") or flds.get("subject_sid") or flds.get("sid") or "").strip()
    sess_v = _norm_session_id(
        flds.get("target_logon_id") or flds.get("subject_logon_id") or flds.get("session_id") or ""
    )
    out_list.append({
        "raw_account": acct,
        "domain": dom,
        "host": host_v,
        "sid": sid_v,
        "t": float(t_v),
        "kind": rev_k,
        "source": src_v or fam_name or "audit",
        "session_id": sess_v,
        "summary": f"{rev_k} ({acct})",
        "proof_ref": str(proof_ref or ""),
    })


def _add_to_bucket(bmap: dict, bid: int, t: float, pref: str):
    """Count one event at `t` in its 60s bucket `[min_t, max_t, count, min_proof_ref, max_proof_ref]`."""
    b = bmap.get(bid)
    if b is None:
        bmap[bid] = [t, t, 1, pref, pref]
        return
    b[2] += 1
    if t < b[0] or (t == b[0] and pref < b[3]):
        b[0] = t
        b[3] = pref
    if t > b[1] or (t == b[1] and pref < b[4]):
        b[1] = t
        b[4] = pref


class _AuthProjection:
    """The temporal auth facts, shared by prepare and standalone read-only snapshots."""

    def __init__(self, own=None):
        self.own = own                          # the selected values (relevance.Selected): only their events
        self.hosts, self.sources = {}, {}
        self.host_order, self.src_order = {}, {}
        self.revocations = []
        self.has_rows = False
        self.classify = _cached_auth_revocation()

    def observe(self, rank, blk_id, seq, item):
        # Legacy two-field blocks feed logon summaries but historically do not carry typed proofs.
        if not isinstance(item, list) or len(item) < 3 or not isinstance(item[2], dict):
            return
        self.has_rows = True
        t_val, ev_key, ev = item[:3]
        if self.own is not None:
            from voyager.analyzers.incident import relevance
            if not relevance.auth_event(self.own, ev):
                return
        order = (rank, seq)
        host_map, src_map, revs = self.hosts, self.sources, self.revocations
        t = float(t_val) if t_val is not None else None
        acct_raw = str(ev.get("account") or "").strip()
        dom_raw = str(ev.get("target") or ev.get("domain") or "").strip()
        bare, _, _ = _parse_account_parts(acct_raw, dom_raw)
        if not bare:
            return
        host_raw = str(ev.get("target_host") or ev.get("host") or "").strip()
        host_l = host_raw.lower()
        sid_raw = str(ev.get("sid") or ev.get("target_sid") or ev.get("subject_sid") or "").strip()
        sid_l = sid_raw.lower()
        st_name = str(ev.get("sourcetype") or "auth").strip()
        res_l = str(ev.get("result") or "").strip().lower()
        code_s = str(ev.get("code") or "").strip()
        eid = code_s.split(" ", 1)[0] if code_s else ""
        ev_kind_l = str(ev.get("kind") or "logon").strip().lower()
        sess_raw = _norm_session_id(ev.get("logon_id") or ev.get("session_id"))
        sess_l = sess_raw.lower()
        pref = f"auth:{ev_key}" if ev_key else f"auth_block:{blk_id}:{t_val}"
        rev_k = ""
        if res_l != "success" or eid in _REV_EIDS or ev_kind_l not in ("logon", "kerberos"):
            rev_k = self.classify(st_name, eid, res_l, str(ev.get("meaning") or ""), ev_kind_l)
            if rev_k and t is not None:
                revs.append((order, {
                    "raw_account": acct_raw, "domain": dom_raw, "host": host_raw, "sid": sid_raw,
                    "t": t, "kind": rev_k, "source": st_name,
                    "session_id": sess_raw,
                    "summary": str(ev.get("meaning") or rev_k),
                    "proof_ref": pref,
                }))
        if t is None:
            return
        # Non-logon account-change events (e.g. 4724 password reset) are already recorded as revocations
        if rev_k and ev_kind_l not in ("logon", "kerberos"):
            return
        ev_out = OUTCOME_EFFECT if res_l == "success" else OUTCOME_FAILED
        bid = int(t // 60)
        acct_l = acct_raw.lower()
        dom_l = dom_raw.lower()
        if host_l:
            hkey = (acct_l, dom_l, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out)
            hst = host_map.get(hkey)
            if hst is None:
                self.host_order[hkey] = order
                host_map[hkey] = [{bid: [t, t, 1, pref, pref]}, acct_raw, dom_raw, host_raw, ev_kind_l, sid_raw, sess_raw]
            else:
                if order < self.host_order[hkey]:
                    self.host_order[hkey] = order
                    hst[1:] = [acct_raw, dom_raw, host_raw, ev_kind_l, sid_raw, sess_raw]
                _add_to_bucket(hst[0], bid, t, pref)
        sip_raw = str(ev.get("ip") or ev.get("src_ip") or "").strip()
        if sip_raw and sip_raw not in ("-", "::", "0.0.0.0") and any(ch.isdigit() for ch in sip_raw):
            skey = (sip_raw.lower(), acct_l, dom_l, sid_l, st_name, sess_l, ev_kind_l, ev_out)
            sst = src_map.get(skey)
            if sst is None:
                self.src_order[skey] = order
                src_map[skey] = [{bid: [t, t, 1, pref, pref]}, sip_raw, acct_raw, dom_raw, ev_kind_l, sid_raw, sess_raw]
            else:
                if order < self.src_order[skey]:
                    self.src_order[skey] = order
                    sst[1:] = [sip_raw, acct_raw, dom_raw, ev_kind_l, sid_raw, sess_raw]
                _add_to_bucket(sst[0], bid, t, pref)

    def apply(self, out):
        """Transfer these facts to the single temporal model run and drop the ordering index."""
        out["has_auth_block"] = self.has_rows
        out["auth_host"] = {key: self.hosts[key] for key in sorted(self.hosts, key=self.host_order.__getitem__)}
        out["auth_src"] = {key: self.sources[key] for key in sorted(self.sources, key=self.src_order.__getitem__)}
        out["revocations"] = [rev for _, rev in sorted(self.revocations, key=lambda row: row[0])]
        self.hosts.clear()
        self.sources.clear()
        self.host_order.clear()
        self.src_order.clear()
        self.revocations.clear()


def _scan_mapper_db_ro(ed: str | Path | None, auth_projection=None, own=None) -> dict:
    """Read-only streaming scan of stored mapper.db rows (`auth_block`, `anom_hit`, `kind_ex` + `sample_ev`)
    using `?mode=ro` (ZERO DDL, ZERO writes).

    Memory bound & invariants (Findings 1, 2, 3):
      - Streams every SQLite cursor inline so non-matching rows are discarded immediately (O(1) per row).
      - Uses uncapped per-event facts from `auth_block` (every host, every source IP, per-event outcome,
        scoped by SID, session_id, event kind, and outcome).
      - Compacts recurring occurrences into FIXED non-chaining 60s buckets (`int(t // 60)`) with
        order-independent `[min_t, max_t, count, min_proof_ref, max_proof_ref]` tuples.
      - Records any SQLite or decompression failure in `out["errors"]` (NEVER silently swallowed).
    """
    out = {
        # (acct_l, dom_l, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out) ->
        #   [buckets_dict, raw_acct, raw_dom, raw_host, ev_kind_l, sid_raw, sess_raw]
        "auth_host": {},
        # (sip_l, acct_l, dom_l, sid_l, st_name, sess_l, ev_kind_l, ev_out) ->
        #   [buckets_dict, raw_sip, raw_acct, raw_dom, ev_kind_l, sid_raw, sess_raw]
        "auth_src": {},
        "has_auth_block": False,
        "revocations": [],      # [{raw_account, domain, host, sid, t, kind, source, session_id, summary, proof_ref}]
        "errors": [],           # explicit read/decompress errors surfaced to coverage ("Not fully checked")
        "eligible": 0,
        "scanned": 0,
    }
    if not ed:
        return out
    dbp = Path(ed) / "mapper.db"
    if not dbp.is_file():
        return out
    con = None
    fam_mod_ref: list = []
    tables = set()
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}

        if "auth_block" in tables:
            out["eligible"] += 1
            auth_err = False
            if auth_projection is None:
                auth_projection = _AuthProjection(own)
                for rank, (blk_id, blob) in enumerate(con.execute("SELECT id, data FROM auth_block ORDER BY tmin, id")):
                    if not blob:
                        continue
                    try:
                        lines = zlib.decompress(blob).decode("utf-8", errors="replace").splitlines()
                    except (zlib.error, OSError, ValueError) as exc:
                        if not auth_err:
                            out["errors"].append(f"stored evidence could not be fully read (auth_block: {type(exc).__name__})")
                            auth_err = True
                        continue
                    for seq, ln in enumerate(lines):
                        try:
                            item = json.loads(ln)
                        except ValueError:
                            continue
                        auth_projection.observe(rank, blk_id, seq, item)
            if not auth_err:
                out["scanned"] += 1

        # Stream stored anom_hit + kind_ex/sample_ev inline (ZERO raw_candidates buffering!)
        if "anom_hit" in tables:
            out["eligible"] += 1
            for rid, t_v, h_v, idx_v, st_v, raw_v in con.execute(
                "SELECT rowid, t, host, idx, st, raw FROM anom_hit WHERE raw IS NOT NULL"
            ):
                if own is not None and not own.own(raw_v, h_v):
                    continue
                _extract_rev_from_raw(
                    t_v, h_v, f"{idx_v} · {st_v}" if idx_v else str(st_v or ""), raw_v, out["revocations"],
                    fam_mod_ref, proof_ref=f"anom_hit:{rid}",
                )
            out["scanned"] += 1
        if {"kind_ex", "sample_ev"} <= tables:
            out["eligible"] += 1
            for eid_v, t_v, raw_v in con.execute(
                "SELECT DISTINCT e.id, e.t, e.raw FROM kind_ex x JOIN sample_ev e ON e.id = x.ev WHERE e.raw IS NOT NULL"
            ):
                if own is not None and not own.own(raw_v):
                    continue
                _extract_rev_from_raw(
                    t_v, "", "", raw_v, out["revocations"], fam_mod_ref, proof_ref=f"sample_ev:{eid_v}",
                )
            out["scanned"] += 1
    except sqlite3.Error as exc:
        out["errors"].append(f"stored evidence could not be fully read ({type(exc).__name__}: {exc})")
    finally:
        if con is not None:
            con.close()
    if auth_projection is not None and "auth_block" in tables:
        other_revs = out["revocations"]
        auth_projection.apply(out)
        out["revocations"].extend(other_revs)
    return out


LOGON_OBS = frozenset({"logon", "logon_source", "kerberos", "compromise_logon"})     # what the logon blocks can hold


class _AuthWitnessResolver:
    """Lazy, cached, strictly read-only exact-witness resolver over `auth_block`.

    Invariants (18.88):
      - Respects original event kind (`event_kind`), session_id, SID (including empty), outcome,
        source, canonical principal, and host or source IP (`logon_source`).
      - NEVER silently skips corrupt/unreadable blocks or SQLite errors: marks the lookup
        `incomplete=True` and appends to `self.errors` so callers surface coverage failure and
        never treat an unreadable bucket as `ok`.
    """

    def __init__(self, db_path: Path, resolver: PrincipalResolver, read_before: bool = False):
        self.db_path = db_path
        self.read_before = read_before
        self.resolver = resolver
        self.errors: list[str] = []
        self._cache: dict[tuple[str, float, float], dict] = {}
        self._index: sqlite3.Connection | None = None
        self._unread: list[tuple[float | None, float | None, str]] = []

    def _read_all(self):
        """Every stored logon event by its time, in a private temporary database: one read of the blocks answers every
        bucket asked for. What could not be read is kept with the time it covers (`_unread`)."""
        idx = self._index = sqlite3.connect("", isolation_level=None)
        for pragma in ("journal_mode=OFF", "synchronous=OFF", "temp_store=FILE", "cache_size=-4096"):
            idx.execute(f"PRAGMA {pragma}")
        idx.execute("CREATE TABLE ev (t REAL, src TEXT, kind TEXT, out TEXT, sess TEXT, sid TEXT, host TEXT, ip TEXT, "
                    "acct TEXT, dom TEXT, full_host TEXT, full_sid TEXT, pref TEXT)")
        idx.execute("BEGIN")
        con = None
        try:
            con = sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
            for blk_id, lo, hi, blob in con.execute("SELECT id, tmin, tmax, data FROM auth_block ORDER BY tmin, id"):
                if not blob:
                    continue
                try:
                    lines = zlib.decompress(blob).decode("utf-8", errors="replace").splitlines()
                except (zlib.error, OSError, ValueError) as exc:
                    self._unread.append((lo, hi, f"auth_block witness: {type(exc).__name__}"))
                    continue
                idx.executemany(f"INSERT INTO ev VALUES ({','.join('?' * 13)})", self._rows(blk_id, lo, hi, lines))
        except sqlite3.Error as exc:
            self._unread.append((None, None, f"auth_block witness: {type(exc).__name__}"))
        finally:
            if con is not None:
                con.close()
        idx.execute("CREATE INDEX ev_t ON ev (sess, sid, t)")
        return idx

    def _rows(self, blk_id, lo, hi, lines):
        for ln in lines:
            if not ln:
                continue
            try:
                item = json.loads(ln)
            except ValueError as exc:
                self._unread.append((lo, hi, f"auth_block witness JSON: {type(exc).__name__}"))
                continue
            if not isinstance(item, list) or len(item) < 3 or not isinstance(item[2], dict) or item[0] is None:
                continue
            t_v, ev_key, ev = item[:3]
            st_n = str(ev.get("sourcetype") or "auth").strip()
            res_l = str(ev.get("result") or "").strip().lower()
            code_s = str(ev.get("code") or "").strip()
            ev_k = str(ev.get("kind") or "logon").strip().lower()
            if ev_k not in ("logon", "kerberos") and _auth_revocation(
                    st_n, code_s.split(" ", 1)[0] if code_s else "", res_l, str(ev.get("meaning") or ""), ev_k):
                continue
            host = str(ev.get("target_host") or ev.get("host") or "").strip()
            sid = str(ev.get("sid") or ev.get("target_sid") or ev.get("subject_sid") or "").strip()
            yield (float(t_v), st_n, ev_k, OUTCOME_EFFECT if res_l == "success" else OUTCOME_FAILED,
                   _norm_session_id(ev.get("logon_id") or ev.get("session_id")).lower(), sid.lower(), host.lower(),
                   str(ev.get("ip") or ev.get("src_ip") or "").strip().lower(), str(ev.get("account") or "").strip(),
                   str(ev.get("target") or ev.get("domain") or "").strip(), host, sid,
                   f"auth:{ev_key}" if ev_key else f"auth_block:{blk_id}:{t_v}")

    @property
    def complete(self) -> bool:
        """Whether every stored logon could be read: no answer of this resolver is "incomplete" then. Known without
        reading them again when the logon analysis of this report read them all."""
        if self.read_before and self._index is None:
            return True
        self._index or self._read_all()
        return not self._unread

    def _record_error(self, msg: str) -> str:
        if msg not in self.errors:
            self.errors.append(msg)
        return msg

    def resolve_events(self, obs: dict, o0: float, o1: float) -> dict:
        oid = str(obs.get("obs_id") or "")
        ck = (oid, float(o0), float(o1))
        if ck in self._cache:
            return self._cache[ck]
        obs_kind = str(obs.get("kind") or "").strip().lower()
        obs_ev_kind = str(obs.get("event_kind") or "").strip().lower()
        if not obs_ev_kind and obs_kind not in LOGON_OBS:
            return {"events": [], "times": [], "incomplete": False, "error": ""}     # a command is in no logon block
        if not obs_ev_kind:
            if obs_kind == "kerberos":
                obs_ev_kind = "kerberos"
            elif obs_kind in ("logon", "compromise_logon"):
                obs_ev_kind = "logon"
        obs_out = str(obs.get("outcome") or "").strip().lower()
        obs_src = str(obs.get("source") or "").strip()
        obs_sess = _norm_session_id(obs.get("session_id")).lower()
        obs_sid = str(obs.get("sid") or "").strip().lower()
        obs_dom = str(obs.get("domain") or "").strip()
        obs_host = str(
            obs.get("host") or (obs.get("target_val") if obs.get("target_typ") == "host" else "") or ""
        ).strip().lower()
        is_src_obs = (obs_kind == "logon_source")
        want_ip = str(obs.get("subject_val") or "").strip().lower() if is_src_obs else ""
        acct_raw = str(obs.get("target_val") if is_src_obs else obs.get("subject_val") or "").strip()
        want_prin = self.resolver.resolve(acct_raw, domain=obs_dom, host=obs_host, sid=obs_sid)

        idx = self._index or self._read_all()
        incomplete, err_msg = False, ""
        for lo, hi, what in self._unread:
            if (hi is None or hi >= o0) and (lo is None or lo <= o1):
                incomplete, err_msg = True, self._record_error(f"stored evidence could not be fully read ({what})")
        events: list[tuple[float, str]] = []
        for ft, st_n, ev_k, ev_out, h_v, ip_v, ev_acct, ev_dom, ev_h, ev_sid, pref in idx.execute(
                "SELECT t, src, kind, out, host, ip, acct, dom, full_host, full_sid, pref FROM ev "
                "WHERE t >= ? AND t <= ? AND sess = ? AND sid = ?", (float(o0), float(o1), obs_sess, obs_sid)):
            if ((obs_src and st_n != obs_src) or (obs_ev_kind and ev_k != obs_ev_kind) or (obs_out and ev_out != obs_out)
                    or (is_src_obs and want_ip and ip_v != want_ip) or (not is_src_obs and obs_host and h_v != obs_host)):
                continue
            if want_prin and self.resolver.resolve(ev_acct, domain=ev_dom, host=ev_h, sid=ev_sid) != want_prin:
                continue
            events.append((ft, pref))
        events.sort(key=lambda x: (x[0], x[1]))
        res = {
            "events": events,
            "times": sorted({t for t, _ in events}),
            "incomplete": incomplete,
            "error": err_msg,
        }
        self._cache[ck] = res
        return res

    def __call__(self, obs: dict, o0: float, o1: float) -> dict:
        return self.resolve_events(obs, o0, o1)


def _make_auth_witness_resolver(ed: str | Path | None, resolver: PrincipalResolver, read_before: bool = False):
    """Build a lazy, cached, read-only exact-timestamp witness resolver over `auth_block`
    for fixed 60s buckets with `count > 2` when an arrival falls strictly inside `(o0, o1)`."""
    if not ed:
        return None
    dbp = Path(ed) / "mapper.db"
    if not dbp.is_file():
        return None
    return _AuthWitnessResolver(dbp, resolver, read_before)
