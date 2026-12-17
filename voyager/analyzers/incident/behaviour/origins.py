"""Independent origins: stable ids, source keys, forwarded-copy and derived-detection dedup, corroboration keys."""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict

def _stable_id(prefix: str, *parts) -> str:
    raw = "|".join(str(p if p is not None else "").strip().lower() for p in parts)
    return f"{prefix}:{hashlib.sha1(raw.encode('utf-8')).hexdigest()[:16]}"


def _split_source(source: str | None) -> tuple[str, str]:
    s = str(source or "").strip()
    if not s:
        return "", ""
    if " · " in s:
        idx, st = s.split(" · ", 1)
        idx_s, st_s = idx.strip(), st.strip()
        if idx_s.lower() == "logons" and st_s:
            return "", st_s
        return idx_s, st_s
    if " | " in s:
        idx, st = s.split(" | ", 1)
        return idx.strip(), st.strip()
    return "", s


def _infer_plane(source: str | None, kind: str | None) -> str:
    s = f"{source or ''} {kind or ''}".lower()
    if any(k in s for k in ("logon", "kerb", "auth", "vpn", "okta", "entra", "ldap", "revocation", "reactivation", "win · sec", "wineventlog:security")):
        return "auth"
    if any(k in s for k in ("http", "web", "access", "nginx", "apache", "iis", "proxy")):
        return "http"
    if any(k in s for k in ("sysmon", "audit", "exec", "powershell", "process", "os ·", "win · sys")):
        return "host"
    if any(k in s for k in ("suricata", "ids", "fw", "firewall", "net", "dns")):
        return "network"
    return "app"


def _build_origins(
    observations: list[dict],
    obs_entity_meta: dict[str, dict] | None = None,
) -> tuple[list[dict], dict[str, str]]:
    """Deduplicate observations into independent `ev_origin` rows referencing Stage C's stable `obs_id`s.

    Rules (Adjustment #3 + 18.93 origin dedup):
      - Derived detections of one raw event (same source_key + non-empty proof_ref) collapse to ONE origin.
      - Forwarded copies `(host, int(t), event_sig)` collapse ONLY across DIFFERENT `(index, sourcetype)` pairs.
      - Two real events in the same second on the SAME `(index, sourcetype)` stay TWO distinct origins.
    """
    origins: list[dict] = []
    obs_to_origin: dict[str, str] = {}
    by_proof: dict[tuple[str, str], dict] = {}
    by_fwd: dict[tuple[str, int, str], list[dict]] = defaultdict(list)
    meta_map = obs_entity_meta or {}

    for o in observations:
        oid = str(o.get("obs_id") or "").strip()
        if not oid or oid.startswith("ANCHOR:") or str(o.get("kind") or "").lower() == "anchor":
            continue
        src_raw = str(o.get("source") or "").strip()
        idx_n, st_n = _split_source(src_raw)
        rep_host = str(o.get("host") or "").strip()
        host_raw = str(
            rep_host
            or (o.get("target_val") if str(o.get("target_typ") or "").lower() in ("host", "domain", "site") else "")
            or (o.get("subject_val") if str(o.get("subject_typ") or "").lower() in ("host", "domain", "site") else "")
            or ""
        ).strip()
        host_l = host_raw.lower()
        rep_host_l = rep_host.lower()
        src_pair = (idx_n.lower(), st_n.lower())
        source_key = (
            f"{idx_n.lower()}|{st_n.lower()}"
            if (idx_n or st_n)
            else (f"host:{rep_host_l}" if rep_host_l else "unknown")
        )
        t_v = float(o["t0"]) if o.get("t0") is not None else None
        t_sec = int(t_v) if t_v is not None else None
        ev_sig = str(o.get("event_sig") or "").strip()
        prefs = o.get("proof_refs") or ()
        proof_ref = str(prefs[0]).strip() if prefs else ""
        if not proof_ref:
            occs = o.get("occurrences") or ()
            if occs and isinstance(occs[0], (list, tuple)) and len(occs[0]) >= 4 and occs[0][3]:
                proof_ref = str(occs[0][3]).strip()
        if not proof_ref:
            ep_m = (meta_map.get(oid) or {}).get("episodes") or ()
            if len(ep_m) == 1 and ep_m[0]:
                proof_ref = f"ep:{ep_m[0]}"
        plane = _infer_plane(src_raw, o.get("kind"))

        # 1. Derived detections of the SAME raw event on the same source -> ONE origin
        if proof_ref and (source_key, proof_ref) in by_proof:
            existing = by_proof[(source_key, proof_ref)]
            existing["collapsed_count"] += 1
            existing["_members"].append(oid)
            obs_to_origin[oid] = existing["origin_id"]
            continue

        # 2. Forwarded duplicates across DIFFERENT (index, sourcetype) pairs ONLY!
        collapsed_fwd = None
        if host_l and t_sec is not None and ev_sig:
            for cand in by_fwd.get((host_l, t_sec, ev_sig.lower()), ()):
                if cand["_src_pair"] != src_pair:
                    collapsed_fwd = cand
                    break
        if collapsed_fwd is not None:
            collapsed_fwd["collapsed_count"] += 1
            collapsed_fwd["_members"].append(oid)
            if src_raw and src_raw not in collapsed_fwd["_alt_sources"]:
                collapsed_fwd["_alt_sources"].append(src_raw)
            obs_to_origin[oid] = collapsed_fwd["origin_id"]
            continue

        # Distinct origin!
        orig_id = _stable_id("ORG", oid, source_key, host_l, t_sec if t_sec is not None else "", ev_sig, proof_ref)
        rec = {
            "origin_id": orig_id,
            "obs_id": oid,
            "source_key": source_key,
            "host": host_raw,
            "index_name": idx_n,
            "sourcetype": st_n,
            "t": t_v,
            "event_sig": ev_sig,
            "plane": plane,
            "proof_ref": proof_ref,
            "collapsed_count": 1,
            "_reporting_host": rep_host,
            "_src_pair": src_pair,
            "_members": [oid],
            "_alt_sources": [src_raw] if src_raw else [],
        }
        origins.append(rec)
        obs_to_origin[oid] = orig_id
        if proof_ref:
            by_proof[(source_key, proof_ref)] = rec
        if host_l and t_sec is not None and ev_sig:
            by_fwd[(host_l, t_sec, ev_sig.lower())].append(rec)

    out_rows = []
    for rec in origins:
        meta = {
            "member_obs_ids": rec["_members"],
            "sources": rec["_alt_sources"],
        }
        out_rows.append({
            "origin_id": rec["origin_id"],
            "obs_id": rec["obs_id"],
            "source_key": rec["source_key"],
            "host": rec["host"],
            "index_name": rec["index_name"],
            "sourcetype": rec["sourcetype"],
            "t": rec["t"],
            "event_sig": rec["event_sig"],
            "plane": rec["plane"],
            "proof_ref": rec["proof_ref"],
            "collapsed_count": rec["collapsed_count"],
            "_reporting_host": rec["_reporting_host"],
            "meta_json": json.dumps(meta, sort_keys=True),
        })
    return out_rows, obs_to_origin


def _independent_source_id(origin: dict | None = None, *, source: str = "", reporting_host: str = "") -> str:
    """Canonical independent-source key: the sourcetype (stage F, R3: one sourcetype stored in several indexes is one
    source repeating itself, never corroboration); the index only when the sourcetype is unknown.
    Falls back to reporting host ONLY when both index and sourcetype are unknown.
    NEVER includes target host (two target hosts logged by one sourcetype = 1 independent source).
    Telemetry plane is context only and NEVER required to differ for corroboration."""
    if origin is not None:
        idx = str(origin.get("index_name") or "").strip().lower()
        st = str(origin.get("sourcetype") or "").strip().lower()
        rep_h = str(origin.get("_reporting_host") or "").strip().lower()
        if not rep_h and not (idx or st):
            rep_h = str(origin.get("host") or "").strip().lower()
        fallback = str(origin.get("origin_id") or "")
    else:
        idx_s, st_s = _split_source(source)
        idx, st = idx_s.lower(), st_s.lower()
        rep_h = str(reporting_host or "").strip().lower()
        fallback = ""
    if st:
        return f"src:|{st}"
    if idx:
        return f"src:{idx}|"
    return f"host:{rep_h}" if rep_h else fallback


def _ep_sort_key(ep_id: str) -> tuple[int, str]:
    s = str(ep_id or "").strip()
    if len(s) >= 2 and s[0] in ("E", "e") and s[1:].isdigit():
        return (int(s[1:]), s)
    return (10**9, s)
