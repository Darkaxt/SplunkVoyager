"""Credentials found rows, the sources graph and the entity relations of the canvas."""
import re

from voyager.analyzers.incident.workspace.labels import _K_IN_LABEL_RE, _is_k_placeholder, infer_type


def _cred_excerpt(raw, value, limit=280):
    """Focused single-line snippet centered around value in raw so analysts can verify why it was matched."""
    s = re.sub(r"\s+", " ", str(raw or "")).strip()
    if len(s) <= limit:
        return s
    pos = s.find(value) if value else -1
    if pos < 0 and value:
        pos = s.lower().find(value.lower())
    if pos < 0:
        return s[:limit - 1] + "…"
    half = max(40, (limit - len(value)) // 2)
    a = max(0, pos - half)
    b = min(len(s), pos + len(value) + half)
    return ("…" if a > 0 else "") + s[a:b] + ("…" if b < len(s) else "")


def creds_payload(model, res=None, assessment=None):
    """Structured Credentials found rows (the ONLY payload that carries clear-text credential values)."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr
    hits = (res or {}).get("hits") or []
    by_ref = (assessment or {}).get("by_ref") or {}
    out = []
    for r in model.get("creds") or []:
        raw_ref = "; ".join(x for x in [inc._rows_text(r["hits"])] +
                            [f"network run {j} (credentials.jsonl)" for j in r["runs"]] if x)
        samples, seen_snip = [], set()
        val = inc.cred_value(r)
        for idx in sorted(r.get("hits") or ()):
            if len(samples) >= 5 or not (0 <= idx < len(hits)):
                continue
            h = hits[idx]
            snip = _cred_excerpt(h.get("raw") or "", r.get("value") or "")
            if not snip or snip in seen_snip:
                continue
            seen_snip.add(snip)
            src = " · ".join(x for x in (h.get("idx"), h.get("st")) if x)
            samples.append([h.get("t"), h.get("host") or "", src, snip])
        a = by_ref.get(r["n"]) or {}
        ctype = cr.cred_type(r.get("value") or "", r.get("fields") or (), r.get("verdict") or "")
        pq = cr.password_quality(r.get("value") or "", verd=r.get("verdict") or "", ctype=ctype)
        out.append({
            "ref": r["n"],
            "cred_type": ctype,
            "quality": a.get("quality") or pq["code"],
            "quality_label": a.get("quality_label") or pq["label"],
            "quality_detail": a.get("quality_detail") or pq["detail"],
            "value": val,
            "verdict": r["verdict"],
            "why": r["why"],
            "shape": r["shape"],
            "account": r["account"] or "not named",
            "fields": list(r["fields"]),
            "channels": [inc._DISCLOSED_CELL[c] for c in r["channels"]],
            "sources": list(r["sources"]),
            "hosts": sorted(r["hosts"]),
            "t0": r["t0"],
            "t1": r["t1"],
            "events": int(r["events"]),
            "steps": list(dict.fromkeys(str(s["n"]) for s in r["steps"] if "n" in s)),
            "raw": raw_ref,
            "samples": samples,
            "tier": a.get("tier") or "",
            "tier_label": a.get("tier_label") or "",
            "exposure_vector": a.get("exposure_vector") or "",
            "who_could_see": a.get("who_could_see") or "",
            "risk_reasons": list(a.get("risk_reasons") or []),
            "mitigating": list(a.get("mitigating") or []),
            "blast_radius": list(a.get("blast_radius") or []),
            "blind_spots": list(a.get("blind_spots") or []),
            "chain_status": a.get("chain_status") or "",
            "chain_status_text": a.get("chain_status_text") or "",
            "chain_likelihood": a.get("chain_likelihood") or "",
            "chain_label": a.get("chain_label") or "",
            "chain_hops": list(a.get("chain_hops") or []),
            "chain_blocked": a.get("chain_blocked") or "",
        })
    return out


def _sources_graph(res, out_eps, ents, http_analysis):
    """Build first-class Log Source nodes (index · sourcetype) and their exact relationships to key entities,
    discovered signal entities, episodes, and HTTP payload matches so the Maltego canvas can represent the
    full log-source topology."""
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    by = {}

    def ensure(name):
        s = str(name or "").strip()
        if not s:
            return None
        d = by.get(s)
        if d is None:
            idx, sep, st = s.partition(" · ")
            d = by[s] = {
                "name": s,
                "index": idx if sep else "",
                "sourcetype": st if sep else s,
                "events": 0,
                "peak": 0,
                "key_entities": [],
                "entities": [],
                "episodes": [],
                "sev": "low",
                "http_matches": 0,
                "first_t": None,
                "last_t": None,
            }
        return d

    for src, pts in (res.get("series") or {}).items():
        d = ensure(src)
        if d is None:
            continue
        for t, n in pts or []:
            ni = int(n or 0)
            d["events"] += ni
            if ni > d["peak"]:
                d["peak"] = ni
            if ni > 0 and t is not None:
                ti = int(t)
                d["first_t"] = ti if d["first_t"] is None else min(d["first_t"], ti)
                d["last_t"] = ti if d["last_t"] is None else max(d["last_t"], ti)

    for e in out_eps:
        d = ensure(e.get("source"))
        if d is None:
            continue
        if e["id"] not in d["episodes"]:
            d["episodes"].append(e["id"])
        if d["events"] == 0 and e.get("count"):
            d["events"] += int(e["count"])
        if sev_rank.get(e.get("sev"), 2) < sev_rank.get(d["sev"], 2):
            d["sev"] = e["sev"]
        for k in e.get("key_entities") or []:
            if k not in d["key_entities"]:
                d["key_entities"].append(k)
        for ent in e.get("ents") or []:
            v = ent.get("value")
            if v and (ent.get("linkable") or ent.get("driver")) and v not in d["entities"]:
                d["entities"].append(v)
        if e.get("t") is not None:
            d["first_t"] = e["t"] if d["first_t"] is None else min(d["first_t"], e["t"])
        t1 = e.get("t1") if e.get("t1") is not None else e.get("t")
        if t1 is not None:
            d["last_t"] = t1 if d["last_t"] is None else max(d["last_t"], t1)

    for ent in ents.values():
        for src in ent.get("sources") or []:
            d = ensure(src)
            if d is None:
                continue
            target_list = d["key_entities"] if ent.get("key") else d["entities"]
            if ent["value"] not in target_list:
                target_list.append(ent["value"])

    for hit in (http_analysis or {}).get("items") or []:
        for src in hit.get("log_sources") or [hit.get("log_source")]:
            d = ensure(src)
            if d is None:
                continue
            d["http_matches"] += 1
            if sev_rank.get(hit.get("sev"), 2) < sev_rank.get(d["sev"], 2):
                d["sev"] = hit["sev"]

    rows = sorted(by.values(), key=lambda x: (
        sev_rank.get(x["sev"], 2), -len(x["episodes"]), -x["http_matches"], -x["events"], x["name"]
    ))
    for i, r in enumerate(rows, 1):
        r["id"] = f"S{i}"
    return rows


# what a PowerShell command does -> the rule that says so
_PS_RULES = {"encoded_payload": "ps.encoded", "download_cradle": "ps.cradle", "defense_evasion": "ps.evasion",
             "credential_access": "ps.creds", "lateral_movement": "ps.lateral", "persistence": "ps.persistence",
             "discovery": "ps.discovery"}


def _build_relations(out_eps, raw_creds, cred_key_map, logon_rows, http_analysis, keys, label_to_cred=None, cmd_ids_links=None, assessment=None, windows_analysis=None):
    """Build direct semantic Entity -> Entity links (with severity, episodes, sources, and User <-> Password
    hard identity links) so detected events render as severity-colored links rather than extra graph nodes."""
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    key_low = {k.lower(): k for k in (keys or ())}
    cred_key_map = cred_key_map or {}
    label_to_cred = label_to_cred or {}
    by_key = {}

    def norm_typ(t, val):
        t = str(t or "").strip().lower()
        if t in ("key", ""):
            return infer_type(val)
        if t in ("user", "username", "acct"):
            return "account"
        if t in ("ip_address", "client_ip", "src_ip"):
            return "ip"
        if t in ("site", "computer", "server"):
            return "host"
        return t

    def add_rel(ft, fv, tt, tv, label, cat, sev="low", *, hard=False, relevant=True,
                ep_id=None, ep_ids=None, source=None, sources=None, rules=None, count=1, t0=None, t1=None, summary=""):
        fv, tv = str(fv or "").strip(), str(tv or "").strip()
        if not fv or not tv or fv.lower() == tv.lower():
            return
        if fv in ("(unknown host)", "not named", "-") or tv in ("(unknown host)", "not named", "-"):
            return
        if ft != "source" and fv.lower() in label_to_cred:
            fv = label_to_cred[fv.lower()]
            ft = "cred_key"
        if tt != "source" and tv.lower() in label_to_cred:
            tv = label_to_cred[tv.lower()]
            tt = "cred_key"
        if ft != "source" and fv.lower() in cred_key_map:
            fv = cred_key_map[fv.lower()]
            ft = "cred_key"
        if tt != "source" and tv.lower() in cred_key_map:
            tv = cred_key_map[tv.lower()]
            tt = "cred_key"
        # Never allow abstract K## placeholder nodes onto the graph
        if ft != "source" and _is_k_placeholder(fv):
            return
        if tt != "source" and _is_k_placeholder(tv):
            return
        ft = "cred_key" if ft == "cred_key" else norm_typ(ft, fv)
        tt = "cred_key" if tt == "cred_key" else norm_typ(tt, tv)
        if fv.lower() == tv.lower():
            return
        # Canonicalize mapped key entity casing
        if ft not in ("source", "cred", "cred_key") and fv.lower() in key_low:
            fv = key_low[fv.lower()]
        if tt not in ("source", "cred", "cred_key") and tv.lower() in key_low:
            tv = key_low[tv.lower()]
        # Merge identical (from, to, cat, short_label) links across episodes; strip any K## tokens from labels
        short_lbl = _K_IN_LABEL_RE.sub("", str(label or cat)).strip()[:64] or str(cat)
        k = (ft, fv.lower(), tt, tv.lower(), cat, short_lbl.lower())
        r = by_key.get(k)
        if r is None:
            r = by_key[k] = {
                "from_typ": ft, "from_val": fv, "to_typ": tt, "to_val": tv,
                "label": short_lbl, "cat": cat, "sev": sev, "hard": bool(hard),
                "relevant": bool(relevant), "episodes": [], "sources": [], "rules": [],
                "count": 0, "t0": None, "t1": None, "summary": str(summary or ""),
            }
        else:
            if sev_rank.get(sev, 2) < sev_rank.get(r["sev"], 2):
                r["sev"] = sev
            if hard:
                r["hard"] = True
            if relevant:
                r["relevant"] = True
            if summary and not r["summary"]:
                r["summary"] = str(summary)
        r["count"] += max(1, int(count or 1))
        for eid in ([ep_id] if ep_id else []) + list(ep_ids or []):
            if eid and eid not in r["episodes"]:
                r["episodes"].append(eid)
        for src_name in ([source] if source else []) + list(sources or []):
            if src_name and src_name not in r["sources"]:
                r["sources"].append(src_name)
        for rl in (rules or ()):
            rl_s = str(rl or "").strip().lower()
            if rl_s and rl_s not in r["rules"]:
                r["rules"].append(rl_s)
        if t0 is not None:
            r["t0"] = t0 if r["t0"] is None else min(r["t0"], t0)
        end_t = t1 if t1 is not None else t0
        if end_t is not None:
            r["t1"] = end_t if r["t1"] is None else max(r["t1"], end_t)

    # 1. User <-> Password HARD links (only when password is a mapped key entity; ZERO K## nodes on the graph!)
    #    For unmapped clear credentials with a named account + host, link Host -> Account directly without any K## node.
    #    Demote pure passive log-hygiene leaks (tier == "log_leak") to low/background so red links stay high-signal.
    from voyager.analyzers.incident import creds as cr
    assess_by_ref = (assessment or {}).get("by_ref") or {}
    for r in raw_creds or []:
        is_clear = r.get("verdict") == cr.CLEAR
        a_info = assess_by_ref.get(r.get("n")) or {}
        a_tier = a_info.get("tier") or ("compromise" if is_clear else "non_secret")
        c_sev = "high" if a_tier == "compromise" else ("medium" if a_tier == "at_risk" else "low")
        c_rel = a_tier in ("compromise", "at_risk")
        c_lbl = (
            "Compromised credential" if a_tier == "compromise"
            else ("Credential at risk" if a_tier == "at_risk"
                  else ("Log leak (hygiene)" if a_tier == "log_leak" else f"Credential ({r['verdict']})"))
        )
        val = str(r.get("value") or "").strip()
        mapped_key = cred_key_map.get(val.lower())
        acc = (r.get("account") or "").strip()
        has_acc = bool(acc and acc.lower() != "not named")
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or []) if "n" in s))
        srcs = list(r.get("sources") or [])
        hosts = sorted(r.get("hosts") or ())
        if mapped_key:
            if has_acc:
                add_rel("account", acc, "cred_key", mapped_key, "password", "user_cred",
                        c_sev if is_clear else "low", hard=True, relevant=is_clear,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"Hard credential link ({a_info.get('tier_label') or r['verdict']}): mapped password belongs to account {acc}")
            for host in hosts:
                add_rel("host", host, "cred_key", mapped_key, c_lbl,
                        "cred", c_sev if is_clear else "low", relevant=c_rel,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} ({r['verdict']}) seen on {host}")
            if not hosts and srcs:
                add_rel("source", srcs[0], "cred_key", mapped_key, c_lbl,
                        "cred", c_sev if is_clear else "low", relevant=c_rel,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} ({r['verdict']}) seen in {srcs[0]}")
        elif is_clear and has_acc:
            for host in hosts:
                add_rel("host", host, "account", acc, c_lbl, "cred", c_sev,
                        relevant=c_rel, ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} for account {acc} on {host}")
            if not hosts and srcs:
                add_rel("source", srcs[0], "account", acc, c_lbl, "cred", c_sev,
                        relevant=c_rel, ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"{c_lbl} for account {acc} in {srcs[0]}")

    # 2. HTTP & Network Payload Analyzer attack links (Source IP -> Target Site).
    # An HTTP event without a source address has an unknown client and draws NO relation (never invent one from keys/source).
    for it in (http_analysis or {}).get("items") or []:
        stage = it.get("stage") or "probing"
        cat_lbl = it.get("category_label") or it.get("category") or "HTTP attack"
        lbl = f"{cat_lbl} ({stage})"
        rel_flag = stage != "probing"
        site = (it.get("site") or "").strip()
        ips = [str(ip).strip() for ip in (it.get("source_ips") or ()) if str(ip or "").strip() and str(ip).strip() != "-"]
        ep_list = list(it.get("episodes") or [])
        src_list = list(it.get("log_sources") or ([it.get("log_source")] if it.get("log_source") else []))
        if ips and site and site != "(unknown host)":
            for ip in ips:
                add_rel("ip", ip, "host", site, lbl, "http", it.get("sev") or "medium",
                        relevant=rel_flag, ep_ids=ep_list, sources=src_list,
                        count=it.get("requests", 1), t0=it.get("t0"), t1=it.get("t1"),
                        summary=it.get("summary") or f"{lbl} on {site}{it.get('uri_path') or ''}")

    # 3. Detected Episodes -> Direct Entity-to-Entity severity links
    for ep in out_eps:
        is_base = ep.get("state") == "base"
        is_rel = (not is_base) and (ep.get("state") == "chain" or ep.get("group") is not None
                                    or ep.get("sev") == "high" or bool(ep.get("creds")))
        eid = ep["id"]
        src = ep.get("source") or ""
        sev = ep.get("sev") or "low"
        # Concise link label (prefer detection title over long headline)
        dets = ep.get("detections") or []
        ep_rules = [str(d.get("rule") or "").strip().lower() for d in (ep.get("det_items") or ()) if d.get("rule")]
        short_lbl = dets[0] if dets else (ep.get("headline") or ep.get("what") or "Activity")
        if len(dets) > 1:
            short_lbl = f"{dets[0]} (+{len(dets) - 1})"
        emitted = 0

        # 3a. Direct semantic pairs from interpreted event fields (no silent events[:40] cap; never guess host[0] on multi-host episodes)
        seen_pairs = set()
        ep_hosts_clean = [h for h in (ep.get("hosts") or ()) if h]
        unambig_ep_host = ep_hosts_clean[0] if len(ep_hosts_clean) == 1 else ""
        for ev in (ep.get("events") or ()):
            flds = ev[4] if len(ev) > 4 and isinstance(ev[4], dict) else {}
            ev_host = ev[1] or unambig_ep_host
            subj = flds.get("subject_account") or flds.get("user") or ""
            tgt = flds.get("target_account") or flds.get("target_user") or ""
            sip = flds.get("src_ip") or flds.get("client_ip") or ""
            if subj and tgt and subj.lower() != tgt.lower():
                pair = ("account", subj.lower(), "account", tgt.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("account", subj, "account", tgt, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1
            if sip and ev_host and sip.lower() != ev_host.lower():
                pair = ("ip", sip.lower(), "host", ev_host.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("ip", sip, "host", ev_host, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1
            elif (tgt or subj) and ev_host:
                acct = tgt or subj
                pair = ("account", acct.lower(), "host", ev_host.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("account", acct, "host", ev_host, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1

        # 3b. Episode-level entity relations (exfil/download, key -> host, key -> driver)
        ep_keys = list(ep.get("key_entities") or [])
        ep_hosts = list(ep.get("hosts") or [])
        ep_ents = [x for x in (ep.get("ents") or []) if x.get("linkable") or x.get("driver")]
        is_outbound = any(d.get("phase") in ("exfil", "c2") for d in (ep.get("det_items") or [])) or \
            any(w in short_lbl.lower() for w in ("upload", "exfil", "download", "dump", "archive", "reverse shell"))

        if is_outbound and ep_hosts:
            remote_ents = [x for x in ep_ents if x.get("typ") in ("ip", "url", "domain")
                           and x["value"].lower() not in {h.lower() for h in ep_hosts}]
            for h in ep_hosts:
                for re_ent in remote_ents:
                    add_rel("host", h, re_ent["typ"], re_ent["value"], short_lbl, "exfil", sev,
                            relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=ep.get("count", 1),
                            t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                    emitted += 1

        ep_cat = "detection" if dets else ("change" if ep["kind"] == "change" else "detection")
        # A17: never form a Cartesian product of multiple keys x multiple hosts/entities; only pair when unambiguous
        if emitted == 0 and ep_keys and ep_hosts and (len(ep_keys) == 1 or len(ep_hosts) == 1):
            for k in ep_keys:
                for h in ep_hosts:
                    if k.lower() != h.lower():
                        add_rel(infer_type(k), k, "host", h, short_lbl,
                                ep_cat, sev,
                                relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=ep.get("count", 1),
                                t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                        emitted += 1

        if emitted == 0 and ep_keys and ep_ents and (len(ep_keys) == 1 or len(ep_ents) == 1):
            for k in ep_keys:
                for ent in ep_ents:
                    if k.lower() != ent["value"].lower():
                        add_rel(infer_type(k), k, ent["typ"], ent["value"], short_lbl,
                                ep_cat, sev,
                                relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=ep.get("count", 1),
                                t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                        emitted += 1

        # 3c. Source-level change edge only for change episodes owned by explicit key entities (never invent an actor from host[0]/ents[0])
        if emitted == 0 and ep.get("kind") == "change" and not ep.get("creds") and src and ep_keys:
            for k in ep_keys:
                add_rel(infer_type(k), k, "source", src, short_lbl,
                        ep_cat, sev,
                        relevant=is_rel, ep_id=eid, source=src, rules=ep_rules, count=ep.get("count", 1),
                        t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")

    # 4. Structured Logons (Account -> Host when notable)
    for row in logon_rows or []:
        acc, host = row.get("account") or "", row.get("host") or ""
        ok, bad, lk = int(row.get("ok") or 0), int(row.get("bad") or 0), int(row.get("locked") or 0)
        if not acc or not host:
            continue
        notable = bad >= 3 or lk > 0 or bool(row.get("after_lock")) or (ok > 0 and bad > 0)
        if not notable:
            continue
        sev = "high" if (row.get("after_lock") or (ok > 0 and bad >= 5)) else ("medium" if bad >= 3 else "low")
        bits = []
        if bad:
            bits.append(f"{bad} failed")
        if ok:
            bits.append(f"{ok} OK")
        if lk:
            bits.append("locked")
        add_rel("account", acc, "host", host, "Logon (" + ", ".join(bits) + ")", "logon", sev,
                relevant=(sev in ("high", "medium")), source=row.get("sources") or "",
                count=ok + bad, t0=row.get("t0"), t1=row.get("t1"),
                summary=f"{acc} on {host}: {', '.join(bits)}")

    # 5. Direct Process-Command <-> Suricata/IDS correlation links
    for lk in (cmd_ids_links or ()):
        src_h = lk.get("src_host") or ""
        dst_t = lk.get("dst") or ""
        if src_h and dst_t and src_h.lower() != dst_t.lower():
            add_rel("host", src_h, infer_type(dst_t), dst_t,
                    f"{lk['binary']} → IDS ({lk['ids_ep']})", "ids_cmd", lk.get("sev") or "high",
                    relevant=True, ep_ids=[lk["cmd_ep"], lk["ids_ep"]],
                    summary=f"{lk['cmd_ep']} ({lk['binary']}) correlated with {lk['ids_ep']} ({lk['signature']}) via {lk['via']}",
                    t0=lk.get("t0"), t1=lk.get("t1"))

    # 6. High/Medium PowerShell payloads & correlated Logon -> PowerShell sessions
    win_an = windows_analysis or {}
    for g in (win_an.get("powershell_groups") or ()):
        gsev = g.get("severity") or "info"
        if gsev not in ("high", "medium") and not g.get("applocker_blocked"):
            continue
        rsev = "high" if gsev == "high" else "medium"
        lbl = "PowerShell: " + ((g.get("categories") or ["payload"])[0].replace("_", " "))
        summ = g.get("summary") or lbl
        g_rules = [_PS_RULES[c] for c in g.get("categories") or () if c in _PS_RULES]
        g_hosts = g.get("hosts") or []
        g_accts = g.get("accounts") or []
        g_eps = g.get("episodes") or []
        for h in g_hosts:
            for a in g_accts:
                add_rel("account", a, "host", h, lbl, "detection", rsev,
                        relevant=True, ep_ids=g_eps, rules=g_rules, count=g.get("count", 1),
                        t0=g.get("t0"), t1=g.get("t1"), summary=summ)
            iocs = g.get("iocs") or {}
            for tgt_val in (iocs.get("urls") or []) + (iocs.get("hosts") or []) + (iocs.get("ips") or []):
                if tgt_val and tgt_val.lower() != h.lower():
                    add_rel("host", h, infer_type(tgt_val), tgt_val, lbl, "exfil", rsev,
                            relevant=True, ep_ids=g_eps, rules=g_rules, count=g.get("count", 1),
                            t0=g.get("t0"), t1=g.get("t1"), summary=summ)
    for ch in (win_an.get("logon_chains") or ()):
        csev = ch.get("max_sev") or "info"
        if not ch.get("remote") and csev not in ("high", "medium"):
            continue
        rsev = csev if csev in ("high", "medium") else "low"
        if ch.get("src_ip") and ch.get("host"):
            lbl = f"Logon → PowerShell ({ch.get('execution_count', 1)}×)"
            add_rel("ip", ch["src_ip"], "host", ch["host"], lbl, "logon", rsev,
                    relevant=(rsev in ("high", "medium")), ep_ids=ch.get("episodes") or [],
                    count=ch.get("execution_count", 1), t0=ch.get("t_logon"), t1=ch.get("t_logon"),
                    summary=f"{ch.get('account') or 'unknown account'} from {ch['src_ip']} ({ch.get('logon_type_label') or ch.get('logon_type')}) on {ch['host']}")

    rows = sorted(by_key.values(), key=lambda x: (
        not x["hard"], sev_rank.get(x["sev"], 2), not x["relevant"], -x["count"], x["t0"] is None, x["t0"] or 0
    ))
    for i, r in enumerate(rows, 1):
        r["id"] = f"R{i}"
    return rows
