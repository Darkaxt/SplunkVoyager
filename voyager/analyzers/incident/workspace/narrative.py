"""The report's "What happened" paragraph."""


def _told(e, mask, steps_of, source=False):
    """One episode as the opening names it: a change by what changed (its source only with `source`: the scenario
    lines and the table say where), with any detection folded into its window told as inside it; a detection by its
    title."""
    titles = list(dict.fromkeys(t for t in (str((st.get("f") or {}).get("title") or "").strip() for st in steps_of(e))
                                if t))
    if e.get("kind") == "change":
        what, src = mask(e.get("what") or "a change"), e.get("source")
        if source and src:
            told = what.replace("in this source", f"in {src}") if "in this source" in what else f"{what} in {src}"
        else:
            told = what.replace(" in this source", "")
        return told + (f", with {' and '.join(titles)} inside its window" if titles else "")
    return ", ".join(titles) or mask(e.get("what") or "")


def _chronology(scen, mask, steps_of, in_time_order):
    """The episodes in their actual time order (episodes.in_time_order, the order the scenario lines, the table and
    the unrelated groups tell too): windows that overlap the ones told so far are told together as overlapping
    windows, linked by the entity they share (an overlap is no proof the events were simultaneous), and "->" only
    where the windows told so far end before the next starts."""
    told = {id(e): _told(e, mask, steps_of) for e in scen}
    def what(e):
        return mask(e.get("what") or "a change").replace(" in this source", "")
    where = {}                                  # the same change told of different sources: each names its source
    for e in scen:
        if e.get("kind") == "change":
            where.setdefault(what(e), set()).add(e.get("source"))
    for e in scen:
        if e.get("kind") == "change" and len(where[what(e)]) > 1:
            told[id(e)] = _told(e, mask, steps_of, source=True)

    def counted(texts):                         # identical steps told once, with how many there are
        n = {}
        for t in texts:
            n[t] = n.get(t, 0) + 1
        return [t + (f" ({c} times)" if c > 1 else "") for t, c in n.items()]
    out = []
    for g in ([(e, told[id(e)]) for e in run] for run in in_time_order([e for e in scen if told[id(e)]])):
        if len(g) == 1:
            out.append(g[0][1])
            continue
        ids = {id(e) for e, _ in g}
        via = dict.fromkeys(mask(lk["to"]["ents"][lk["via"][0]]) for e, _ in g
                            for lk in ([e["link"]] if e.get("link") else []) + list(e.get("also") or ())
                            if id(lk["to"]) in ids)
        out.append(" and ".join(counted(t for _, t in g))
                   + (f" (overlapping windows, linked by {' and '.join(via)})" if via else " (overlapping windows)"))
    runs = []                                   # the same step again and again, in sequence: once, with its count
    for s in out:
        if runs and runs[-1][0] == s:
            runs[-1][1] += 1
        else:
            runs.append([s, 1])
    return " -> ".join(s + (f" ({n} times)" if n > 1 else "") for s, n in runs)


def _made_of(scen, mask, steps_of):
    """What linked episodes are, each kind once with how often, in the order they first appear."""
    n = {}
    for e in scen:
        if told := _told(e, mask, steps_of):
            n[told] = n.get(told, 0) + 1
    return "; ".join(t + (f" ({c} times)" if c > 1 else "") for t, c in n.items())


def what_happened_narrative(res, model, snap, ep=None):
    """Build a concise 2-4 sentence plain-language 'What happened' summary strictly from computed facts
    (generic wording, zero source-specific phrasing).

    Covers:
      (a) what happened to the key entity (lockout then logon, Kerberos pre-auth burst, post-exposure targets);
      (b) the most likely attack chain and whether it links to the key entity or is independent of it;
      (c) which clear passwords were exposed and how, named for a person ('password of <account> (Kn)');
      (d) what is not established (initial access, data taken out / unseen signals).
    """
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr, episodes as ep_mod

    if ep is None:
        ep = inc.episodes_of(res, model)
    assess = (snap or {}).get("assessment") or {}
    chains = assess.get("chains") or {}
    blast = assess.get("blast_radius") or []
    creds_assess = assess.get("credentials") or []
    ka = (snap or {}).get("kerberos_analysis") or {}
    logons = (snap or {}).get("logons") or {}
    profiles = logons.get("accounts") or []

    anchor_obj = chains.get("anchor")
    anchor = str((anchor_obj.get("label") if isinstance(anchor_obj, dict) else anchor_obj) or "").strip()
    if not anchor:
        keys = [str(k) for k in ((snap or {}).get("keys") or (model or {}).get("keys") or ()) if k]
        anchor = keys[0] if keys else ""
    anchor_low = anchor.lower()

    def _iter_ep_ents(e):
        ents = (e or {}).get("ents") or ()
        if isinstance(ents, dict):
            for k in ents:
                if isinstance(k, tuple) and len(k) == 2:
                    yield k[0], k[1]
        elif isinstance(ents, list):
            for x in ents:
                if isinstance(x, dict):
                    yield x.get("typ") or "", str(x.get("value") or "").lower()
                elif isinstance(x, (list, tuple)) and len(x) >= 2:
                    yield x[0], str(x[1]).lower()

    def _matches_anchor(val):
        s = str(val or "").strip().lower()
        if not s or not anchor_low:
            return False
        if s == anchor_low:
            return True
        return s.rsplit("\\", 1)[-1].split("@", 1)[0] == anchor_low.rsplit("\\", 1)[-1].split("@", 1)[0]

    # an account something keeps trying though it is refused explains itself: that is the story
    refused = ((res or {}).get("logons") or {}).get("refused") or ()
    sentences = [r["text"] for r in refused]

    # (a) What happened to the key entity / anchor
    if anchor and not refused:
        facts_a = []
        prof = next((p for p in profiles if _matches_anchor(p.get("account"))), None)
        if prof:
            if prof.get("after_lock"):
                facts_a.append("account lockout followed by a successful logon")
            elif prof.get("after_failures") and any(
                    f.get("rule") == "auth.valid" and any(_matches_anchor(a) for a in f.get("accounts") or ())
                    for f in (res or {}).get("findings") or ()):        # a few typing errors are no finding
                facts_a.append(f"a successful logon after {int(prof.get('bad') or 0):,} failed attempts")
            elif prof.get("locked"):
                facts_a.append(f"{int(prof['locked']):,} account lockout event(s)")
        # Kerberos findings touching the key entity
        kerb_titles = []
        for kf in (ka.get("findings") or []):
            if any(_matches_anchor(a) for a in (kf.get("accounts") or ())):
                ttl = str(kf.get("title") or "").strip()
                if ttl and ttl.lower() not in {t.lower() for t in kerb_titles}:
                    kerb_titles.append(ttl[0].lower() + ttl[1:] if ttl else ttl)
        if kerb_titles:
            facts_a.append("Kerberos " + " and ".join(kerb_titles[:2]))
        # Post-exposure new targets for the key entity
        post_note = ""
        for b in blast:
            if _matches_anchor(b.get("asset")) and b.get("post_use"):
                post_note = str(b["post_use"]).strip()
                break
        if not post_note:
            for c in creds_assess:
                if _matches_anchor(c.get("account")) and c.get("post_use"):
                    post_note = str(c["post_use"]).strip()
                    break
        if post_note:
            facts_a.append(post_note[0].lower() + post_note[1:])
        if facts_a:
            if len(facts_a) == 1:
                body_a = facts_a[0]
            elif len(facts_a) == 2:
                body_a = f"{facts_a[0]} and {facts_a[1]}"
            else:
                body_a = ", ".join(facts_a[:-1]) + ", and " + facts_a[-1]
            sentences.append(f"Key entity {anchor} showed {body_a}.")

    # (b) The most closely linked activity, called an attack chain only when one is established (a compromise lead or
    # a high-severity detection in it), and whether the key entity takes part in it, links to it or is independent
    groups = [g for g in ((ep or {}).get("groups") or ()) if g]
    scen_has_entry = False
    anchor_unlinked = False
    chain_word = "the chain"
    if groups:
        scen = groups[0]
        scen_hosts = set()
        scen_rules = set()
        for e in scen:
            for st in ep_mod.steps_of(e):
                rl = str((st.get("f") or {}).get("rule") or "").strip()
                if rl:
                    scen_rules.add(rl)
                for h in (st.get("hosts") or ()):
                    scen_hosts.add(str(h).lower())
            for (typ, low) in _iter_ep_ents(e):
                if typ in ("host", "domain"):
                    scen_hosts.add(low)
        scen_has_entry = bool(inc.entry_assessment(ep)["verified"])
        refs = [e["n"] for e in scen]
        numbers = [int(ref[1:]) for ref in refs]
        consecutive = all(b == a + 1 for a, b in zip(numbers, numbers[1:]))
        span_refs = f"{refs[0]}–{refs[-1]}" if len(refs) > 1 and consecutive else ", ".join(refs)
        beh = (res or {}).get("behaviour") or {}
        # established only by evidence of THIS activity: a compromise lead whose supporting episodes are in it, or an
        # entry verified here by an observed effect; a lead resting elsewhere or severity alone does not promote it
        lead_b = beh.get("lead") or {}
        established = scen_has_entry or (
            beh.get("verdict") == "lead" and lead_b.get("kind") == "compromise"
            and bool({str(x) for x in (lead_b.get("supporting_eps") or ())} & {str(e.get("n")) for e in scen}))
        # what may be an attack is told in its order; daily work by what it is made of, its episodes are listed below
        daily = beh.get("verdict") == "benign" or lead_b.get("kind") == "refused_account"
        chain_desc = (_made_of(scen, inc.mask, ep_mod.steps_of) if daily and not established
                      else _chronology(scen, inc.mask, ep_mod.steps_of, ep_mod.in_time_order)) or "linked activity"
        # #120: the key entities that take part come from the episode model (keyed_by), the one place that decides it;
        # episodes from before it fall back to matching the anchor
        if any("keyed_by" in e for e in scen):
            takes = list(dict.fromkeys(k for e in scen for k in (e.get("keyed_by") or ())))
        else:
            takes = [anchor] if any(_matches_anchor(k_e) for e in scen for (_, k_e) in _iter_ep_ents(e)) or any(
                _matches_anchor(v) for e in scen if e.get("kind") == "change"
                for v in ep_mod._split_vals((((e.get("obj") or {}).get("f") or {}).get("value")))) else []
        link_clause = ""
        if anchor:
            linked_paths = [
                p for p in (chains.get("paths") or [])
                if str(p.get("target") or "").lower() in scen_hosts and p.get("likelihood") in ("high", "moderate")
            ]
            indep_paths = [
                p for p in (chains.get("paths") or [])
                if str(p.get("target") or "").lower() in scen_hosts and p.get("likelihood") in ("independent", "unlinked")
            ]
            if linked_paths:
                best_p = max(linked_paths, key=lambda p: int(p.get("pct") or 0))
                link_clause = f", linked forward in time from {anchor} ({best_p.get('likelihood_label') or 'linked'})"
            elif takes:
                link_clause = f", in which {', '.join(takes)} take{'s' if len(takes) == 1 else ''} part"
            elif indep_paths:
                anchor_unlinked = True
                link_clause = f", which appears independent of {anchor} (no time-consistent link from {anchor} to those targets)"
            else:
                anchor_unlinked = True
                link_clause = f"; no link to {anchor} is established"
        lead_w = "The most likely attack chain is" if established else "The most closely linked activity is"
        chain_word = "the chain" if established else "this activity"
        sentences.append(f"{lead_w} {chain_desc} ({span_refs}){link_clause}.")

        # If a high-severity Kerberos finding precedes the chain's opening episode and is not in it, call it out
        scen_t0 = scen[0].get("t")
        if scen_t0 is not None:
            earlier_kerb = [
                kf for kf in (ka.get("findings") or [])
                if str(kf.get("severity") or "").lower() == "high"
                and kf.get("t0") is not None and float(kf["t0"]) < float(scen_t0)
                and str(kf.get("rule") or "") not in scen_rules
            ]
            if earlier_kerb:
                ek = min(earlier_kerb, key=lambda x: float(x["t0"]))
                ek_ttl = str(ek.get("title") or ek.get("rule") or "Kerberos activity").strip()
                ek_ttl_l = ek_ttl[0].lower() + ek_ttl[1:] if ek_ttl else ek_ttl
                sentences.append(
                    f"An earlier high-severity Kerberos finding ({ek_ttl_l}, at {inc.when(ek['t0'])}) "
                    f"precedes {chain_word} and is not linked to it."
                )

    # (c) Clear passwords exposed and how, named for a person ("password of <account> (Kn)")
    raw_creds = (model or {}).get("creds") or []
    clear_pws = []
    for r in raw_creds:
        verd = str(r.get("verdict") or "")
        ctype = cr.cred_type(r.get("value") or "", r.get("fields") or (), verd)
        if verd in (cr.CLEAR, cr.PRIVATE_KEY) and ctype in ("Password", "Private Key"):
            clear_pws.append((r, ctype))
    if clear_pws:
        chan_label = {
            "ran": "on process command lines",
            "body": "in request bodies or headers",
            "url": "in request URLs",
            "log": "in log records",
        }
        by_chan = {}
        for r, ctype in clear_pws:
            ch_raw = r.get("channels")
            if isinstance(ch_raw, dict):
                ch = next(iter(ch_raw), "log")
            elif isinstance(ch_raw, (list, tuple, set)):
                ch = next(iter(ch_raw), "log")
            elif isinstance(ch_raw, str) and ch_raw:
                ch = ch_raw
            else:
                ch = "log"
            if ch not in chan_label:
                ch = "log"
            acc = str(r.get("account") or "").strip()
            has_acc = bool(acc and acc.lower() != "not named")
            kind_w = "private key" if ctype == "Private Key" else "password"
            lbl = f"{kind_w} of {acc} ({r['n']})" if has_acc else f"unnamed {kind_w} ({r['n']})"
            by_chan.setdefault(ch, []).append((r["n"], lbl))
        chan_parts = []
        for ch in ("ran", "body", "url", "log"):
            items = by_chan.get(ch)
            if not items:
                continue
            if len(items) <= 4:
                names_s = ", ".join(lbl for _, lbl in items)
            else:
                refs = sorted((n for n, _ in items), key=inc._natural)
                names_s = f"{len(items)} passwords ({refs[0]}–{refs[-1]})"
            chan_parts.append(f"{chan_label[ch]} ({names_s})")
        if chan_parts:
            sentences.append("Clear passwords were exposed " + "; ".join(chan_parts) + ".")

    post_reset = list(chains.get("post_reset_alerts") or ())
    if not post_reset:
        post_reset = [
            str(p.get("target") or "") for p in (chains.get("paths") or ())
            if p.get("status") == "used_after_reset" and p.get("target")
        ]
    if post_reset:
        sentences.append(
            f"Persistence warning ({', '.join(dict.fromkeys(post_reset))}): "
            "the account was used after its password was reset."
        )

    # Command evidence assessment highlights (Stage B2: surface once, distinguishing exposure/malice/malfunction)
    cmd_asmt = ((snap or {}).get("command_evidence") or {}).get("assessment") or {}
    cmd_hl = cmd_asmt.get("highlights") or []
    if cmd_hl:
        cbc = cmd_asmt.get("counts_by_category") or {}
        parts_c = []
        if cbc.get("unauthorized_or_suspicious"):
            parts_c.append(f"{int(cbc['unauthorized_or_suspicious'])} suspicious/unauthorized group(s)")
        if cbc.get("insecure_automation"):
            parts_c.append(f"{int(cbc['insecure_automation'])} insecure automation group(s)")
        if cbc.get("malfunction"):
            parts_c.append(f"{int(cbc['malfunction'])} malfunctioning/failing group(s)")
        if parts_c:
            lim = " (some parent links remain uncertain)" if cmd_asmt.get("parent_unknown_groups") else ""
            sentences.append("Command assessment identified " + ", ".join(parts_c) + lim + ".")
        lead = cmd_hl[0]
        sentences.append(f"Review {lead['group_id']} ({lead['executable']}): {lead['most_plausible']}")

    # (d) What is not established
    gaps = []
    if not scen_has_entry:
        gaps.append("initial access")
    elif anchor and anchor_unlinked:
        gaps.append(f"how {anchor} was initially accessed")
    # #122: absence is said of the key entities' activity only, not of a chain no key entity takes part in
    from voyager.analyzers.incident.answers import scenario_steps
    steps = scenario_steps((model or {}).get("steps") or [], ep)
    ids_steps = [x for x in steps if (x.get("f") or {}).get("rule") == "ids.alert"]
    found = [x for x in steps if x not in ids_steps]
    if not any(x.get("phase") == "exfil" for x in found):
        gaps.append("whether any data was taken out")
    if not any(inc.is_command_step(x) for x in found):
        gaps.append("whether any commands ran")
    if gaps and not (refused and not groups):
        if len(gaps) == 1:
            g_txt = gaps[0]
        elif len(gaps) == 2:
            g_txt = f"{gaps[0]} and {gaps[1]}"
        else:
            g_txt = ", ".join(gaps[:-1]) + ", and " + gaps[-1]
        sentences.append(f"Not established from the pulled logs: {g_txt}.")

    return " ".join(sentences)
