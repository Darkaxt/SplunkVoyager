"""How the scenario started: the first observation, the suspected entry mechanism, and whether direct positive
follow-on evidence shows it succeeded."""
from voyager.analyzers.incident.evidence import mask
from voyager.analyzers.incident.fmt import _plural, when
from voyager.analyzers.incident.lines import _ep_short
from voyager.analyzers.incident.phases import ENTRY, _CLOUD_ENTRY_RULES, _UNVERIFIED_BURST_RULES, phase_of


_NEGATIVE_OUTCOMES = frozenset({"fail", "failure", "failed", "denied", "blocked", "error", "locked"})


_FAILED_AUTH_RULES = frozenset({"auth.failed", "auth.fail", "auth.lockout", "auth.bruteforce", "auth.spray"})


def _step_time(step):
    f = (step or {}).get("f") or {}
    t = f.get("t0")
    if t is None:
        t = f.get("t1")
    return t


def _step_entities(step):
    """Extract normalized concrete entity sets directly from a single step (never transitively via a group):
    accounts, hosts (hosts/sites/domains), ips, and sessions (session/LogonId)."""
    accounts, hosts, ips, sessions = set(), set(), set(), set()
    if not isinstance(step, dict):
        return {"accounts": accounts, "hosts": hosts, "ips": ips, "sessions": sessions}

    def _add(bucket, val):
        if not val:
            return
        if isinstance(val, (list, tuple, set)):
            for x in val:
                _add(bucket, x)
            return
        s = str(val).strip().lower()
        if s:
            bucket.add(s)

    def _add_pair(typ, val):
        tl = str(typ or "").strip().lower()
        if tl in ("account", "user"):
            _add(accounts, val)
        elif tl in ("host", "domain", "site"):
            _add(hosts, val)
        elif tl == "ip":
            _add(ips, val)
        elif tl in ("session", "logon_id", "logonid"):
            _add(sessions, val)

    ents = step.get("ents")
    if isinstance(ents, dict):
        for k in ents:
            if isinstance(k, (tuple, list)) and len(k) >= 2:
                _add_pair(k[0], k[1])
    elif isinstance(ents, (list, tuple, set)):
        for item in ents:
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                _add_pair(item[0], item[1])
            elif isinstance(item, dict):
                _add_pair(item.get("typ") or item.get("type"), item.get("value"))

    _add(hosts, step.get("hosts"))
    f = step.get("f") or {}
    if isinstance(f, dict):
        _add(accounts, f.get("accounts"))
        _add(accounts, f.get("account"))
        _add(accounts, f.get("user"))
        _add(hosts, f.get("hosts"))
        _add(hosts, f.get("host"))
        _add(hosts, f.get("sites"))
        _add(hosts, f.get("site"))
        _add(ips, f.get("addresses"))
        _add(ips, f.get("ips"))
        _add(ips, f.get("source_ips"))
        _add(ips, f.get("src_ip"))
        _add(ips, f.get("ip"))
        for sk in ("sessions", "session_id", "logon_ids", "logon_id", "subject_logon_id", "target_logon_id"):
            _add(sessions, f.get(sk))
    return {"accounts": accounts, "hosts": hosts, "ips": ips, "sessions": sessions}


def _is_positive_follow_on(step, mech_src, mech_ents, mech_t=None, fallback_t=None):
    """Return True iff `step` contains at least one strictly-later (when `mech_t` is given) OBSERVED
    positive follow-on observation (a process/command that actually ran, a successful logon of the
    same account, or an explicit success outcome recording an effect) that shares a concrete entity
    DIRECTLY with the mechanism. Mixed sent/ran steps are split into separate observations so the
    ran observation can verify when strictly later while the sent observation never verifies."""
    from voyager.analyzers.incident import temporal
    f = (step or {}).get("f") or {}
    if not f or not mech_ents:
        return False
    rule = str(f.get("rule") or "").strip().lower()
    if rule in _UNVERIFIED_BURST_RULES or rule in _FAILED_AUTH_RULES:
        return False
    outcome = str(f.get("outcome") or "").strip().lower()
    if outcome in _NEGATIVE_OUTCOMES:
        return False
    ph = step.get("phase") or phase_of(f)
    if ph in ("guessing", "probing", "follow"):
        return False
    st_ents = _step_entities(step)
    same_account = bool(mech_ents["accounts"] & st_ents["accounts"])
    same_host = bool(mech_ents["hosts"] & st_ents["hosts"])
    same_session = bool(mech_ents["sessions"] & st_ents["sessions"])
    same_ip = bool(mech_ents["ips"] & st_ents["ips"])

    st_src = str(f.get("source") or "")
    independent = bool(st_src and mech_src and st_src != mech_src)
    cat = str(f.get("cat") or "").strip().lower()
    title_l = str(f.get("title") or "").lower()

    obs_list = temporal.observations_from_step(step)
    for obs in obs_list:
        obs_t = obs.get("t0") if obs.get("t0") is not None else fallback_t
        if mech_t is not None and (obs_t is None or obs_t <= mech_t):
            continue
        o_out = obs.get("outcome")
        if o_out in (temporal.OUTCOME_TRANSPORT_SUCCESS, temporal.OUTCOME_ATTEMPT_SENT, temporal.OUTCOME_FAILED):
            continue
        if cat == "logon" or ph == "valid":
            ok_n = int(f.get("ok") or 0)
            bad_n = int(f.get("bad") or 0)
            if ok_n == 0 and bad_n > 0:
                continue
            positive_logon = (
                ok_n > 0 or bool(f.get("after_lock")) or outcome == "success"
                or "4624" in rule or "4624" in title_l or "succeeded" in title_l or "successful logon" in title_l
            )
            if positive_logon and same_account and (independent or outcome == "success" or ok_n > 0):
                return True
            continue
        if obs.get("seen") == "ran" and o_out == temporal.OUTCOME_EFFECT:
            if same_account or same_host or same_session:
                return True
        if outcome in ("success", temporal.OUTCOME_EFFECT) and o_out == temporal.OUTCOME_EFFECT:
            if same_account or same_host or same_session or same_ip:
                return True
    return False


def _is_entry_mechanism(step):
    """True when `step` may act as an opening entry mechanism; cloud sign-in/delegation require outcome == success."""
    f = (step or {}).get("f") or {}
    if not f:
        return False
    rule = str(f.get("rule") or "")
    if rule in _UNVERIFIED_BURST_RULES:
        return False
    if rule in _CLOUD_ENTRY_RULES:
        return str(f.get("outcome") or "").strip().lower() == "success"
    return phase_of(f) in ENTRY


def entry_assessment(ep):
    """Separate first observation, suspected entry mechanism, and direct positive follow-on proof.
    Probing, persistence, unverified bursts, failed attempts, bare cross-source drift, transitive-only
    group neighbors, request-only commands, bare HTTP 2xx, and equal-timestamp events never verify
    probable entry."""
    groups = [g for g in ((ep or {}).get("groups") or ()) if g]
    s = (ep or {}).get("start") or (groups[0][0] if groups else None)
    if s is None:
        return {"start": None, "after": [], "inside_after": [], "mechanism": None, "verified": False,
                "open_rules": set()}
    scen = groups[0] if groups else [s]
    open_steps = ([s["obj"]] if s.get("kind") == "detection" and s.get("obj") else []) + list(s.get("inside") or ())
    open_steps.sort(key=lambda st: (_step_time(st) is None, _step_time(st) or 0))
    open_rules = {str((x.get("f") or {}).get("rule") or "") for x in open_steps}
    mechanism = next((x for x in open_steps if _is_entry_mechanism(x)), None)
    mech_f = (mechanism or {}).get("f") or {}
    mech_t = _step_time(mechanism) if mechanism is not None else None
    if mech_t is None:
        mech_t = s.get("t")
    mech_src = str(mech_f.get("source") or s.get("source") or "")
    mech_ents = _step_entities(mechanism) if mechanism is not None else None
    after = [e for e in scen if e is not s and e.get("t") is not None and mech_t is not None and e["t"] > mech_t]
    inside_after = []
    # Positive compatible observation sharing a concrete entity directly with the mechanism, strictly later:
    # check both later steps inside the start episode itself and later episodes in the scenario.
    if mechanism is not None and mech_t is not None:
        for st in open_steps:
            if st is mechanism:
                continue
            if _is_positive_follow_on(st, mech_src, mech_ents, mech_t=mech_t, fallback_t=_step_time(st)):
                inside_after.append(st)
    verified = bool(inside_after)
    if mechanism is not None and mech_t is not None and not verified:
        for e in after:
            e_steps = ([e["obj"]] if e.get("kind") == "detection" and e.get("obj") else []) + list(e.get("inside") or ())
            for st in e_steps:
                eff_t = _step_time(st)
                if eff_t is None:
                    eff_t = e.get("t")
                if _is_positive_follow_on(st, mech_src, mech_ents, mech_t=mech_t, fallback_t=eff_t):
                    verified = True
                    break
            if verified:
                break
    return {"start": s, "after": after, "inside_after": inside_after, "mechanism": mechanism,
            "verified": verified, "open_rules": open_rules}


def how_it_started(ep):
    """The start of the scenario (its first linked episode), separating first observation, suspected mechanism,
    and whether success is shown by direct positive follow-on evidence."""
    info = entry_assessment(ep)
    s = info["start"]
    if s is None:
        timed = [e for e in ep["all"] if e["t"] is not None]
        rest = [e for e in timed if e.get("keyed", True) and e["state"] not in ("base", "unrelated")] or \
            [e for e in timed if e.get("keyed", True)]
        if not rest:
            return ("initial access not established: no episode " + ("of the key entities " if ep.get("keys") else "")
                    + "has a time.")
        why = ("no linked episodes involve the key entities" if ep.get("unrelated")
               else "no episode shares an entity with another")
        return f"initial access not established from the pulled logs: {why}; the earliest is {_ep_short(rest[0])}."
    after = info["after"]
    entry = info["mechanism"]
    if entry is None and "kerb.kerberoast" in info["open_rules"]:
        text = "The first linked activity was a burst of service-ticket requests; the logs do not establish how access was obtained"
        if ep["threads"]:
            text += "; other linked episodes, not linked to it, begin at " + ", ".join(e["n"] for e in ep["threads"])
        return text + "."
    text = f"the scenario begins with {_ep_short(s)}"
    if entry is not None and info["verified"]:
        if after:
            follow = f"the probable entry point: {_plural(len(after), 'later episode')} of the scenario follow it"
        else:
            n_in = len(info.get("inside_after") or ())
            follow = (f"the probable entry point: {_plural(n_in, 'later follow-on detection')} inside the same "
                      f"window {'follows' if n_in == 1 else 'follow'} it")
        if entry is s["obj"]:
            text += ", " + follow
        else:                                       # a change whose window holds the attack detection
            text += f"; inside it, {mask(entry['f']['title'])} at {when(entry['f']['t0'])} is {follow}"
    elif entry is not None:
        mech_txt = mask(entry["f"]["title"])
        text += (f"; {mech_txt} is a suspected mechanism, but initial access success is not established by "
                 f"independent follow-on evidence")
    else:
        text += ("; how access was first gained is not established: nothing before it shares an entity with it "
                 "(the opening observation does not prove initial entry)")
    if ep["threads"]:
        text += "; other linked episodes, not linked to it, begin at " + ", ".join(e["n"] for e in ep["threads"])
    return text + "."
