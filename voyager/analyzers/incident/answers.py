"""The answers of "What happened" (how it started, commands, credentials in clear and where they were disclosed,
logons, data taken out, IDS alerts, what was not checked), scope and limits, indicators and recommended actions."""
import re

from voyager.analyzers.incident.entry import how_it_started
from voyager.analyzers.incident.evidence import _bare, _channel, _step_channel
from voyager.analyzers.incident.fmt import _amount, _natural, _nums, _plural, _span, _where, fresh_counts, gap, when
from voyager.analyzers.incident.model import episodes_of
from voyager.analyzers.incident.phases import PHASE
from voyager.analyzers.incident import signin_lock


# how a command was seen, from where its evidence sat: (key, verb for many events, verb for one)
_SEEN = (("ran", "ran as processes", "ran as a process"),
         ("sent", "were sent in requests, not shown to have run", "was sent in a request, not shown to have run"),
         ("log", "were seen in logs", "was seen in a log"))


def _seen(where):
    if where == "run as a process":
        return "ran"
    return "sent" if where.startswith(("in ", "outside the URL")) else "log"


_NON_COMMAND_RULES = frozenset({
    "win.group", "win.account", "win.service", "win.task", "secrets.grant",
    "linux.persistence", "linux.privilege", "unix.sudo",
    "cloud.console_signin", "cloud.delegation", "cloud.api_change", "cloud.saas_change",
    "tracing.chain", "tracing.failure", "tracing.ambiguous_id",
    "app_audit.change", "app_audit.authz_deny", "app_audit.error_burst",
    "directory.bind_anomaly", "directory.recon", "directory.object_change",
    "mail.exfil", "mail.spoofing", "mail.fanout", "mail.relay_failure",
    "firewall.threat_alert", "firewall.port_scan", "firewall.deny_burst", "firewall.direct_ip_flow",
})


def _is_unconfirmed_attempt(step):
    """True when a step's structured outcome is a failure, attempt, or unknown rather than a confirmed result."""
    f = (step or {}).get("f") or {}
    if (f.get("rule") or "") == "unix.sudo":
        return True
    outcome = str(f.get("outcome") or "").strip().lower()
    return outcome in ("failure", "failed", "attempt", "partial", "unknown", "unclear")


_RAW_EVENT_HDR_RE = re.compile(r"\bEventID\s*=\s*.*\b(?:Channel|SystemTime|EventRecordID)\s*=", re.I)


def change_count(step):
    return int(step["f"].get("count") or len(step.get("events") or ()) or 1)


def is_command_step(step):
    """True only for actual command-line, shell, script, or process execution steps — never Windows
    Security / directory audit events (group add, account change, service install, task create)."""
    if step.get("phase") not in ("execution", "persistence", "created", "account", "service", "autostart", "task",
                                 "cron", "systemd", "ssh_keys", "profile", "linux_persist"):
        return False
    if _is_unconfirmed_attempt(step):
        return False
    rule = (step.get("f") or {}).get("rule") or ""
    if rule in _NON_COMMAND_RULES:
        return any(g.get("where") == "run as a process" for g in (step.get("patterns") or ()))
    return True


def _is_raw_event_template(text):
    return bool(_RAW_EVENT_HDR_RE.search(str(text or "")))


def how_commands_were_seen(steps):
    """The commands of these steps by how they were seen (owner: did commands run, or was the account only used for
    remote calls?): run as processes, sent in requests (injected in a parameter or carried in a body: an attempt),
    or seen in a log; each with its events and its most common pattern (the payload itself when it is the only
    one), and how many other patterns."""
    by = {}
    for x in steps:
        for g in x["patterns"]:
            by.setdefault(_seen(g["where"]), []).append(g)
    parts = []
    for key, many, one in _SEEN:
        gs = sorted(by.get(key, ()), key=lambda g: -g["count"])
        if not gs:
            continue
        n, g, more = sum(x["count"] for x in gs), gs[0], len(gs) - 1
        raw_pat = g["items"][0][0] if len(g["items"]) == 1 else g["pattern"]
        if _is_raw_event_template(raw_pat):
            parts.append(f"{_plural(n, 'event')} {one if n == 1 else many}")
            continue
        text = f"\"{raw_pat}\"" + \
            (f" {g['where']}" if key == "sent" and g["where"] else "")
        parts.append(f"{_plural(n, 'event')} {one if n == 1 else many}"
                     + (f", most common {text} and {_plural(more, 'other pattern')}" if more else f": {text}"))
    return "; ".join(parts)


_CRED_NAME = re.compile(r"(?i)([a-z][\w.-]*)[\"']?\s*[=:]\s*[\"']?(?:(?:basic|bearer|digest|negotiate|ntlm|token)\s+)?"
                        r"\*\*\*\*")


_USER_MASKED = re.compile(r"""(?<![\w-])(?:-u|--user)(?:\s+|=|,\s*)['"]?([^\s:'"]+):\*\*\*\*""")


# a masked secret field beside an account field, in either order ('password":"****","username":"x' or
# 'user=x&passwd=****'): the secret is that account's (field digest v21)
_PAIR_ACCT = r"""["']?(?:user(?:_?name)?|login|account)["']?\s*[=:]\s*["']?([A-Za-z0-9](?:(?!\\+[rnt"'])[^\s"'`&,;:{}\[\]()<>])*)"""


_PAIR_SECRET = r"""["']?([a-z][\w.-]*)["']?\s*[=:]\s*["']?\*\*\*\*["']?"""


_FIELD_PAIR = re.compile(rf"(?i){_PAIR_SECRET}\s*[,&;]\s*{_PAIR_ACCT}|{_PAIR_ACCT}\s*[,&;]\s*{_PAIR_SECRET}")


def cred_kinds(steps):
    """What appeared in clear, by name (a field such as db_password, an Authorization header, an access key ID, a
    private key), read from the masked evidence."""
    kinds, seen = [], set()

    def add(k):
        if k.lower() not in seen:                # a Windows account named in two cases is one account
            seen.add(k.lower())
            kinds.append(k)
    for s in steps:
        for g in s["patterns"]:
            for p, _, _ in g["items"]:
                for m in _USER_MASKED.finditer(p):       # the account whose password a command was given
                    add(f"password of {m.group(1)}")
                p = _USER_MASKED.sub(" ", p)
                for m in _FIELD_PAIR.finditer(p):
                    add(f"{m.group(1) or m.group(4)} of {m.group(2) or m.group(3)}")
                p = _FIELD_PAIR.sub(" ", p)
                for m in _CRED_NAME.finditer(p):
                    name = m.group(1)
                    add("Authorization header" if name.lower() == "authorization" else name)
                if "AKIA****" in p:
                    add("access key ID")
                if "[key material removed]" in p:
                    add("private key")
    return kinds


def creds_by_host(steps, channel=None):
    """Each credential kind with the hosts of the evidence it appeared in ("db_password on web-01, private key on
    db-01"); the step's hosts when its evidence names no kind. Only the evidence disclosed that way when a channel
    is given."""
    by, low = {}, {}
    for s in steps:
        found = False
        for g in s["patterns"]:
            if channel is not None and _channel(g.get("where") or "") != channel:
                continue
            for p, _, _ in g["items"]:
                for k in cred_kinds([{"patterns": [{"items": [(p, 1, 0)]}]}]):
                    found = True
                    k = low.setdefault(k.lower(), k)          # one account named in two cases
                    by.setdefault(k, set()).update(g.get("hosts_of", {}).get(p) or s["hosts"])
        if not found and (channel is None or channel == _step_channel(s)):
            by.setdefault("credentials", set()).update(s["hosts"])
    return ", ".join(f"{k} {_where([{'hosts': sorted(hs)}])}" for k, hs in by.items())


# where a credential was disclosed, read from the record that showed it (owner, 2026-12-11: a credential in clear
# is not the same depending on where it was disclosed): (place, who had it and who can read it)
_DISCLOSED = {
    "log": ("in log records of {src}", "written into those logs (anyone who can read them has it)"),
    "ran": ("on process command lines logged by {src}", "held by whoever ran them (visible to other users of the "
            "host while they run, and kept in its audit logs and shell history)"),
    "body": ("in request bodies or headers logged by {src}", "held by whoever sent them (kept only where request "
             "bodies are logged)"),
    "url": ("in request URLs logged by {src}", "held by whoever sent them (kept in the logs of every server and "
            "proxy they passed)"),
}


def creds_by_disclosure(steps):
    """The credentials in clear by where they were disclosed, in the order each way was first seen: the place and
    its sources, who had them and who can read them, and each credential with its hosts."""
    first, srcs = {}, {}
    for s in steps:
        named = bool(cred_kinds([s]))           # then only the evidence naming a credential says where it was
        chans = [(_channel(g.get("where") or ""), g.get("first")) for g in s["patterns"]
                 if not named or cred_kinds([{"patterns": [g]}])] or [(_step_channel(s), None)]
        for ch, t in chans:
            t = s["f"]["t0"] if t is None else t
            if ch not in first or (t is not None and (first[ch] is None or t < first[ch])):
                first[ch] = t
            srcs.setdefault(ch, {})[s["f"]["source"]] = None
    parts = []
    for ch in sorted(first, key=lambda c: (first[c] is None, first[c] or 0)):
        creds = creds_by_host(steps, ch)
        if creds:
            place, meaning = _DISCLOSED[ch]
            parts.append(f"{place.format(src=', '.join(srcs[ch]))}, {meaning}: {creds}")
    return "; ".join(parts)


def what_left(steps):
    """What each data-out step shows: its most common payload (how data was taken and where it went), else its
    title and amount (a volume spike); each with its hosts and step."""
    parts = []
    for x in steps:
        gs = sorted(x["patterns"], key=lambda g: -g["count"])
        if gs:
            g = gs[0]
            text = f"\"{_bare(g['items'][0][0] if len(g['items']) == 1 else g['pattern'])}\""
            if len(gs) > 1:
                text += f" and {_plural(len(gs) - 1, 'other pattern')}"
        else:
            text = f"{x['f']['title']} ({_amount(x['f'])})"
        parts.append(f"{text} {_where([x])} ({_nums([x])})")
    return "; ".join(parts)


def _cred_refs_text(refs):
    """Plain-text range/count summary of credential refs (for Answers > Credentials in clear)."""
    ordered = sorted(refs, key=_natural)
    if not ordered:
        return ""
    if len(ordered) <= 3:
        return ", ".join(ordered)
    return f"{ordered[0]}–{ordered[-1]} ({len(ordered):,} total)"


_CRED_DISCLOSURE_RULES = frozenset({"leak.secret", "leak.key", "leak.token", "leak.kerb_hash", "net.creds"})


def is_cred_disclosure_step(step):
    """True only when a step actually disclosed credential material (not Kerberos/AD ticket or cred-access alerts)."""
    if cred_kinds([step]):
        return True
    rule = (step.get("f") or {}).get("rule") or ""
    return rule in _CRED_DISCLOSURE_RULES


def _post_reset(res):
    """The answer naming the accounts used after their password was reset, when there are any."""
    alerts_s = ", ".join(dict.fromkeys(str(a) for a in res.get("post_reset_alerts") or () if a))
    return [("Post-reset account activity", f"{alerts_s}: the account was used after its password was reset.")] \
        if alerts_s else []


def _coverage_incomplete(res):
    from voyager.analyzers.incident import coverage
    return any(isinstance(c, dict) and str(c.get("status") or "") in coverage.INCOMPLETE_STATES
               for c in (res.get("coverage") or {}).values())


def _limits(res, model):
    """Why coverage is incomplete: the modules' reasons, the sources not pulled."""
    from voyager.analyzers.incident import coverage
    return coverage.limitation_reasons(res.get("coverage") or {}, unpulled=sorted(_unpulled(res, model)),
                                       sources_read=len(_sources_read(res, model)))


def scenario_steps(steps, ep):
    """The detections the answers tell: not those of activity no key entity takes part in (stage F, R5: it is told
    once, as unrelated activity)."""
    off = {e["n"] for g in (ep or {}).get("unrelated") or () for e in g}
    return [x for x in steps if x.get("n") not in off] if off else steps


def summary(res, model):
    """(label, text) answers, top down: how it started, what ran, what was exposed, the logons, what left, what the
    IDS saw, what was not seen. Only what the detections answer (generic: an investigation that is not about a
    compromise gets no empty answers); the episodes behind each answer are named."""
    steps, context = model["steps"], model["context"]
    lg = res.get("logons")
    if not steps and not context and not (lg and lg["analysis"]["logons"]):
        p0, p1 = (res.get("period") or [None, None])[:2]
        out_empty = [("Result", f"No detections were found in the period from {when(p0)} to {when(p1)}: no attack "
                                f"pattern, IDS alert, new source or spike met the criteria listed under scope and limits.")]
        out_empty += _post_reset(res)
        if _coverage_incomplete(res):
            lims = _limits(res, model)
            if lims:
                out_empty.append(("Not fully checked", "coverage incomplete: " + "; ".join(lims) + "."))
        return out_empty
    ep = episodes_of(res, model)
    out = [("How it started", how_it_started(ep))]
    steps = scenario_steps(steps, ep)
    ids = [x for x in steps if x["f"]["rule"] == "ids.alert"]          # their own line, whatever their phase
    found = [x for x in steps if x not in ids]
    cmds = [x for x in found if is_command_step(x)]
    sys_changes = [x for x in found
                   if x["phase"] in ("execution", "persistence", "created", "account", "service", "autostart", "task",
                                     "cron", "systemd", "ssh_keys", "profile", "linux_persist")
                   and not is_command_step(x) and not _is_unconfirmed_attempt(x)]
    # Only steps that actually disclosed credential material (not Kerberos/AD credential-access alerts)
    creds = [x for x in found if is_cred_disclosure_step(x)]
    if "creds" in model and not any(r.get("verdict") == "in clear" for r in (model.get("creds") or [])):
        creds = []
    exfil = [x for x in found if x["phase"] == "exfil"]
    if cmds:
        t0, t1 = _span(cmds)
        titles = ", ".join(dict.fromkeys(x["f"]["title"] for x in cmds))
        span = f"at {when(t0)}" if t1 is None or t1 == t0 else f"from {when(t0)} to {when(t1)}"
        out.append(("Commands", f"{titles} {_where(cmds)} {span} ({_nums(cmds)}): {how_commands_were_seen(cmds)}."))
    if sys_changes:
        t0, t1 = _span(sys_changes)
        by_title = {}
        for x, cnt in zip(sys_changes, fresh_counts(sys_changes, change_count)):
            if cnt or not x["hits"]:                # a change an earlier one already told (the same records): once
                by_title[x["f"]["title"]] = by_title.get(x["f"]["title"], 0) + cnt
        det_summary = ", ".join(f"{ttl} ×{cnt:,}" for ttl, cnt in by_title.items())
        span = f"at {when(t0)}" if t1 is None or t1 == t0 else f"from {when(t0)} to {when(t1)}"
        out.append(("System / directory changes", f"{det_summary} {_where(sys_changes)} {span} ({_nums(sys_changes)})."))
    if creds:
        t0, _ = _span(creds)
        text = f"{creds_by_disclosure(creds)}; first at {when(t0)} ({_nums(creds)})"
        if cmds:
            c0, _ = _span(cmds)
            if t0 is not None and c0 is not None and t0 != c0:     # the same time: given to the command
                text += (f"; they appeared {gap(c0 - t0)} before the first command, which may have used them"
                         if t0 < c0 else f"; they appeared {gap(t0 - c0)} after the first command")
        clear = [r["n"] for r in model.get("creds") or [] if r["verdict"] == "in clear"]
        if clear:
            text += f"; values in Credentials found {_cred_refs_text(clear)}"
        rest = {}
        for r in model.get("creds") or []:
            if r["verdict"] != "in clear":
                rest[r["verdict"]] = rest.get(r["verdict"], 0) + 1
        if rest:
            text += ("; " + _plural(sum(rest.values()), "other value") + " not in clear ("
                     + ", ".join(f"{v} {n:,}" for v, n in rest.items()) + "), listed there with their verdicts")
        out.append(("Credentials in clear", text + "."))
    if lg and lg["analysis"]["logons"]:
        out.append(("Logons", logon_line(lg, steps)))
    if exfil:
        out.append(("Data taken out", f"possibly: {what_left(exfil)}."))
    if ids:
        sigs = {}
        for x in ids:
            for sig, c in x["sigs"].items():
                sigs[sig] = sigs.get(sig, 0) + c
        out.append(("IDS alerts", "; ".join(f"{sig}: {_plural(c, 'alert')}"
                                            for sig, c in sorted(sigs.items(), key=lambda kv: -kv[1]))
                    + f" ({_nums(ids)})."))
    out += _post_reset(res)
    unseen = [label for label, xs in (("commands", cmds), ("credentials in clear", creds),
                                      ("data taken out", exfil), ("IDS alerts", ids)) if not xs]
    # #122: with activity no key entity takes part in left out, absence is said of the key entities' own
    of_keys = " in the key entities' activity" if (ep or {}).get("unrelated") else ""
    if (unseen and steps) or _coverage_incomplete(res):
        lims = _limits(res, model)
        if lims:
            prefix = (", ".join(unseen) + of_keys + " — ") if (unseen and steps) else ""
            out.append(("Not fully checked", prefix + "coverage incomplete: " + "; ".join(lims) + "."))
        elif unseen and steps:
            out.append(("Not seen" + of_keys, ", ".join(unseen) + "."))
    return out


def scope(res, model):
    from voyager.analyzers.incident import episodes
    out = []
    p0, p1 = (res.get("period") or [None, None])[:2]
    out.append(("Period", f"{when(p0)} to {when(p1)}."))
    read = _sources_read(res, model)
    out.append(("Sources read", (", ".join(sorted(read)) or "none") + "."))
    unpulled = sorted(_unpulled(res, model))
    if unpulled:
        out.append(("Sources not pulled", ", ".join(unpulled) + ": profiled, but no events of them were pulled, so "
                                                                 "nothing in them was read for this report."))
    cov_map = res.get("coverage") or {}
    if cov_map:
        from voyager.analyzers.incident import coverage
        for mod_key in ("splunk_export", "logons", "kerberos", "http", "windows", "temporal_evidence"):
            cov = cov_map.get(mod_key)
            if isinstance(cov, dict):
                out.append((f"Coverage: {coverage.MODULE_LABELS.get(mod_key, mod_key)}",
                            coverage.format_line(cov) + "."))
        for mod_key, cov in sorted(cov_map.items()):
            if mod_key not in coverage.MODULE_LABELS and isinstance(cov, dict):
                out.append((f"Coverage: {mod_key}", coverage.format_line(cov) + "."))
    beh_notes = ((res.get("behaviour") or {}).get("coverage_notes") or []) if isinstance(res.get("behaviour"), dict)         else []
    if beh_notes:
        out.append(("Coverage: behaviour", "; ".join(beh_notes) + "."))
    from voyager.analyzers.incident import relevance
    crit = {}                                      # one line per criterion, naming what it was reported under
    for s in model["steps"] + model["context"]:
        crit.setdefault(s["f"]["criterion"], []).append(s)
    for ts, c in sorted((sorted(relevance.titles(ss)), c) for c, ss in crit.items()):
        out.append((f"Criterion: {', '.join(ts)}", c.rstrip(".") + "."))
    out.append(("Criterion: Episodes", "every change of a key entity's behaviour and every detection is an episode, "
                                       "numbered E1..En in time order; a detection inside a change's window in the "
                                       "same source that shares an entity with it is part of that change's episode; "
                                       "a detection that matched the same events as an earlier one is part of its episode."))
    if res.get("all_findings") and model.get("selected"):
        out.append(("Criterion: What the report is about", episodes.CRITERION_OWN + "."))
    out.append(("Criterion: Links", episodes.CRITERION_LINK + "; " + episodes.CRITERION_HOST + "."))
    if model.get("keys"):
        out.append(("Criterion: Scenario", episodes.CRITERION_KEY + "."))
    out.append(("Criterion: Confirmed", episodes.CRITERION_CORR + "."))
    out.append(("Criterion: Not linked and baseline", episodes.CRITERION_REST
                + f"; a detection is background when it recurs over at least half the period"
                + (f" ({_nums(model['wide'])})" if model.get("wide") else "") + "."))
    if model["context"]:
        from voyager.analyzers.incident import window
        out.append(("Criterion: Change drivers", window.CRITERION))
    for n in res.get("notes") or []:
        out.append(("Note", n.rstrip(".") + "."))
    if model.get("cred_seeds"):
        from voyager import cred_seeds
        out.append(("Passwords searched", f"Passwords found in clear ({cred_seeds.MIN_LEN} characters or more) were "
                                          f"searched as mapped values; they are shown by their Credentials found row "
                                          f"(its ref and tag), never in clear outside it."))
    out.append(("Confidence", "Links between episodes are inferred from shared entities; they are not proven. A "
                              "matched pattern shows an attempt, not its success."))
    from voyager.analyzers.incident import behaviour as _beh
    out.extend(_beh.scope_criteria())
    return out


def _sources_read(res, model):
    """The profiled and the pulled sources, and any a detection came from (a network run's)."""
    return set(res.get("series") or {}) | set(res.get("pulled") or ()) | {s["f"]["source"] for s in model["steps"] + model["context"]
                                           if s["f"].get("source") and s["f"].get("cat") != "logon"}


def _unpulled(res, model):
    """Profiled sources none of whose events were pulled and that no detection came from (a network run's
    detections come from the run, not from pulled events: that source was read)."""
    if res.get("pulled") is None:
        return set()
    found = {s["f"]["source"] for s in model["steps"] + model["context"] if s["f"].get("source")}
    return _sources_read(res, model) - set(res["pulled"]) - found


def indicator_groups(indicators):
    """Indicators grouped by the episodes that hold them and their type: [(episodes, type, first, last, values)], in
    time order. Every value is kept; values held by the same episodes are one row (they tell the same thing)."""
    groups = {}
    for (typ, v), d in indicators.items():
        eps = tuple(sorted({str(s["n"]) for s in d["steps"]}, key=_natural))
        g = groups.setdefault((eps, typ), [None, None, []])
        for t in d["ts"]:
            g[0] = t if g[0] is None or t < g[0] else g[0]
            g[1] = t if g[1] is None or t > g[1] else g[1]
        g[2].append(v)
    rows = [(eps, typ, a, b, sorted(vs, key=_natural)) for (eps, typ), (a, b, vs) in groups.items()]
    return sorted(rows, key=lambda r: (r[2] is None, r[2] or 0, r[0], r[1]))


def actions(model):
    # each action names the episodes and hosts it is about (field digest v21: "rotate every credential" said neither)
    acts = [(f"{p['label']} ({_nums(p['steps'])} {_where(p['steps'])})", p["action"]) for p in model["phases"]]
    if model["context"]:                                 # no attack steps: nothing "above" to have caused them
        acts.append((f"{PHASE['follow'][1]} ({_nums(model['context'])})",
                     PHASE["follow"][3].replace("the steps above", "the detections above") if model["steps"] else
                     "Confirm whether they are expected changes."))
    return acts


def logon_line(lg, steps):
    """J5: how many logons succeeded and failed, for how many accounts and sources, which were locked, and each
    account that logged on after failed attempts (when, from where, after how many)."""
    an = lg["analysis"]
    ok = an["totals"].get("success", 0)
    text = (f"{ok:,} successful and {an['logons'] - ok:,} failed logons, for "
            f"{_plural(len({a['account'] for a in an['accounts']}), 'account')} from "
            f"{_plural(len(an['sources']), 'source')}")
    locked = sorted({a["account"] for a in an["accounts"] if a["locked"]})
    outside = sorted({r["account"] for r in lg.get("refused") or () if r["title"] == signin_lock.TITLE})
    if outside:
        text += f"; locked out at the sign-in server: {', '.join(outside)}"
    text += f"; locked: {', '.join(locked)}" if locked else "" if outside else "; no account was locked"
    for a in lg["after"]:
        st = next((x for x in steps if x["f"]["rule"] == "auth.valid" and x["f"]["t0"] == a["t"]
                   and a["account"] in x["f"]["accounts"]), None)
        text += (f"; {a['account']} on {a['host'] or 'an unnamed host'} logged on at {when(a['t'])} from {a['src']} "
                 f"after {_plural(a['failed'], 'failed attempt')}" + (f" ({st['n']})" if st and "n" in st else ""))
    return text + "."
