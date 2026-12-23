"""The whole report as blocks (doc.py): levels 1 and 2 (What happened, the timeline and its episode table), the
cards, Credentials found, logons, indicators, actions, scope and limits; and its Markdown."""
from voyager.analyzers.incident import timechart
from voyager.analyzers.incident.answers import _sources_read, _unpulled, actions, indicator_groups, scope, summary
from voyager.analyzers.incident.cards import KINDS_NOTE, _card
from voyager.analyzers.incident.evidence import _KEY, mask
from voyager.analyzers.incident.fmt import _ep_amount, _plural, _range, _sev_word, when
from voyager.analyzers.incident.lines import _line, _ref, _refs
from voyager.analyzers.incident.model import episodes_of


# the Logons table: each account's logons with how they were made and why they failed (spec R4)
LOGON_COLS = ("Account", "Host", "Successful", "Failed", "Locked", "Logon via", "OS users", "Failure codes",
              "Success after lockout", "Sources", "First", "Last")


# where a credential was disclosed, as a table cell
_DISCLOSED_CELL = {"log": "log record", "ran": "process command line", "body": "request body or header",
                   "url": "request URL"}


def _rows_text(hits):
    """The workbook's Events sheet rows of these hits (hit i is row i + 2), runs of rows joined."""
    rows = sorted(i + 2 for i in hits)
    parts, a = [], None
    for j, x in enumerate(rows):
        if a is None:
            a = x
        if j + 1 == len(rows) or rows[j + 1] != x + 1:
            parts.append(str(a) if a == x else f"{a}-{x}")
            a = None
    if not parts:
        return ""
    return f"Events sheet row{'s' if len(rows) > 1 else ''} {', '.join(parts)}"


def cred_value(r):
    """A credential value as the section shows it: as found; a private key by its first line and length."""
    v = r["value"]
    if r["verdict"] == "private key":            # a block of thousands of characters: its header and length; the
        m = _KEY.match(v)                         # whole block is in the raw events the row points to
        return f"{m.group(1) if m else 'private key'} ... ({len(v):,} characters)"
    return v


def cred_rows(model, secret=None):
    """The cells of "Credentials found", one row per distinct value and account: ref, value (through secret when
    given: the digest's placeholder), verdict and why, shape, account, field, where disclosed, sources, hosts, first,
    last, events, steps, where the raw events are."""
    out = []
    for r in model.get("creds") or []:
        raw = "; ".join(x for x in [_rows_text(r["hits"])] + [f"network run {j} (credentials.jsonl)" for j in r["runs"]]
                        if x)
        ref = r["n"]                    # the row's anchor (cred-K1): steps and the story link to it
        out.append([ref, secret(r) if secret else cred_value(r), f"{r['verdict']} ({r['why']})", r["shape"],
                    r["account"] or "not named", ", ".join(r["fields"]),
                    ", ".join(_DISCLOSED_CELL[c] for c in r["channels"]), ", ".join(r["sources"]),
                    ", ".join(sorted(r["hosts"])) or "no host named", when(r["t0"]), when(r["t1"]), f"{r['events']:,}",
                    ", ".join(str(s["n"]) for s in r["steps"]) or "none (not an attack step)", raw])
    return out


CRED_HEAD = ["Ref", "Value", "Verdict", "Shape", "Account", "Field", "Disclosed in", "Sources", "Hosts", "First",
             "Last", "Events", "Steps", "Raw events"]


CRED_NOTE = ("every credential value the detections' events hold, as found, with its verdict: only values in clear "
             "are leaks; a hash, a mask, a reference or a key ID is listed so the verdict can be checked. Values in "
             "clear appear only here; the steps name these rows")


NO_EPISODE = ("No episode: no change in the behaviour of the key entities (no source new to them, no return after a "
              "silence, no spike) and no detection met the criteria listed under scope and limits.")


def _key_figures(res, model, ep):
    from voyager.analyzers.incident import creds as cr
    keys = res.get("keys") or sorted(model.get("keys") or ())
    p0, p1 = (res.get("period") or [None, None])[:2]
    read, unpulled = _sources_read(res, model), _unpulled(res, model)
    parts = [f"key entities {', '.join(map(str, keys))}" if keys else "",
             f"{when(p0)} to {when(p1)}",
             _plural(len(read), "source") + " read" + (f", {len(unpulled):,} not pulled" if unpulled else "")]
    eps = ep["all"]
    nc = sum(1 for e in eps if e["kind"] == "change")
    inside = sum(len(e.get("inside") or ()) for e in eps if e["kind"] == "change")   # folded into a change's window
    parts.append(f"{_plural(len(eps), 'episode')} ({_plural(nc, 'change')}, "
                 f"{_plural(len(eps) - nc, 'standalone detection' if inside else 'detection')})"
                 + (f"; {_plural(inside, 'detection')} inside a change's window" if inside else ""))
    parts.append(f"{len(ep['groups'][0]) if ep['groups'] else 0:,} in the most likely scenario"
                 + (f", {len(ep['chain']) - len(ep['groups'][0]):,} in {_plural(len(ep['groups']) - 1, 'other linked group')}"
                    if len(ep["groups"]) > 1 else ""))
    parts.append(f"{sum(1 for e in eps if e['sev'] == 'high'):,} high-severity")
    n_clear = sum(1 for r in model.get('creds') or [] if r['verdict'] == cr.CLEAR)
    parts.append(f"{n_clear:,} credential{'' if n_clear == 1 else 's'} in clear")
    return [("b", "Key figures"), ": " + "; ".join(p for p in parts if p) + "."]


def _forest(res, model, ep):
    """Level 1: what happened, in one screen: lead explanation + status line, key figures, the most likely scenario,
    the answers, what is not linked to it, and the baseline folded."""
    beh = (res or {}).get("behaviour") if isinstance(res, dict) else None
    ep_ctx = (beh or {}).get("episode_context") or {}
    B = [("h", 2, "What happened", None)]
    story_p = (res or {}).get("what_happened") if isinstance(res, dict) else None
    if story_p:                                  # the one story, the same in the report and its digest
        B.append(("p", story_p))
    if isinstance(beh, dict) and beh.get("lead_line"):
        lead = beh.get("lead") or {}
        if story_p and beh.get("verdict") == "lead" and lead.get("kind") in ("compromise", "refused_account"):
            # the story already tells the chain: the verdict alone, not the chain a second time
            B.append(("p", [("b", lead.get("title") or "Verdict"), ": " + (beh.get("status_line") or "")]))
        else:
            B.append(("p", [("b", beh["lead_line"])]))
            if beh.get("status_line"):
                B.append(("p", beh["status_line"]))
        c_bullets = []
        for c_txt in (beh.get("contradictions") or ()):
            c_bullets.append([("b", "Contradiction"), f": {c_txt}."])
        for m_txt in (beh.get("missing_prereqs") or ()):
            c_bullets.append([("b", "Missing prerequisite"), f": {m_txt}."])
        if c_bullets:
            B.append(("ul", c_bullets))
        alts = beh.get("alternatives") or []
        if alts:
            B += [("h", 3, "Credible alternatives", None),
                  ("ul", [[("b", a["title"]), f": {a['reason']}."] for a in alts])]
        # each thing said once: activity whose episodes the scenario or another linked group tells is not called
        # unrelated here as well
        told = {e["n"] for g in ep["groups"] + ep.get("unrelated", []) for e in g}
        unrels = [u for u in beh.get("unrelated") or [] if not told & set(u.get("episodes") or ())]
        if unrels:
            B += [("h", 3, "Other unrelated activity", None),
                  ("ul", [[("b", u.get("title") or "Unrelated activity"), f": {u.get('summary') or ''}"] for u in unrels])]
    B += [("p", _key_figures(res, model, ep)), ("h", 3, "Most likely scenario", None)]
    own = []
    if not ep["all"]:
        B.append(("p", NO_EPISODE))
    elif ep["groups"]:
        B.append(("ol", _group_lines(ep["groups"][0], ep_ctx)))
    elif not ep.get("keys"):                    # #122: an investigation without key entities keeps its words
        B.append(("p", "No two episodes share an entity: no scenario links them. Every episode is listed below and "
                       "in the episode table, by time."))
    else:                                       # R2: what the key entities' own evidence shows, nothing else
        own = [e for e in ep["all"] if e.get("keyed") and e["state"] == "unlinked"]
        B.append(("p", ("" if (res.get("logons") or {}).get("refused") else
                        "Initial access not established from the pulled logs. ")
                  + "No evidence links the key entities' episodes to each other."
                  + (" In time order:" if own else "")))
        if own:
            B.append(("ol", [_line(e, tail=f" ({_sev_word(e)})", ctx_note=ep_ctx.get(e["n"], "")) for e in own]))
    if len(ep["groups"]) > 1:
        B += [("h", 3, "Other linked episodes", None),
              ("p", "Episodes linked to each other through a shared entity, but not to the scenario above; each group "
                    "in time order.")]
        B.append(("ul", [(f"{g[0]['n']} to {g[-1]['n']} ({_plural(len(g), 'episode')})",
                          [("ol", _group_lines(g, ep_ctx))])
                         for g in ep["groups"][1:]]))
    from voyager.analyzers.incident import relevance
    # said once, never listed: the workbook holds them
    if told := [x for x in (relevance.ordinary_line(res), relevance.left_out_line(res)) if x]:
        B += [("h", 3, "Other activity in the same logs", None), *(("p", x) for x in told)]
    if ep.get("unrelated"):                     # R2, R5: linked activity no key entity takes part in, once
        B += [("h", 3, "Unrelated activity", None),
              ("p", "Episodes linked to each other, but no key entity takes part in them."),
              ("ul", [_unrelated_line(g) for g in ep["unrelated"]])]
    B += [("h", 3, "Answers", None), ("ul", [[("b", k), f": {v}"] for k, v in summary(res, model)])]
    rest = [e for e in ep["unlinked"] if e not in own]
    if rest:
        B += [("h", 3, "Not linked to the scenario", None),
              ("p", "Episodes no other episode shares an entity with; a high-severity one first."),
              ("ul", [_line(e, tail=f" ({_sev_word(e)})", ctx_note=ep_ctx.get(e["n"], "")) for e in rest])]
    if ep["baseline"]:
        B.append(("details", f"Baseline: {_plural(len(ep['baseline']), 'episode')} recurring over the period or "
                             f"before the scenario began, sharing no entity with it",
                  [("ul", [([_ref(e["n"]), f" · {e['source']}: {mask(e['what'])} ({_ep_amount(e)} from "
                                     f"{when(e['t'])} to {when(e['t1'])})"], [], {"data-ep": e["n"]})
                           for e in ep["baseline"]])], False))
    return B


def _group_lines(g, ep_ctx):
    """A linked group's episodes, one line each, in order; a recurring rhythm (changes of one source telling the same
    change, with the same detections in them) once, at its first occurrence, with how often it recurs, from when to
    when, and its episodes (each in the table and the cards)."""
    from voyager.analyzers.incident import episodes

    def sig(e):
        return (e["source"], mask(e["what"]), tuple(sorted({s["f"]["title"] for s in episodes.steps_of(e)
                                                            if s is not e["obj"]})))
    same = {}
    for e in g:
        if e["kind"] == "change":
            same.setdefault(sig(e), []).append(e)
    out = []
    for e in g:
        rhythm = same.get(sig(e)) if e["kind"] == "change" else None
        if rhythm and len(rhythm) > 1:
            if rhythm[0] is not e:
                continue
            tail = (f"; recurs {len(rhythm)} times, from {when(rhythm[0]['t'])} to {when(rhythm[-1]['t'])} "
                    f"({', '.join(o['n'] for o in rhythm)})")
            out.append(_line(e, tail=tail, ctx_note=ep_ctx.get(e["n"], "")))
        else:
            out.append(_line(e, ctx_note=ep_ctx.get(e["n"], "")))
    return out


def _unrelated_line(g):
    """A linked group no key entity takes part in, in one line: what it shows, its episodes and its severity. Its
    titles in time order (episodes.in_time_order): those of overlapping windows joined by commas, "->" only where
    one window ends before the next starts (each title once)."""
    from voyager.analyzers.incident import episodes
    seen, runs = set(), []
    for run in episodes.in_time_order(g):
        titles = []
        for e in run:
            for t in [s["f"]["title"] for s in episodes.steps_of(e)] or [mask(e["what"])]:
                if t not in seen:
                    seen.add(t)
                    titles.append(t)
        if titles:
            runs.append(", ".join(titles))
    sev = min((e["sev"] for e in g), key=lambda s: episodes.SEV.get(s, 2))
    return ([" -> ".join(runs) + " ("] + _refs([e["n"] for e in g]) + [f"; {sev} severity)."], [],
            {"data-ep": g[0]["n"]})


FILTERS = (("all", "All"), ("chain", "In the scenario"), ("drift", "Changes"), ("detect", "Detections"),
           ("unlinked", "Unlinked high"), ("base", "Baseline"))


STATE_WORD = {"chain": "in the scenario", "other": "in another linked group", "unlinked": "not linked",
              "unrelated": "unrelated activity", "base": "baseline"}


def _table(res, model, ep, html_out):
    """Level 2: the timeline drawn, with its zoom (HTML), and the episode table with its filters."""
    from voyager.analyzers.incident import episodes
    B = [("h", 2, "Timeline and episodes", None)]
    if html_out:
        B.append(("raw", timechart.html_block(res, model, when), None))
        B.append(("raw", '<p class="filters">Show: ' + "".join(
            f'<button type="button" data-filter="{k}"{" class=" + chr(34) + "on" + chr(34) if k == "all" else ""}>'
            f'{w}</button>' for k, w in FILTERS) + "</p>", None))
    if not ep["all"]:
        return B + [("p", NO_EPISODE)]
    rows, attrs = [], []
    for e in ep["all"]:
        inner = [s for s in episodes.steps_of(e) if s is not e["obj"]]
        link = [(f"overlapping windows with {e['link']['to']['n']}, linked by "
                 if episodes.sequence(e["link"]["to"], e) == "overlapping" else f"follows {e['link']['to']['n']} via ")
                + mask(e['link']['to']['ents'][e['link']['via'][0]])] if e["link"] else []
        rows.append([[("a", f"#{e['n']}", e["n"])], _range(e["t"], e["t1"]), e["source"],
                     mask(e["what"]) + (f" (+{_plural(len(inner), 'detection')})" if inner else ""),
                     "change" if e["kind"] == "change" else "detection", e["sev"],
                     STATE_WORD["chain" if ep["groups"] and e in ep["groups"][0] else "other"]
                     if e["state"] == "chain"
                     else STATE_WORD[e["state"]],
                     link[0] if link else ""])
        attrs.append({"class": " ".join(e["cats"]), "data-ep": e["n"]})
    B.append(("table", ["Episode", "When", "Source", "What", "Kind", "Severity", "Scenario", "Link"], rows, attrs))
    return B


def report_blocks(title, res, model, secret=None, examples=True, html_out=False):
    """The whole report as blocks (doc): the four levels, then the evidence tables, scope and limits; the HTML gets
    the drawn timeline, the filters and every event behind each episode."""
    ep = episodes_of(res, model)
    B = [("h", 1, title, None)]
    B += _forest(res, model, ep)
    B += _table(res, model, ep, html_out)
    B.append(("h", 2, "Episodes", None))
    if any(isinstance(e["kinds"], list) and e["kinds"] for e in ep["all"]):
        B.append(("p", KINDS_NOTE))
    B += [_card(res, e, examples) for e in ep["all"]] or [("p", NO_EPISODE)]
    if model.get("creds"):
        rows = []
        for c in cred_rows(model, secret):
            rows.append([[("id", f"cred-{c[0]}", c[0])], [("code", c[1])]] + [str(x) for x in c[2:]])
        B += [("h", 2, "Credentials found", None), ("p", f"{CRED_NOTE[0].upper()}{CRED_NOTE[1:]}."),
              ("table", CRED_HEAD, rows, None)]
    if secret is None and model.get("explicit_accounts"):
        if not model.get("creds"):
            B.append(("h", 2, "Credentials found", None))
        B.append(("table", ["Caller", "Account supplied", "Evidence"],
                  [[r["subject"], r["account"], "4648: explicit-credential use (attempt, not proof of success or disclosure)"]
                   for r in model["explicit_accounts"]], None))
    B.append(("h", 2, "Logons", None))
    lg = res.get("logons")
    if lg and lg["rows"]:
        B.append(("table", list(LOGON_COLS),
                  [[a, h, f"{ok:,}", f"{bad:,}", f"{lk:,}", via, osu, codes, when(lock) if lock is not None else "",
                    src, when(t0), when(t1)] for a, h, ok, bad, lk, via, osu, codes, lock, src, t0, t1 in lg["rows"]],
                  None))
    else:
        B.append(("p", "No logon events were read."))
    B.append(("h", 2, "Indicators", None))
    if model["indicators"]:
        B.append(("table", ["Episodes", "Type", "First", "Last", "Values"],
                  [[_refs(eps), typ, when(a), when(b),
                    [x for i, v in enumerate(vs) for x in ([", "] if i else []) + [("code", v)]]]
                   for eps, typ, a, b, vs in indicator_groups(model["indicators"])], None))
    else:
        B.append(("p", "None beyond the investigated values."))
    B.append(("h", 2, "Recommended actions", None))
    B.append(("ul", [[("b", k), f": {v}"] for k, v in actions(model)] or ["None: nothing was detected."]))
    B += [("h", 2, "Scope and limits", None), ("ul", [[("b", k), f": {v}"] for k, v in scope(res, model)])]
    if html_out and any(s["events"] for s in model["steps"]):
        # every matched event, whole and masked, streamed lazily so large reports never join all events in memory
        B.append(("raw_iter", _EventsHtmlLines(model["steps"]), None))
    return B


class _EventsHtmlLines:
    """Re-iterable lazy line generator for the HTML <section class="events"> block."""

    def __init__(self, steps):
        self._steps = steps

    def __iter__(self):
        from voyager.analyzers.incident import doc
        yield '<section class="events"><h2>Events behind each episode</h2>'
        for s in self._steps:
            if s["events"]:
                yield (f'<details id="events-{doc._e(s["f"]["id"])}"><summary>{doc._e(s["n"])}: '
                       f'{doc._e(s["f"]["title"])} ({len(s["events"]):,} event{"s" if len(s["events"]) != 1 else ""})'
                       f'</summary>')
                for t, h, raw in s["events"]:
                    yield f"<pre>{doc._e(when(t))} {doc._e(h)}\n{doc._e(raw)}</pre>"
                yield "</details>"
        yield "</section>"


def markdown(title, res, model, secret=None, examples=True):
    from voyager.analyzers.incident import doc
    return doc.to_markdown(report_blocks(title, res, model, secret, examples))


def iter_markdown(title, res, model, secret=None, examples=True):
    from voyager.analyzers.incident import doc
    return doc.iter_markdown(report_blocks(title, res, model, secret, examples))
