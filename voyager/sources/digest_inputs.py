"""Local inputs for the digest's detection section. Never copy raw events into a report cache."""
import json
import re
from collections import Counter
from pathlib import Path

from voyager.sources import delivery

PARTS = "digest_report.json"              # the published report's own digest section inputs, in its generation


def mark(ed):
    out = []
    for name in ('case.json', 'mapper.db', 'mapper.db-wal'):
        try:
            st = (ed / name).stat()
        except FileNotFoundError:
            continue
        if name != 'mapper.db-wal' or st.st_size:
            out.append([name, st.st_mtime_ns, st.st_size])
    return out


def about(res):
    """The detections (`res`, once relevance.apply has said which are about the selected values) the digest lists, and
    how many it leaves out: as in the report, those are only counted."""
    every = [f for f in res['all_findings'] if str(f.get('id') or '').startswith('d')]
    kept = {**res, 'findings': [f for f in res['findings'] if str(f.get('id') or '').startswith('d')]}
    return kept, sum(f['relevance'] == 'unrelated' for f in every) if res.get('own_hits') is not None else 0


def projection(res):
    # Only the original detections supply templates.
    res, left = about(res)
    fields = ('id', 'idx', 'st', 'sev', 'rule', 'cat', 'title', 'criterion', 'count', 't0', 't1', 'hits')
    return {'period': res.get('period'), 'refs': [hit.get('ref') for hit in res['hits']], 'left': left,
            'findings': [{k: row[k] for k in fields if k in row} for row in res['findings']]}


def published_parts(ed, filename, current):
    """The report text belongs to the published generation, not to the digest renderer's release."""
    from voyager import published, report_scope, topup
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace
    try:
        parts = json.loads(published.path(ed, filename).read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None, 'parts-missing'
    except (OSError, ValueError):
        return None, 'parts-unreadable'
    lists = ('lines', 'sources', 'series', 'hosts', 'accounts', 'ids')
    if (not isinstance(parts, dict) or not isinstance(parts.get('versions'), dict) or 'base' not in parts
            or not all(isinstance(parts.get(k), list) for k in lists) or not parts['lines']
            or not all(isinstance(parts.get(k), dict) for k in ('firm', 'extra'))):
        return None, 'parts-unreadable'
    if not parts.get('generation') or parts['generation'] != workspace.report_generation(ed):
        return None, 'generation'
    rev = topup.revision(ed)
    if rev is None or rev != topup.published_rev(ed):
        return None, 'generation'
    stored, complete, _ = workspace.report_file_stamp(ed)
    target = current['report']
    if not complete or stored != parts['versions'].get('report') or type(stored) is not int or stored > target:
        return None, 'version'
    if stored < target and (ed.name != 'entities' or not report_scope.skips(
            ed.parent, stored, target, incident.REPORT_SCOPE)):
        return None, 'version'
    # The optional detection projection has independent dependencies. Older reports have no projection.
    if any(parts['versions'].get(k) != current[k] for k in ('rules', 'families')):
        parts.pop('detections', None)
    return parts, 'none'


def detections(ed, parts, base_of):
    from voyager.analyzers.anomalies import detect
    delivery.stage('detections')
    saved = (parts or {}).get('detections')
    if isinstance(saved, dict) and saved.get('mark') == mark(ed) and saved.get('findings') is not None and 'left' in saved:
        if all(isinstance(h, str) and len(h) == 24 for h in saved.get('refs', ())) and base_of(saved) == parts['base']:
            return saved
    from voyager.analyzers.incident import relevance
    res = detect.analyse(ed)
    relevance.apply(ed, res, relevance.Selected(relevance.selected(ed)))
    kept, left = about(res)
    return {**kept, 'left': left}


def pairs(con, keys):
    # Seek the first component of co's (a,b,run,tag) index instead of grouping every non-seed pair.
    if keys:
        yield from con.execute('SELECT a,b,sum(n) FROM co WHERE a IN (SELECT value FROM json_each(?)) '
                               'GROUP BY a,b ORDER BY a,b', (json.dumps(list(keys)),))


def templates(con, res, masker):
    """Use each referenced hit once, including when several findings share it."""
    hits = res.get('hits') or []
    refs = res.get('refs')
    left = Counter(i for f in res['findings'] for i in f.get('hits') or ())
    shared = {}

    def held(indices):
        for i in indices or ():
            if i in shared:
                value = shared[i]
            else:
                if refs is not None:
                    row = con.execute('SELECT raw FROM anom_hit WHERE h=? LIMIT 1', (bytes.fromhex(refs[i]),)).fetchone()
                    if not row:
                        raise ValueError('missing detection evidence')
                    raw = row[0]
                else:
                    raw = hits[i].get('raw') if i < len(hits) else None
                value = masker.template(raw) if raw else None
            left[i] -= 1
            if left[i]:
                shared[i] = value
            else:
                shared.pop(i, None)
            if value:
                yield value
    return held


def case_base(con, res) -> float | None:
    """The time the digest's offsets count from: the first mapped value or the detections' period start."""
    starts = [r[0] for r in con.execute("SELECT min(tmin) FROM pt") if r[0] is not None]
    if res and res.get("period") and res["period"][0] is not None:
        starts.append(res["period"][0])
    return min(starts) if starts else None


def _render_pub_parts(parts, ph_of):
    """Render structured [(slot_type, text), ...] into published prose with every dynamic typed slot
    pseudonymised BEFORE rendering (handles numeric, 2-letter, and custom action values without touching
    counts or prose) (#196)."""
    out = []
    for slot, text in parts:
        if not text:
            continue
        if slot == "text":
            out.append(text)
        elif slot in ("ip", "host"):
            out.append(text)
        elif slot == "account":
            low = text.strip().lower()
            out.append(ph_of("account", low) if (len(low) < 2 or low.isdigit()) else text)
        else:
            out.append(ph_of(slot, text.strip().lower()))
    return "".join(out)


def _publish_view(res, model):
    """Non-recursive projection of (res, model) for publication (#196, #218, #219).

    Builds plain new dicts/lists over the fields publication reads without deepcopy or graph recursion,
    rewriting typed dynamic slots before rendering and preserving episode identity (`lk['to'] is e`)
    and local evidence untouched.
    """
    counters = Counter()
    seen = {}

    def ph_of(typ, low):
        k = (typ, low)
        if k not in seen:
            counters[typ] += 1
            seen[k] = "{" + f"{typ.upper()}_{counters[typ]}" + "}"
        return seen[k]

    f_proj = {}
    title_map = {}

    def proj_f(f):
        if not isinstance(f, dict):
            return f
        fid = id(f)
        if fid in f_proj:
            return f_proj[fid]
        if not (f.get("title_parts") or f.get("detail_parts")):
            f_proj[fid] = f
            return f
        nf = dict(f)
        if f.get("title_parts"):
            old_t = f.get("title")
            new_t = _render_pub_parts(f["title_parts"], ph_of)
            if old_t and new_t != old_t:
                title_map[old_t] = new_t
            nf["title"] = new_t
        if f.get("detail_parts"):
            nf["detail"] = _render_pub_parts(f["detail_parts"], ph_of)
        f_proj[fid] = nf
        return nf

    s_proj = {}

    def proj_s(s):
        if not isinstance(s, dict):
            return s
        sid = id(s)
        if sid in s_proj:
            return s_proj[sid]
        orig_f = s.get("f")
        nf = proj_f(orig_f)
        ns = s if nf is orig_f else {**s, "f": nf}
        s_proj[sid] = ns
        return ns

    pub_findings = [proj_f(f) for f in (res.get("findings") or ())]
    pub_steps = [proj_s(s) for s in (model.get("steps") or ())]
    pub_res = {**res, "findings": pub_findings}

    eps = model.get("episodes")
    if isinstance(eps, dict):
        all_eps = list(eps.get("all") or ())
        ep_proj = {}
        # Pass 1: project every episode into a plain dict and project its steps/nested detections
        for e in all_eps:
            if not isinstance(e, dict):
                continue
            ne = {k: v for k, v in e.items() if k not in ("obj", "inside", "same", "link", "also", "led", "corr")}
            orig_obj = e.get("obj")
            if isinstance(orig_obj, dict) and "f" in orig_obj:
                ne["obj"] = proj_s(orig_obj)
            else:
                ne["obj"] = orig_obj
            if "inside" in e:
                ne["inside"] = [proj_s(x) for x in (e["inside"] or ())]
            if "same" in e:
                ne["same"] = [proj_s(x) for x in (e["same"] or ())]
            if e.get("kind") == "detection":
                obj_f = ne["obj"].get("f") if isinstance(ne.get("obj"), dict) else None
                if isinstance(obj_f, dict) and obj_f.get("title_parts"):
                    ne["what"] = obj_f["title"]
                elif e.get("what") in title_map:
                    ne["what"] = title_map[e["what"]]
            elif e.get("what") in title_map:
                ne["what"] = title_map[e["what"]]
            ep_proj[id(e)] = ne

        # Pass 2: re-wire inter-episode references in flat O(N) loops (zero recursion, preserves `is`)
        for e in all_eps:
            if not isinstance(e, dict):
                continue
            ne = ep_proj[id(e)]
            lk = e.get("link")
            ne["link"] = ({**lk, "to": ep_proj.get(id(lk["to"]), lk["to"])} if isinstance(lk, dict) else lk)
            ne["also"] = [
                {**a, "to": ep_proj.get(id(a["to"]), a["to"])} if isinstance(a, dict) else a
                for a in (e.get("also") or ())
            ]
            ne["led"] = [ep_proj.get(id(x), x) for x in (e.get("led") or ())]
            ne["corr"] = [
                (ep_proj.get(id(x), x), via) for x, via in (e.get("corr") or ())
            ]

        def _map_ep(x):
            return ep_proj.get(id(x), x) if isinstance(x, dict) else x

        pub_eps = dict(eps)
        for k in ("all", "chain", "unlinked", "baseline", "threads"):
            if isinstance(eps.get(k), list):
                pub_eps[k] = [_map_ep(x) for x in eps[k]]
        for k in ("groups", "unrelated"):
            if isinstance(eps.get(k), list):
                pub_eps[k] = [[_map_ep(x) for x in g] if isinstance(g, list) else g for g in eps[k]]
        if isinstance(eps.get("start"), dict):
            pub_eps["start"] = _map_ep(eps["start"])
    else:
        pub_eps = eps

    pub_model = {**model, "steps": pub_steps, "episodes": pub_eps}
    return pub_res, pub_model, pub_eps


def incident_parts(ed, res, model, snap, base, snap_err=""):
    """What the digest's report section reads of one analysis (its res, model and snapshot), JSON-ready: the
    report's lines with every credential as its placeholder, and the values the section masks. The report job keeps
    it with the report it publishes, so a digest of that report never analyses the case again."""
    from voyager.analyzers import incident
    from voyager.sources import digest
    from voyager.sources.shape import STOPWORDS
    # L5 + #196: project the public view with every typed dynamic slot pseudonymised and regenerate the
    # opening "What happened" paragraph from those sanitized episode titles (never reusing local res["what_happened"]
    # and never mutating local res/model).
    from voyager.analyzers.incident.workspace.narrative import what_happened_narrative
    pub_res, pub_model, pub_eps = _publish_view(res, model)
    pub_res.pop("what_happened", None)
    if snap is not None:
        try:
            pub_res["what_happened"] = what_happened_narrative(pub_res, pub_model, snap, pub_eps)
        except Exception as exc:                         # noqa: BLE001 - summary class only, never raw values
            pub_res["what_happened"] = f"(summary paragraph unavailable: {type(exc).__name__} in what_happened_narrative)"
    secrets = {}
    md = incident.markdown("Incident report", pub_res, pub_model,
                           secret=lambda r: secrets.setdefault(r["value"], f"SECRET_{len(secrets) + 1}"),
                           examples=False)              # Z2: a raw example's own times and values stay out
    ws_lines, ws_hosts, ws_accounts, ws_extra = digest._workspace_triage(
        ed, pub_res, pub_model, secrets, snap=snap, base=base, seed_keys=pub_model.get("keys") or (),
        allow_snapshot=False,
    )
    # the story paragraph is the report's own (the snapshot sets it); only a failed snapshot is said here
    narrative = snap_err if snap is None else ""
    hosts = {h for s in model["steps"] for h in s["hosts"]} | ws_hosts
    # Release 12: the logons' hosts and accounts, and every value an anomalous window names, as placeholders too
    hosts |= {r[1] for r in res["logons"]["rows"] if r[1]} | set(res["logons"].get("src_hosts") or ())
    accounts = {r[0].lower() for r in res["logons"]["rows"] if r[0]} | ws_accounts
    # every name read, also of the activity the report leaves out: a kept event may still mention one
    every = res.get("all_findings") or res.get("findings") or []
    read = res["logons"].get("names") or {}
    hosts |= set(read.get("hosts") or ()) | {h["host"] for h in res.get("hits") or () if h.get("host")}
    accounts |= set(read.get("accounts") or ())
    common = digest._common()
    hosts = {h for h in hosts if str(h or "").strip().lower() not in common}
    firm = digest._firm(model.get("creds") or [], common)
    # Harvest any account named as "<cred_field> of <account>" in cred_kinds (e.g. "j_password of <account>")
    for ck in incident.cred_kinds(model.get("steps") or []):
        for cm in digest._CRED_OF_RE.finditer(ck):
            acc_l = cm.group(1).strip().lower()
            if acc_l and acc_l not in digest._CRED_OF_STOP and acc_l not in STOPWORDS:
                firm[acc_l] = "account"
                for p in re.split(r"[\\/@:]", acc_l):
                    if len(p) >= 2 and p not in digest._CRED_OF_STOP and p not in STOPWORDS:
                        firm[p] = "account"

    # Collect raw non-public IDS rule names from steps/findings so they are withheld everywhere in the report
    ids_custom_sigs = set()
    for s in model.get("steps") or []:
        if s["f"].get("rule") == "ids.alert":
            for raw_sig in (s.get("sigs") or ()):
                if digest._sanitize_ids_signature(raw_sig) == "a custom rule":
                    ids_custom_sigs.add(raw_sig)
    for f in every:
        if f.get("rule") == "ids.alert" or f.get("cat") == "ids":
            t_f = str(f.get("title") or "")
            if ":" in t_f:
                sig_t = t_f.partition(":")[2].strip()
                if sig_t and digest._sanitize_ids_signature(sig_t) == "a custom rule":
                    ids_custom_sigs.add(sig_t)

    extra = dict(ws_extra)
    for c in (res.get("windows") or {}).values():
        extra.update({v["value"].lower(): v["typ"] for v in c["drivers"]})
    for e in (model.get("episodes") or {}).get("all") or []:      # spec R6: every entity an episode line names
        for (typ, low), shown in e["ents"].items():
            if typ == "host":
                if str(shown or "").strip().lower() not in common:
                    hosts.add(shown)
            elif typ == "account":
                accounts.add(low)
            else:
                extra.setdefault(low, typ)

    # The verdict's chains name the accounts and hosts of their observations, which the entity map may never have
    # held (a cloud role, a developer account): every one of them is a value (field digest, 2026-12-15)
    for typ_b, val_b in digest._behaviour_entities(res.get("behaviour"), (snap or {}).get("behaviour")):
        if typ_b == "account":
            accounts.add(val_b.lower())
        elif val_b.lower() not in common:
            hosts.add(val_b)

    # #196: typed dynamic values from module findings and facts (opaque resource names, components, objects,
    # DNs, roles, etc.) must be pseudonymised across digest.build, report_markdown, report_html and fallback.
    def _add_typed_value(typ_v, raw_v):
        s_v = str(raw_v or "").strip()
        if not s_v:
            return
        low_v = s_v.lower()
        t_v = str(typ_v or "").strip().lower() or "value"
        if t_v == "account":
            if low_v not in common:
                accounts.add(low_v)
        elif t_v == "host":
            if low_v not in common:
                hosts.add(s_v)
        elif low_v not in common:
            firm.setdefault(low_v, t_v)

    for src_steps in (every, (s.get("f") for s in model.get("steps") or ())):
        for st_f in src_steps:
            if not isinstance(st_f, dict):
                continue
            for a_v in st_f.get("accounts") or ():
                _add_typed_value("account", a_v)
            for h_v in st_f.get("hosts") or ():
                _add_typed_value("host", h_v)
            for typ_v, vals_v in (st_f.get("values") or {}).items():
                for v_i in vals_v or ():
                    _add_typed_value(typ_v, v_i)

    for es_m, _ in res.get("module_facts") or ():
        for ent_m in es_m or ():
            if not isinstance(ent_m, dict):
                continue
            kind_m = str(ent_m.get("kind") or "").strip().lower()
            name_m = str((ent_m.get("attributes") or {}).get("name") or "").strip()
            if not name_m and ":" in str(ent_m.get("id") or ""):
                name_m = str(ent_m["id"]).partition(":")[2].strip()
            if name_m:
                _add_typed_value(kind_m, name_m)

    # Incident report opens with `What happened` (narrative + Key figures + scenario); Workspace Triage sits BELOW!
    md_lines = md.splitlines()[1:]
    if narrative:
        for idx_w, ln in enumerate(md_lines):
            if ln.strip() == "## What happened":
                md_lines = md_lines[:idx_w + 1] + ["", narrative] + md_lines[idx_w + 1:]
                break
    insert_at = len(md_lines)
    for idx_ln, ln in enumerate(md_lines):
        if ln.startswith("## Credentials found") or ln.startswith("## Scope"):
            insert_at = idx_ln
            break
    return {"lines": md_lines[:insert_at] + ([""] + ws_lines if ws_lines else []) + md_lines[insert_at:],
            "sources": [[f["source"], f["idx"], f["st"]] for f in every],
            "series": list(res.get("series") or {}), "hosts": sorted(hosts, key=str), "accounts": sorted(accounts, key=str),
            "firm": firm, "extra": extra, "ids": sorted(ids_custom_sigs, key=len, reverse=True)}


def parts_of(ed, res, model, snap):
    """The report job, as its snapshot is made: the digest section inputs of this analysis, stamped with the code
    and time base they were made with; None when they cannot be made (the digest then analyses the case itself)."""
    from voyager import mapper_store as ms
    from voyager.sources import digest
    try:
        rd = ms.Reader(ed)
        try:
            base = digest.case_base(rd.con, res)
        finally:
            rd.close()
        parts = digest.incident_parts(ed, res, model, snap, base)
        parts.update({"versions": digest.versions(), "base": base})
        return parts
    except Exception:                                    # noqa: BLE001 - the digest falls back to its own analysis
        return None


def keep_parts(out, parts, generation):
    """The report job: the digest section inputs beside the report it publishes (`out`, its generation folder),
    with the workspace generation they belong to; nothing when there are none or they cannot be written."""
    if not parts:
        return
    try:
        tmp = Path(out) / f"{PARTS}.tmp"
        tmp.write_text(json.dumps({**parts, "generation": generation}), encoding="utf-8")
        tmp.replace(Path(out) / PARTS)
    except (OSError, TypeError, ValueError):             # the digest falls back to its own analysis
        return
