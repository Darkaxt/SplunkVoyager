"""Accounts: spellings of one identity, their activity in the stored logs and their profiles."""
import functools
import heapq
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path

from voyager.analyzers.incident.workspace.interpret import _interpret_event


_LOGON_ONLY_ACTIONS = frozenset({
    "logon", "logoff", "connect", "disconnect", "4624", "4625", "4634", "4647", "4776", "4771",
})
_OBJECT_FIELDS = (
    "object", "url", "uri", "path", "command_line", "process", "service", "query",
    "table", "database", "share", "operation", "dst_host", "dst_ip", "target_host", "component",
)


_GENERIC_BARE_ACCTS = frozenset({
    "admin", "administrator", "root", "user", "guest", "system", "service", "test", "default",
    "support", "info", "mail", "noreply", "sa", "postgres", "mysql", "oracle", "ubuntu", "ec2-user",
})


def _bare_acct(name):
    s = str(name or "").strip().lower()
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if "@" in s:
        s = s.split("@", 1)[0]
    return s


def _same_acct(a, b):
    """True when two account spellings refer to the same identity (exact match, or same user with/without
    DOMAIN\\ or @domain prefix/suffix, never cross-matching two different domains or generic system names)."""
    sa = str(a or "").strip().lower()
    sb = str(b or "").strip().lower()
    if not sa or not sb or sa == "not named" or sb == "not named":
        return False
    if sa == sb:
        return True
    ba, bb = _bare_acct(sa), _bare_acct(sb)
    if not ba or ba != bb or len(ba) < 3 or ba in _GENERIC_BARE_ACCTS:
        return False
    # Never match two distinct qualified domains (DOM1\u vs DOM2\u or u@a.com vs u@b.com);
    # allow NetBIOS DOMAIN\u <-> UPN u@domain.example when domain root matches.
    da = sa.rsplit("\\", 1)[0] if "\\" in sa else (sa.split("@", 1)[1] if "@" in sa else "")
    db = sb.rsplit("\\", 1)[0] if "\\" in sb else (sb.split("@", 1)[1] if "@" in sb else "")
    if da and db and da != db:
        if ("." in da and "." in db) or da.split(".", 1)[0] != db.split(".", 1)[0]:
            return False
    return True


def _mask_excerpt(raw, limit=360):
    from voyager.analyzers import incident as inc
    from voyager.analyzers.anomalies import rules
    s = re.sub(r"\s+", " ", inc.mask(rules._text(str(raw or "")))).strip()
    return (s[:limit - 1] + "…") if len(s) > limit else s


_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _kinds_naming(con, names):
    """{name: the 40 most frequent event kinds whose parsed fields hold it}, from one read of the kinds: thousands of
    accounts each looking through all of them is what made a big case slow."""
    best = {}
    try:
        for i, (run, tag, sig, n, fields) in enumerate(con.execute(
                "SELECT f.run, f.tag, f.sig, COALESCE(k.n, 1), f.fields FROM kind_fam f "
                "LEFT JOIN kind k ON k.run = f.run AND k.tag = f.tag AND k.sig = f.sig WHERE f.fields IS NOT NULL")):
            for name in names.intersection(_QUOTED.findall(fields.lower())):
                top = best.setdefault(name, [])
                (heapq.heappush if len(top) < 40 else heapq.heappushpop)(top, (n, -i, (run, tag, sig)))
    except sqlite3.Error:
        return {}
    return {name: [key for _, _, key in sorted(top, reverse=True)] for name, top in best.items()}


def _query_account_activity(ed, profiles_by_low):
    """Enrich per-account profiles with cross-log activity from mapper.db:
      - activity_sources: every pulled log source mentioning the account + masked sample raw logs
      - actions: parsed kind/kind_fam actions & objects accessed (prioritizing non-logon activity)
      - co_entities: top co-occurring hosts/IPs/URLs/domains when the account is a mapped seed
    Read-only with short timeout so an active writer never stalls report generation."""
    if not ed or not profiles_by_low:
        return
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return
    from voyager.analyzers.incident import window

    @functools.lru_cache(maxsize=4096)
    def shown(raw):
        """(a sample as it is shown, what it says): the accounts of one source share most of them."""
        masked = _mask_excerpt(raw, 360)
        return masked, _interpret_event(masked)[0] or ""

    # Map any account that is itself a mapped seed in case.json -> its (run_prefix, tag) scopes
    seed_scopes = {}
    case_path = Path(ed) / "case.json"
    if case_path.is_file():
        try:
            case_obj = json.loads(case_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            case_obj = {}
        bare_to_keys = {}
        for k in profiles_by_low:
            bare_to_keys.setdefault(k, set()).add(k)
            b = _bare_acct(k)
            if len(b) >= 3:
                bare_to_keys.setdefault(b, set()).add(k)
        for sd in case_obj.get("seeds") or []:
            sv = str(sd.get("value") or "").strip().lower()
            matched_keys = bare_to_keys.get(sv) or bare_to_keys.get(_bare_acct(sv))
            if not matched_keys:
                continue
            grp, gi, slug = sd.get("group"), sd.get("gi"), sd.get("slug")
            extra_g = [(eg.get("group"), eg.get("gi")) for eg in (sd.get("extra_groups") or ())
                       if isinstance(eg, dict) and eg.get("group") and eg.get("gi") is not None]
            for mk in matched_keys:
                if grp and gi is not None:
                    seed_scopes.setdefault(mk, []).append((f"groups/{grp}/raw/", str(gi)))
                elif slug:
                    seed_scopes.setdefault(mk, []).append((f"seeds/{slug}/raw/", ""))
                for eg_id, eg_i in extra_g:
                    seed_scopes.setdefault(mk, []).append((f"groups/{eg_id}/raw/", str(eg_i)))

    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not have:
            return
        run_src = window._sources(con, ed) if "ent" in have else {}

        def src_label(run):
            idx, st = run_src.get(run) or ("", "")
            if idx and st:
                return f"{idx} · {st}"
            return st or idx or run.rsplit("/", 1)[-1]

        # Build lookup aliases for each account (full lowercase + bare username if >=3 chars)
        acct_aliases = {}
        for k in profiles_by_low:
            als = {k}
            b = _bare_acct(k)
            if len(b) >= 3:
                als.add(b)
            acct_aliases[k] = sorted(als)

        named = _kinds_naming(con, {al for als in acct_aliases.values() for al in als if len(al) >= 3}) \
            if {"kind", "sample_ev", "kind_fam"} <= have else {}

        for k, prof in profiles_by_low.items():
            als = acct_aliases[k]
            # 1. Cross-log sources & sample raw events from ent + ent_sample + sample_ev
            if "ent" in have:
                src_agg = {}
                ph = ",".join("?" * len(als))
                try:
                    rows = con.execute(
                        f"SELECT run, tag, typ, low, sum(n), min(tmin), max(tmax) "
                        f"FROM ent WHERE low IN ({ph}) GROUP BY run, tag, typ, low",
                        als,
                    ).fetchall()
                except sqlite3.Error:
                    rows = []
                # Also include seed's own runs from pt when the account is a mapped seed
                for pref, tg in seed_scopes.get(k) or ():
                    if "pt" in have:
                        try:
                            pt_rows = con.execute(
                                "SELECT run, nev, tmin, tmax FROM pt WHERE run LIKE ? AND tag = ?",
                                (pref + "%", tg),
                            ).fetchall()
                        except sqlite3.Error:
                            pt_rows = []
                        for run, nev, t0, t1 in pt_rows:
                            sl = src_label(run)
                            d = src_agg.setdefault(sl, {"source": sl, "events": 0, "t0": None, "t1": None,
                                                        "runs": set(), "ent_keys": set(), "samples": []})
                            d["events"] = max(d["events"], int(nev or 0))
                            if t0 is not None and (d["t0"] is None or t0 < d["t0"]):
                                d["t0"] = t0
                            if t1 is not None and (d["t1"] is None or t1 > d["t1"]):
                                d["t1"] = t1
                            d["runs"].add(run)
                for run, tg, typ, low, n, t0, t1 in rows:
                    sl = src_label(run)
                    d = src_agg.setdefault(sl, {"source": sl, "events": 0, "t0": None, "t1": None,
                                                "runs": set(), "ent_keys": set(), "samples": []})
                    d["events"] += int(n or 0)
                    if t0 is not None and (d["t0"] is None or t0 < d["t0"]):
                        d["t0"] = t0
                    if t1 is not None and (d["t1"] is None or t1 > d["t1"]):
                        d["t1"] = t1
                    d["runs"].add(run)
                    d["ent_keys"].add((run, tg, typ, low))

                ranked_srcs = sorted(src_agg.values(), key=lambda x: (-x["events"], x["source"]))[:15]
                if {"ent_sample", "sample_ev"} <= have:
                    for d in ranked_srcs:
                        seen_snip = set()
                        for run, tg, typ, low in list(d["ent_keys"])[:6]:
                            if len(d["samples"]) >= 3:
                                break
                            try:
                                srows = con.execute(
                                    "SELECT e.t, e.raw FROM ent_sample s JOIN sample_ev e ON e.id = s.ev "
                                    "WHERE s.run = ? AND s.tag = ? AND s.typ = ? AND s.low = ? ORDER BY e.t LIMIT 3",
                                    (run, tg, typ, low),
                                ).fetchall()
                            except sqlite3.Error:
                                srows = []
                            for st_t, sraw in srows:
                                if len(d["samples"]) >= 3:
                                    break
                                masked, says = shown(sraw)
                                if not masked or masked in seen_snip:
                                    continue
                                seen_snip.add(masked)
                                d["samples"].append([st_t, says, masked])
                prof["activity_sources"] = [
                    {"source": d["source"], "events": d["events"], "t0": d["t0"], "t1": d["t1"], "samples": d["samples"]}
                    for d in ranked_srcs
                ]

            # 2. Parsed event kinds & actions from kind + kind_fam + sample_ev
            actions_by = {}

            def add_action(run, sig, n, t0, t1, fam, role, action, fl_json, sample_raw):
                sl = src_label(run)
                act = str(action or "").strip()
                fm = str(fam or "").strip()
                key = (sl, fm, act or sig)
                cur = actions_by.get(key)
                if cur is None:
                    cur = actions_by[key] = {
                        "source": sl, "fam": fm, "action": act, "role": str(role or ""),
                        "sig": str(sig or "")[:120], "count": 0, "t0": t0, "t1": t1,
                        "objects": [], "_obj_seen": set(), "summary": "", "sample_raw": "",
                    }
                cur["count"] += int(n or 0)
                if t0 is not None and (cur["t0"] is None or t0 < cur["t0"]):
                    cur["t0"] = t0
                if t1 is not None and (cur["t1"] is None or t1 > cur["t1"]):
                    cur["t1"] = t1
                try:
                    fl = json.loads(fl_json) if isinstance(fl_json, str) and fl_json else {}
                except ValueError:
                    fl = {}
                if isinstance(fl, dict):
                    for of in _OBJECT_FIELDS:
                        ov = str(fl.get(of) or "").strip()
                        if ov and ov.lower() not in cur["_obj_seen"] and len(cur["objects"]) < 5:
                            cur["_obj_seen"].add(ov.lower())
                            cur["objects"].append(f"{of}={ov[:90]}")
                if sample_raw and not cur["sample_raw"]:
                    cur["sample_raw"], cur["summary"] = shown(sample_raw)

            if {"kind", "sample_ev"} <= have:
                # 2a. Seed's own runs: exact event kinds & actions for this account
                for pref, tg in seed_scopes.get(k) or ():
                    try:
                        if "kind_fam" in have:
                            krows = con.execute(
                                "SELECT k.run, k.sig, k.n, k.tmin, k.tmax, "
                                "COALESCE(f.fam,''), COALESCE(f.role,''), COALESCE(f.action,''), COALESCE(f.fields,''), "
                                "COALESCE(e.raw,'') "
                                "FROM kind k "
                                "LEFT JOIN kind_fam f ON f.run = k.run AND f.tag = k.tag AND f.sig = k.sig "
                                "LEFT JOIN sample_ev e ON e.id = k.ev "
                                "WHERE k.run LIKE ? AND k.tag = ? ORDER BY k.n DESC LIMIT 40",
                                (pref + "%", tg),
                            ).fetchall()
                        else:
                            krows = con.execute(
                                "SELECT k.run, k.sig, k.n, k.tmin, k.tmax, '', '', '', '', COALESCE(e.raw,'') "
                                "FROM kind k LEFT JOIN sample_ev e ON e.id = k.ev "
                                "WHERE k.run LIKE ? AND k.tag = ? ORDER BY k.n DESC LIMIT 40",
                                (pref + "%", tg),
                            ).fetchall()
                    except sqlite3.Error:
                        krows = []
                    for r_t in krows:
                        add_action(*r_t)

                # 2b. Any kind_fam row across all runs whose parsed fields name this account
                if "kind_fam" in have:
                    for al in als:
                        for key in named.get(al, ()):
                            try:
                                r_t = con.execute(
                                    "SELECT f.run, f.sig, COALESCE(k.n, 1), k.tmin, k.tmax, "
                                    "COALESCE(f.fam,''), COALESCE(f.role,''), COALESCE(f.action,''), "
                                    "COALESCE(f.fields,''), COALESCE(e.raw,'') "
                                    "FROM kind_fam f "
                                    "LEFT JOIN kind k ON k.run = f.run AND k.tag = f.tag AND k.sig = f.sig "
                                    "LEFT JOIN sample_ev e ON e.id = k.ev "
                                    "WHERE f.run = ? AND f.tag = ? AND f.sig = ?", key).fetchone()
                            except sqlite3.Error:
                                break
                            if r_t:
                                add_action(*r_t)

            # Prioritize non-logon actions first so "what the account checked/did" is immediately visible!
            ranked_acts = sorted(
                actions_by.values(),
                key=lambda x: (
                    (x["action"].lower() in _LOGON_ONLY_ACTIONS),
                    -x["count"],
                    x["source"],
                ),
            )[:20]
            for a in ranked_acts:
                a.pop("_obj_seen", None)
            prof["actions"] = ranked_acts

            # 3. Co-occurring entities in this account's seed runs
            if "ent" in have and seed_scopes.get(k):
                co_agg = {}
                for pref, tg in seed_scopes[k]:
                    try:
                        crows = con.execute(
                            "SELECT typ, min(val), sum(n) FROM ent "
                            "WHERE run LIKE ? AND tag = ? AND typ IN ('host','ip','domain','url','path','email') "
                            "GROUP BY typ, low ORDER BY sum(n) DESC LIMIT 25",
                            (pref + "%", tg),
                        ).fetchall()
                    except sqlite3.Error:
                        crows = []
                    for typ, val, n in crows:
                        vl = str(val or "").strip()
                        if not vl or vl.lower() in als:
                            continue
                        ck = (typ, vl.lower())
                        cur = co_agg.get(ck)
                        if cur is None:
                            co_agg[ck] = {"typ": typ, "value": vl, "count": int(n or 0)}
                        else:
                            cur["count"] += int(n or 0)
                prof["co_entities"] = sorted(co_agg.values(), key=lambda x: (-x["count"], x["typ"], x["value"]))
    except sqlite3.Error:
        pass
    finally:
        con.close()


def _account_profiles(res, model, ed=None):
    """Build ONE unified forensic profile per unique account combining:
      - All authentication targets/hosts/DBs, sources, programs, OS users, privileges, auth methods, and grouped raw samples
      - Hourly logon baseline vs peak rate
      - Correlated listener/connection records
      - Cross-log actions & non-auth sources from mapper.db (what the account checked / accessed)."""
    from voyager.analyzers.incident import creds as cr, logons as _lg_mod
    lg = res.get("logons") or {}
    an = lg.get("analysis") or {}
    accts_raw = an.get("accounts") or []
    after_raw = lg.get("after") or []
    conns_raw = an.get("connections") or []

    clear_accts = {str(r.get("account") or "").strip().lower()
                   for r in (model.get("creds") or []) if r.get("verdict") == cr.CLEAR and r.get("account")}
    clear_bare = {_bare_acct(a) for a in clear_accts if len(_bare_acct(a)) >= 3}

    by = {}
    _lock_state = {}
    for a in accts_raw:
        acc = str(a.get("account") or "").strip()
        if not acc:
            continue
        low = acc.lower()
        p = by.get(low)
        if p is None:
            p = by[low] = {
                "account": acc,
                "is_compromised": False,
                "compromise_reasons": [],
                "ok": 0, "bad": 0, "locked": 0, "total": 0, "after_lock": False,
                "unlocked_after_lock": False,
                "first_t": None, "last_t": None,
                "targets": [],
                "_sources": Counter(), "_programs": Counter(), "_os_users": Counter(),
                "_via": Counter(), "_auth": Counter(), "_privileges": Counter(),
                "_sourcetypes": Counter(), "_hourly": {},
                "after_failures": [],
                "connections": [],
                "activity_sources": [],
                "actions": [],
                "co_entities": [],
            }
            _lock_state[low] = {"unmitigated": False, "unlocked": False}
        ok = int(a.get("success") or 0)
        bad = int(_lg_mod.failed(a))
        lk = int(a.get("locked") or 0)
        tot = int(a.get("attempts") or (ok + bad))
        p["ok"] += ok
        p["bad"] += bad
        p["locked"] += lk
        p["total"] += tot
        if a.get("success_after_lock"):
            p["after_lock"] = True
        if lk > 0:
            if a.get("unlocked_after_lock"):
                _lock_state[low]["unlocked"] = True
            else:
                _lock_state[low]["unmitigated"] = True
        ts = [t for t in (a.get("first_failure"), a.get("first_success"), a.get("last_failure"), a.get("last_success"))
              if t is not None]
        t0, t1 = (min(ts) if ts else None), (max(ts) if ts else None)
        if t0 is not None and (p["first_t"] is None or t0 < p["first_t"]):
            p["first_t"] = t0
        if t1 is not None and (p["last_t"] is None or t1 > p["last_t"]):
            p["last_t"] = t1

        for k_src, n in (a.get("sources") or []):
            p["_sources"][k_src] += int(n)
        for k_os, n in (a.get("os_users") or []):
            p["_os_users"][k_os] += int(n)
        for k_v, n in (a.get("via") or []):
            p["_via"][k_v] += int(n)
        # Programs, auth packages, privileges, and sourcetypes live on every grouped event record in a["groups"]
        t_progs, t_auth, t_priv, t_st = Counter(), Counter(), Counter(), Counter()
        for g in (a.get("groups") or []):
            gn = int(g.get("count") or 0)
            if not gn:
                continue
            if g.get("program"):
                t_progs[g["program"]] += gn
                p["_programs"][g["program"]] += gn
            if g.get("auth"):
                t_auth[g["auth"]] += gn
                p["_auth"][g["auth"]] += gn
            if g.get("privilege"):
                t_priv[g["privilege"]] += gn
                p["_privileges"][g["privilege"]] += gn
            if g.get("sourcetype"):
                t_st[g["sourcetype"]] += gn
                p["_sourcetypes"][g["sourcetype"]] += gn

        host = str(a.get("target_host") or "").strip()
        tgt = str(a.get("target") or "").strip()
        if host and tgt and tgt.lower() != host.lower():
            lbl = f"{host} / {tgt}"
        else:
            lbl = host or tgt or "(unnamed target)"
        codes = _lg_mod._failure_codes(a)
        groups_out = []
        sorted_grps = sorted(
            (a.get("groups") or []),
            key=lambda g: (g.get("result") == "success", -int(g.get("count") or 0)),
        )[:10]
        for g in sorted_grps:
            groups_out.append({
                "result": g.get("result") or "",
                "code": g.get("code") or "",
                "meaning": g.get("meaning") or "",
                "src_ip": g.get("src_ip") or "",
                "src_host": g.get("src_host") or "",
                "os_user": g.get("os_user") or "",
                "program": g.get("program") or "",
                "privilege": g.get("privilege") or "",
                "auth": g.get("auth") or "",
                "via": g.get("via") or "",
                "sourcetype": g.get("sourcetype") or "",
                "count": int(g.get("count") or 0),
                "first": g.get("first"),
                "last": g.get("last"),
                "raw": _mask_excerpt(g.get("raw") or "", 360),
            })
        p["targets"].append({
            "host": host, "target": tgt, "label": lbl,
            "ok": ok, "bad": bad, "locked": lk, "after_lock": bool(a.get("success_after_lock")),
            "via": _lg_mod._counted(a.get("via") or []),
            "os_users": _lg_mod._counted(a.get("os_users") or []),
            "programs": _lg_mod._counted(t_progs.most_common()),
            "auth": _lg_mod._counted(t_auth.most_common()),
            "privileges": _lg_mod._counted(t_priv.most_common()),
            "codes": _lg_mod._counted(codes),
            "sources": _lg_mod._counted((a.get("sources") or [])[:6]),
            "t0": t0, "t1": t1,
            "groups": groups_out,
        })

    # Attach per-account hourly counts from res["logons"]["acct_hourly"] (or an["hourly"] when single-account)
    acct_hourly = lg.get("acct_hourly") or {}
    for low, p in by.items():
        rows_h = acct_hourly.get(low) or []
        if rows_h:
            for h, ok_c, bad_c, lk_c in rows_h:
                p["_hourly"][int(h)] = [int(ok_c), int(bad_c), int(lk_c)]
        elif len(by) == 1 and an.get("hourly"):
            for h, counts in an.get("hourly") or []:
                hc = p["_hourly"].setdefault(int(h), [0, 0, 0])
                for res_k, cnt in (counts or {}).items():
                    if res_k == "success":
                        hc[0] += int(cnt)
                    elif res_k == "locked":
                        hc[1] += int(cnt)
                        hc[2] += int(cnt)
                    else:
                        hc[1] += int(cnt)

    # Attach after-failure successes & mark compromised flags
    for af in after_raw:
        low = str(af.get("account") or "").strip().lower()
        if low in by:
            by[low]["after_failures"].append({
                "host": af.get("host") or "", "src": af.get("src") or "",
                "failed": int(af.get("failed") or 0), "t": af.get("t"),
            })

    for low, p in by.items():
        lst = _lock_state.get(low) or {}
        p["unlocked_after_lock"] = bool(
            p["locked"] and lst.get("unlocked") and not lst.get("unmitigated") and not p["after_lock"]
        )
        reasons = []
        if low in clear_accts or _bare_acct(low) in clear_bare:
            reasons.append("clear credential")
        if p["after_lock"]:
            reasons.append("logon after lockout")
        elif p["after_failures"]:
            reasons.append("logon after failure")
        if p["locked"] and not p["unlocked_after_lock"]:
            reasons.append("account locked")
        p["is_compromised"] = bool(reasons)
        p["compromise_reasons"] = reasons
        p["targets"].sort(key=lambda t: (not t["after_lock"], -t["locked"], -t["bad"], -t["ok"], t["label"]))
        t_total = len(p["targets"])
        p["targets"] = p["targets"][:25]
        t_omit = max(0, t_total - len(p["targets"]))
        p["targets_total"] = t_total
        p["targets_omitted"] = t_omit
        p["targets_more_label"] = f"+{t_omit} more" if t_omit else ""
        src_ctr = p.pop("_sources")
        s_total = len(src_ctr)
        p["top_sources"] = [[k, n] for k, n in src_ctr.most_common(10)]
        s_omit = max(0, s_total - len(p["top_sources"]))
        p["sources_total"] = s_total
        p["sources_omitted"] = s_omit
        p["sources_more_label"] = f"+{s_omit} more" if s_omit else ""
        p["top_programs"] = [[k, n] for k, n in p.pop("_programs").most_common(8)]
        p["top_os_users"] = [[k, n] for k, n in p.pop("_os_users").most_common(8)]
        p["top_via"] = [[k, n] for k, n in p.pop("_via").most_common(8)]
        p["top_auth"] = [[k, n] for k, n in p.pop("_auth").most_common(8)]
        p["top_privileges"] = [[k, n] for k, n in p.pop("_privileges").most_common(8)]
        p["top_sourcetypes"] = [[k, n] for k, n in p.pop("_sourcetypes").most_common(8)]

        hr_map = p.pop("_hourly")
        if hr_map:
            ranked_h = sorted(hr_map.items(), key=lambda kv: (-(kv[1][0] + kv[1][1]), kv[0]))
            pk_h, pk_c = ranked_h[0]
            act_h = len(hr_map)
            p["hourly_summary"] = {
                "active_hours": act_h,
                "avg_per_hour": round(p["total"] / max(1, act_h)),
                "peak_hour": pk_h,
                "peak_total": pk_c[0] + pk_c[1],
                "peak_ok": pk_c[0],
                "peak_bad": pk_c[1],
                "peak_locked": pk_c[2],
                "top_hours": [[h, c[0], c[1], c[2]] for h, c in ranked_h[:8]],
            }
        else:
            p["hourly_summary"] = {}

        # Correlate service connections by account/os_user or matching source IPs; the connection's endpoint
        # (the auth analysis' listener) under a generic name, the only one the workspace reads
        src_ips = {s.split(" ", 1)[0].lower() for s, _ in p["top_sources"]}
        os_lows = {u.lower() for u, _ in p["top_os_users"]} | {low, _bare_acct(low)}
        matched_c = []
        for c in conns_raw:
            cu = str(c.get("user") or "").strip().lower()
            cip = str(c.get("src_ip") or "").strip().lower()
            if (cu and cu in os_lows) or (cip and cip in src_ips):
                matched_c.append({
                    "service": c.get("service") or "", "endpoint": c.get("listener") or "",
                    "program": c.get("program") or "", "user": c.get("user") or "",
                    "src_ip": c.get("src_ip") or "", "src_host": c.get("src_host") or "",
                    "count": int(c.get("count") or 0),
                    "results": _lg_mod._counted((c.get("results") or [])[:3]),
                })
                if len(matched_c) >= 10:
                    break
        p["connections"] = matched_c

    _query_account_activity(ed, by)

    return sorted(
        by.values(),
        key=lambda p: (not p["is_compromised"], not p["after_lock"], -p["locked"], -p["total"], p["account"].lower()),
    )
