"""One-hop account searches from explicit credential attempts, separate from password discovery."""
import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path
import re

from voyager import common, cred_seeds, published, rebuild, topup
from voyager.analyzers.incident.temporal.principals import PrincipalResolver, _parse_account_parts

FOUND = "explicit_accounts.json"


def _roots(case):
    return {s["value"]: s for s in case.get("seeds", ()) if s.get("value") and not s.get("expanded")
            and s.get("kind") not in ("credential", "explicit_account") and "_cred-" not in s.get("slug", "")}


def _identity(name, domain=""):
    return _parse_account_parts(name, domain)[:2]


def _target(name, domain):
    bare, realm = _identity(name, domain)
    if not bare or bare.endswith("$") or bare in {"localsystem", "localservice", "networkservice", "krbtgt",
                                                   "defaultaccount", "wdagutilityaccount", "anonymous", "unknown"}:
        return False
    if re.fullmatch(r"(?:dwm|umfd)-\d+|s-1-5-(?:18|19|20)", bare):
        return False
    return (realm not in {"builtin", "nt authority", "nt service", "window manager", "font driver host"}
            and domain.lower() != "nt authority" and any(c.isalnum() for c in bare)
            and not re.search(r'[\x00-\x1f*?"|<>/;`=\[\]]', name))


def rows(case, analysis):
    resolver = PrincipalResolver()
    keys = _roots(case)
    for value in keys:
        resolver.observe(value)
    for caller, realm, target, domain in analysis.get("account_uses", ()):
        resolver.observe(caller, domain=realm)
        resolver.observe(target, domain=domain)
    roots = {resolver.resolve(v): v for v in keys}
    result = {}
    for caller, realm, target, domain in analysis.get("account_uses", ()):
        who = _identity(caller, realm)
        account = _identity(target, domain)
        if not who[0] or not _target(target, domain) or (who[0] == account[0] and
                (not who[1] or not account[1] or who == account)):
            continue
        principal = resolver.resolve(caller, domain=realm)
        if not principal or principal == resolver.resolve(target, domain=domain):
            continue
        key = roots.get(principal)
        if key and (key, account) not in result:
            result[key, account] = {"subject": key, "account": target, "domain": domain}
    return list(result.values())


def plan(ed, argv):
    """Re-read the published generation, mapping, dismissals and recorded search at dispatch."""
    from voyager import pivot_graph as pg
    uses = common.read_json(published.path(ed, FOUND), [])
    if not uses or not argv:
        return None
    case = pg.case_load(ed)
    if case.get("recreate"):
        return None
    roots = _roots(case)
    mapped = {_identity(s["value"]) for s in case["seeds"]}
    blocked = cred_seeds.unmapped(ed)
    new = {}
    app = None
    definitions = {}
    required = pg.search_definition(argparse.Namespace(), None, None).keys()
    for row in uses:
        seed = roots.get(row["subject"])
        name, domain = row["account"], row["domain"]
        if not seed or not _target(name, domain) or _identity(name) in mapped or _identity(name, domain) in mapped:
            continue
        if cred_seeds.tag(name) in blocked or cred_seeds.tag(name.casefold()) in blocked:
            continue
        if row["subject"] not in definitions:
            definitions[row["subject"]] = pg._team_definition(ed, case, pg.search_team(case, seed))
        opts, why = definitions[row["subject"]]
        if why or required - opts.keys():
            continue
        bounds = pg.search_bounds(ed, case, seed) or [opts["earliest"], opts["latest"]]
        if not all(isinstance(t, (int, float)) for t in bounds) or bounds[0] >= bounds[1]:
            continue
        folder = ed / "groups" / seed["group"] if seed.get("group") else ed / "seeds" / seed["slug"]
        manifest = common.read_json(folder / "stage1" / "manifest.json", {})
        source_app = manifest.get("app") or topup._arg(argv, "--app")
        if topup.app_error(source_app) or (app and app != source_app):
            continue
        app = source_app
        opts.update(earliest=bounds[0], latest=bounds[1])
        new.setdefault(_identity(name), {"value": name, "search": opts, "earliest": str(bounds[0]),
                                        "latest": str(bounds[1]), "kind": "explicit_account"})
    if not new or topup.check_instance(ed.parent, argv, app):
        return None
    seeds = [new[key] for key in sorted(new)]
    signature = hashlib.sha256(json.dumps([app, seeds], sort_keys=True).encode()).hexdigest()
    return signature, case, seeds, app


def search(args):
    from voyager import pivot_graph as pg, topup_replay
    ed = Path(args.case)
    rebuild.require_available(ed.parent)
    argv = topup_replay._argv(args)
    pending = plan(ed, argv)
    if not pending or pending[0] != args.scope:
        return
    _, case, seeds, args.app = pending
    for seed in seeds:
        seed.update(slug=f"{len(case['seeds']) + 1:02d}_account-{pg.slug(seed['value'], 40)}",
                    added=datetime.now().isoformat(timespec="seconds"))
        case["seeds"].append(seed)
    groups = pg._add_groups(ed, case, seeds)
    for gid in groups:
        case["groups"][gid]["rebuild_transport"] = rebuild._transport(argv + ["--max-jobs", str(args.max_jobs)],
                                                                    {"app": args.app})
    rebuild.require_available(ed.parent)
    pg.case_save(ed, case)
    failed = 0
    for gid in groups:
        rebuild.require_available(ed.parent)
        if topup.check_instance(ed.parent, argv, args.app):
            raise SystemExit("The investigation's search instance changed.")
        failed += pg.run_group(args, gid)
    if failed:
        raise SystemExit("Unfinished explicit-credential account search")
