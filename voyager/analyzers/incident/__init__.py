"""The `incident` analyzer: the anomalies of an investigation told as one incident report, from the forest to the
trees (spec R7: four levels, one renderer).

Every change of the key entities' behaviour and every detection is an episode (episodes.py, E1..En); credentials are
K1..Kn. Levels, top down, each summarising the one beneath: What happened (key figures, the most likely scenario,
the answers, what is not linked to it, the baseline folded), the timeline drawn with its episode table and filters,
one card per episode (why it stood out, its link, its entities and their role, the kinds of its events, the
detections in it and their evidence) and, in the HTML, every event behind them. Then the credentials found, the
logons, indicators, recommended actions, and scope and limits. The report is built once as blocks (doc.py) and
written as Markdown and HTML from them. Credentials and key material are masked everywhere but in their table (I4);
nothing is capped (I6). Links are inferred from shared entities and say on which.

The package keeps REPORT_VERSION and the analyzer, and re-exports what other modules use; each name is owned (and
patched in tests) in one module: collect (prepare), phases, evidence (mask), model (build), entry (how it started),
lines, answers (summary, scope), cards, report (report_blocks, markdown), pages (HTML), exports (workbook, facts),
fmt. See docs/components/incident.md.
"""
import json
import os
import time
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.incident import http_match, kerberos, timechart, win_match
from .answers import (_CRED_DISCLOSURE_RULES, _CRED_NAME, _DISCLOSED, _FIELD_PAIR,
    _NON_COMMAND_RULES, _PAIR_ACCT, _PAIR_SECRET, _RAW_EVENT_HDR_RE, _SEEN, _USER_MASKED, _cred_refs_text,
    _is_raw_event_template, _is_unconfirmed_attempt, _seen, _sources_read, _unpulled, actions, cred_kinds,
    creds_by_disclosure, creds_by_host, how_commands_were_seen, indicator_groups, is_command_step,
    is_cred_disclosure_step, logon_line, scope, summary, what_left)
from .cards import (KINDS_NOTE, MAP_NOTE, _card, _context_detail, _detection_items,
    _evidence_count, _folded, _has_map, _item_lead, _kind_items, _logons_in, _map_href, _pattern_inl, driver_text,
    logon_times, others_text)
from .collect import _ProgressLog, _make_plog, _prepare_auth, prepare
from .entry import (_FAILED_AUTH_RULES, _NEGATIVE_OUTCOMES, _is_positive_follow_on,
    _step_entities, _step_time, entry_assessment, how_it_started)
from .evidence import (_AFTER_MASK, _AKID, _AUTHZ, _ESCAPED_BREAK, _ESCAPES, _KEY,
    _KRB5_HASH, _REQUEST, _SCHEME, _SECRET, _USER_SECRET, CONTEXT, _bare, _channel, _event_text, _hider,
    _step_channel, excerpt, isolate, mask, pattern, patterns)
from .exports import (ENTITY_COLS, WINDOW_COLS, _entity_rows, _window_rows, _write, _write_iter,
    write_facts, write_workbook)
from .fmt import (_amount, _clip, _ep_amount, _hosts_of, _natural, _nums, _plural, _range,
    _sev_word, _span, _where, gap, when)
from .lines import (_KIND_PLURAL, _confirms, _cred_refs_inline, _ent_text, _ep_short,
    _id_links, _kind_counts_text, _line, _linking_ents, _named, _ref, _refs, _via)
from .model import _seed_values, build, episodes_of
from .pages import (CSS, MARKED_CSS, MARKED_JS, PRINT_CSS, PRINT_JS, _asset, _outside, _outside_iter,
    body_of, export_page, iter_html_body_from_file, iter_render_html, page_of, print_report_page, render_html)
from . import pages as _pages_mod
from .phases import (ENTRY, PHASE, PHASES, RULE_PHASE, SEV_ORDER, _UNVERIFIED_BURST_RULES,
    _phase, phase_of)
from .report import (CRED_HEAD, CRED_NOTE, FILTERS, LOGON_COLS, NO_EPISODE, STATE_WORD,
    _DISCLOSED_CELL, _forest, _key_figures, _rows_text, _table, cred_rows, cred_value, iter_markdown, markdown,
    report_blocks)
from . import report as _report_mod

__all__ = ["actions", "_AFTER_MASK", "_AKID", "_amount", "ANALYZER", "_asset", "_AUTHZ", "_bare", "body_of", "build",
    "_card", "_channel", "_clip", "_confirms", "CONTEXT", "_context_detail", "_CRED_DISCLOSURE_RULES", "CRED_HEAD",
    "cred_kinds", "_CRED_NAME", "CRED_NOTE", "_cred_refs_inline", "_cred_refs_text", "cred_rows", "cred_value",
    "creds_by_disclosure", "creds_by_host", "CSS", "_detection_items", "_DISCLOSED", "_DISCLOSED_CELL", "driver_text",
    "_ent_text", "ENTITY_COLS", "_entity_rows", "ENTRY", "entry_assessment", "_ep_amount", "_ep_short", "episodes_of",
    "_ESCAPED_BREAK", "_ESCAPES", "_event_text", "_evidence_count", "excerpt", "export_page", "_FAILED_AUTH_RULES",
    "_FIELD_PAIR", "FILTERS", "_folded", "_forest", "gap", "_has_map", "_hider", "_hosts_of", "how_commands_were_seen",
    "how_it_started", "_id_links", "Incident", "indicator_groups", "is_command_step", "is_cred_disclosure_step",
    "_is_positive_follow_on", "_is_raw_event_template", "_is_unconfirmed_attempt", "isolate", "_item_lead", "_KEY", "_key_figures",
    "_kind_counts_text", "_kind_items", "_KIND_PLURAL", "KINDS_NOTE", "_KRB5_HASH", "_line", "_linking_ents",
    "LOGON_COLS", "logon_line", "logon_times", "_logons_in", "_make_plog", "_map_href", "MAP_NOTE", "markdown",
    "MARKED_CSS", "MARKED_JS", "mask", "_named", "_natural", "_NEGATIVE_OUTCOMES", "NO_EPISODE", "_NON_COMMAND_RULES",
    "_nums", "others_text", "_outside", "page_of", "_PAIR_ACCT", "_PAIR_SECRET", "pattern", "_pattern_inl", "patterns",
    "PHASE", "_phase", "phase_of", "PHASES", "_plural", "prepare", "_prepare_auth", "PRINT_CSS", "PRINT_JS",
    "print_report_page", "_ProgressLog", "_range", "_RAW_EVENT_HDR_RE", "_ref", "_refs", "render_html", "report_blocks",
    "REPORT_VERSION", "_REQUEST", "_rows_text", "RULE_PHASE", "_SCHEME", "scope", "_SECRET", "_seed_values", "_SEEN",
    "_seen", "SEV_ORDER", "_sev_word", "_sources_read", "_span", "STATE_WORD", "_step_channel", "_step_entities",
    "_step_time", "summary", "_table", "timechart", "_unpulled", "_UNVERIFIED_BURST_RULES", "_USER_MASKED",
    "_USER_SECRET", "_via", "what_left", "when", "_where", "WINDOW_COLS", "_window_rows", "_write", "write_facts",
    "write_workbook"]

# the report's format: raised when a release changes what the report says, so opening an investigation writes its
# report again once (L6); not the app version, so an unrelated update rewrites nothing
REPORT_VERSION = 123                      # daily work is counted, a sign-in server's lockouts open the report
# What each bump applies to (voyager/report_scope.py): only investigations holding records it reads are written
# again. EVERY bump adds its own entry here: "families" (the families whose records its change reads, an analyzer
# built on them included), "network": True when it changes the network-run analysis, "unread": True when a family
# learns to read records it did not read before, "legacy": True when it changes what coverage says of an earlier
# version's pulls, "explicit": True when it changes the reading of retained explicit-credential (4648) samples.
# Wording alone is no reason: saved rows take new words when displayed. A version without an entry, or with "all", rewrites every
# investigation (the behaviour before scopes), so a forgotten entry costs time, never a stale report.
REPORT_SCOPE = {
    89: "all",                            # the Linux analyzer, and the shared command masking (every family)
    90: "all",                            # a wrapped record of any family shown as the record it wraps
    # Kerberos targets show their command: Windows records, and bare-Base64-wrapped ones (stored with no family).
    # Its process launches are kept at pull time (the actions module, selection 2): a case holding launch evidence
    # whose windows were read under an older selection gets them read again for that module (the top-up); the
    # report-only scope above is unchanged by these keys
    91: {"families": {"windows"}, "unread": True, "rebuild": True, "analyzer": "actions",
         "module": "the process launches kept for Kerberos commands", "evidence": {"windows": {"4688": "", "1": "sysmon"}}},
    # the scenario is the key entities' chain (key matching, the narrative), windows told in their time order and a
    # shared entity told as shared: the opening and the episode wording of every case
    92: "all",
    # Cloud & SaaS Activity analyzer reads app; App v23 also admits previously unread native cloud/Records batches
    93: {"families": {"app"}, "unread": True},
    # Cross-application transaction tracing analyzer reads http and app
    94: {"families": {"http", "app"}},
    95: "all",                            # an unrelated group's one line, in any case: commas for overlapping windows
    96: {"display_only": True},             # command coverage is already in the saved v95 target rows
    # the top-up (#148-#150, #160): a report is due only where the evidence it reads changed, never for wording
    # alone (the Kerberos command coverage's new words reach saved rows when they are displayed): a case holding an
    # earlier version's pulls with no window records ("legacy": "not measured in N pull(s) from an earlier
    # version"), and a case whose auth samples retain an explicit-credential (4648) record naming its target while
    # a window lacks the current launch measurement ("explicit"). A pull a top-up could not update (an_gap) exists
    # only from this version on, and its top-up writes the report itself
    97: {"legacy": True, "explicit": True},
    98: {"launch_proof": True},
    99: {"account_use": True},
    100: {"launch_proof": True},
    # a searched password is a key entity of the chain holding it (and a change of its events holds its credential
    # rows), and a linked group no key entity takes part in ranks after one it does: only a report whose saved linked
    # groups hold such a group, or a case with a password seed and linked groups or a change, is told otherwise
    101: {"scenario_keys": True},
    102: {"launch_proof": True},
    103: {"launch_proof": True},
    104: {"launch_proof": True},
    105: {"launch_proof": True},
    106: {"launch_proof": True},
    107: {"launch_proof": True},
    108: {"launch_proof": True},
    109: {"commands": True, "launch_proof": True},
    110: {"commands": True, "launch_proof": True},
    111: {"commands": True, "launch_proof": True},
    112: {"commands": True, "launch_proof": True},
    # a linked group's changes told without their source, the same step in sequence once with its count, a recurring
    # rhythm once with its occurrences (report._group_lines): only a report whose saved linked groups hold a change or
    # the same step twice reads otherwise
    113: {"linked_wording": True},
    114: {"commands": True, "launch_proof": True},
    # Module 7: Application Audit & Errors analyzer reads app records (and App v25 newly readable structured records)
    115: {"families": {"app"}, "unread": True, "rebuild": True, "analyzer": "app_audit",
          "module": "application audit and error records", "stored_inputs": True},
    # Module 8: Directory & LDAP Activity analyzer reads directory family records
    116: {"families": {"directory"}, "rebuild": True, "analyzer": "directory",
          "module": "directory and LDAP activity", "stored_inputs": True},
    # Module 9: Mail Transport & Messaging analyzer reads mail family records
    117: {"families": {"mail"}, "rebuild": True, "analyzer": "mail",
          "module": "mail transport activity", "stored_inputs": True},
    # Module 10: Firewall, IPS & Non-DNS Flows analyzer reads network family records;
    # also refresh already-published v117 mail reports for the corrected mail host/delivery logic (#229)
    118: {"families": {"network"}, "rebuild": True, "analyzer": "firewall",
          "module": "firewall, IPS and non-DNS flow activity", "stored_inputs": True,
          "refresh_analyzers": {"mail"}},
    # what names no selected value is left out, and an account refused again and again is told as that
    119: {"selected": True},
    # a change lists its events by what they are (kinds.same), and a rule is told once: any case may hold either
    120: "all",
    # chains through records of one event kept apart in time; a success and a failure are two kinds of event
    121: "all",
    122: "all",
    123: "all",
}


def _merge_reads(*sources):
    merged = {}
    for src in sources:
        for fam, fields in src.items():
            merged.setdefault(fam, []).extend(fields)
    return {fam: tuple(dict.fromkeys(fields)) for fam, fields in merged.items()}


class Incident(Analyzer):
    name = "incident"
    title = "Incident report"
    outputs = ("incident_report.html", "incident_report.md", "incident_events.xlsx", "incident_facts.json")
    labels = {"incident_report.html": "Open incident report", "incident_report.md": "Incident report (Markdown)",
              "incident_events.xlsx": "Incident events (Excel)", "incident_facts.json": "Incident facts (JSON)"}
    automatic = True        # K1: every job that changes what it tells writes it again
    legacy_consumes = _merge_reads(http_match.READS_FAMILIES, win_match.READS_FAMILIES, kerberos.READS_FAMILIES)
    description = ("One report of the period: what happened (the most likely scenario and the answers), the "
                   "timeline and its episodes, each episode's card with its evidence, the credentials found, the "
                   "logons, indicators and actions")

    def open(self, con):
        """Keeps nothing at pull time: it reads the anomalies and auth analyzers' tables."""

    def ingest(self, con, run, event):
        return False

    def events(self, entities_dir):
        return iter(())

    def analyze(self, events, out_dir, options):
        from voyager import cred_seeds, published
        ed = Path(options["entities_dir"])
        # written in place, the whole set goes to a generation folder of its own, published by one pointer replace
        # once all of it is written (#109); an explicit other folder gets the files directly, as before
        in_place = Path(out_dir).resolve() == ed.resolve()
        out = published.begin(ed) if in_place else Path(out_dir)
        # its credential rows go there too, and its labels are read from them, never the set it replaces
        from .command_spool import proofs
        with cred_seeds.found_in(out), proofs() as command_db:
            result = self._analyze(events, out, options, command_db)
        if in_place:
            published.commit(ed, out)
        return result

    def _analyze(self, events, out_dir, options, command_db):
        ed = Path(options["entities_dir"])
        plog = _make_plog(options.get("log"))
        plog.emit("Starting incident report generation...", stage="Incident report: starting")
        auth_handoff = {}
        from voyager import topup
        rev = topup.revision(ed)                 # the store's top-up revision this report reads (ADD-1)
        res, model, wins, lg_facts = prepare(ed, log=plog, auth_handoff=auth_handoff)
        res["evidence_rev"] = rev
        title = options.get("title") or self.title
        out = Path(out_dir)
        from voyager import common, cred_seeds, explicit_accounts, origin_process
        ka = res.get("kerberos_analysis") or {}
        case = common.read_json(ed / "case.json", {})
        model["explicit_accounts"] = explicit_accounts.rows(case, ka)
        origins = origin_process.requests(case, ka.pop("origin_events", ()))
        _write(out / origin_process.FOUND, json.dumps(origins))
        ka.pop("account_uses", None)  # only the eligible pairs go into the local report
        _write(out / explicit_accounts.FOUND, json.dumps(model["explicit_accounts"]))
        from voyager.analyzers.incident import creds as cr, relevance
        t_ren = time.perf_counter()
        plog.emit(f"Stage 5/7: rendering Markdown & HTML reports ({len(model['steps'])} steps, "
                  f"{len(model.get('creds') or [])} credentials)...",
                  stage="Incident report: rendering HTML/MD")
        # Y1: the rows the next step searches; Y2: a value mapped as a credential is in clear only in its row
        _write(out / cred_seeds.FOUND, json.dumps([{"ref": r["n"], "value": r["value"], "verdict": r["verdict"],
                                                    "shape": r["shape"], "account": r["account"],
                                                    "fields": list(r.get("fields") or ()),
                                                    "cred_type": cr.cred_type(r["value"], r.get("fields") or (), r["verdict"])}
                                                   for r in model.get("creds") or []]
                                                  + relevance.left_out_passwords(res, {
                                                      v for v in model["cred_seeds"]
                                                      if v not in {r["value"] for r in model.get("creds") or []}})))
        cmask = cred_seeds.masker(model["cred_seeds"], ed)
        html_path = out / "incident_report.html"
        html_bytes = [0]

        def render():
            """The report as the analysis ends: the workspace save calls it once the snapshot has added the alerts,
            behaviour and coverage to res (again if storing the proof fails), so the body stored with the generation
            is the final one (audit A1). Streams HTML directly to disk and streams the body back into mapper.db."""
            if render_html is not _pages_mod.render_html:
                page = _outside(render_html(title, res, model), "<h2>Credentials found</h2>", "<h2", cmask)
                _write(html_path, page)
                html_bytes[0] = len(page.encode("utf-8"))
                return body_of(page)
            chunks = _outside_iter(iter_render_html(title, res, model), "<h2>Credentials found</h2>", "<h2", cmask)
            html_bytes[0] = _write_iter(html_path, chunks)
            from voyager.analyzers.incident.workspace.store import StreamText
            return StreamText(lambda: iter_html_body_from_file(html_path))

        from voyager.analyzers.incident import workspace
        plog.emit("Stage 6/7: running workspace deep analyzers & saving workspace...",
                  stage="Incident report: workspace analyzers")
        # spec R8: the workspace's one store, its live report; E(h): one generation, committed at once
        # the digest's section of this report is read from it, never by analysing the case again
        from voyager.sources import digest
        report_parts = {}
        gen, saved = workspace.save(ed, res, model, render, title=title, log=plog, command_db=command_db,
                                    auth_projection=auth_handoff.pop("projection", None),
                                    on_snapshot=lambda snap: report_parts.update(digest.parts_of(ed, res, model, snap) or {}))
        from voyager import lineage_recovery
        _write(out / lineage_recovery.FOUND, json.dumps(lineage_recovery.extract_requests(saved)))
        if markdown is not _report_mod.markdown:
            _write(out / "incident_report.md",
                   _outside(markdown(title, res, model), "\n## Credentials found", "\n## ", cmask))
        else:
            _write_iter(out / "incident_report.md",
                        _outside_iter(iter_markdown(title, res, model), "\n## Credentials found", "\n## ", cmask))
        plog.emit(f"Stages 5-6/7 done in {plog.elapsed(t_ren)} (HTML {html_bytes[0]:,} bytes)")
        t_wb = time.perf_counter()
        plog.emit("Stage 7/7: writing Excel workbook (incident_events.xlsx)...",
                  stage="Incident report: writing workbook")
        # E(h): written beside, moved into place whole, then marked as this generation's (an export of another
        # generation's workbook is refused, never served as this one's)
        tmp = out / "incident_events.xlsx.tmp"
        parts = write_workbook(tmp, res, wins, ed, cmask, log=plog, snap=saved,
                               logon_revision=auth_handoff.get('logons'), command_db=command_db,
                               command_hide=_hider(model.get('steps') or []))
        os.replace(tmp, out / "incident_events.xlsx")
        if out.resolve().is_relative_to(Path(ed).resolve()):            # this case's own (published) workbook
            workspace.mark_workbook(ed, gen, os.stat(out / "incident_events.xlsx"), parts)
        plog.emit(f"Stage 7/7 done in {plog.elapsed(t_wb)}")
        # Stamp after mark_workbook, the last write to the workspace database.
        if report_parts and 'detections' in auth_handoff:
            from voyager.sources import digest_inputs
            try:
                report_parts['detections'] = dict(auth_handoff.pop('detections'), mark=digest_inputs.mark(ed))
            except OSError:
                pass  # The detection section can still be computed from the store.
        digest.keep_parts(out, report_parts, gen)
        write_facts(out, res, lg_facts)
        ep = model["episodes"]
        plog.emit(f"Incident report complete in {plog.elapsed()} "
                  f"({len(model['steps'])} steps, {len(ep['all'])} episodes, {len(wins)} windows, "
                  f"{res['logons']['analysis']['logons']:,} logons)",
                  stage="Incident report: done")
        return {"steps": len(model["steps"]), "episodes": len(ep["all"]),
                "start": ep["start"]["obj"]["f"]["id"] if ep["start"] else None,
                "indicators": len(model["indicators"]),
                "windows": len(wins), "logons": res["logons"]["analysis"]["logons"]}


ANALYZER = Incident()
