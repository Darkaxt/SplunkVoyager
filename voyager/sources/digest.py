"""Stage 11.1 (F1-F3, F7): an investigation's sanitised digest, so what it found can be read back and the
parsers and rules improved from it.

Made from the investigation's entity-mapper case (`entities/`: case.json, mapper.db, the anomalies analysis).
Sources are named by their index and sourcetype pseudonyms (the shapes issues' own), the mapped values are
`SEED_N` and the other extracted entities `{TYPE}_N`, written where they stood in the masked sample events. Times
are offsets from the investigation's first event. Every line is leak-checked; a line still holding a value or a
name is withheld and counted. Nothing is capped: distinct templates are the only grouping (N)."""
import functools
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from voyager import families
from voyager.analyzers.anomalies import encoded
from voyager.sources import delivery, digest_inputs, unread
from voyager.sources.command_summary import _command_evidence_lines
from voyager.sources.anonymise import ValueSet, _checked_names, _found, key_ok
from voyager.sources.shape import KEEP_CLOSE, KEEP_OPEN, keywords, normalize, pieces, segments, token

VERSION = 40                                      # live unread counts alongside saved coverage

# Fixed OS, protocol and report-template words that must never be replaced as a host/entity placeholder.
_TEMPLATE_WORDS = frozenset({
    "windows", "linux", "unix", "macos", "kerberos", "authentication", "authorization", "summary",
    "powershell", "suricata", "splunk", "ntlm", "ldap", "http", "https", "dns", "ssh", "smb", "rdp",
    "ftp", "smtp", "tls", "ssl", "auditd", "sysmon", "active", "directory", "domain", "controller",
    "localhost", "unknown", "triage", "compromise", "assessment", "workspace", "baseline", "scenario",
    "episode", "episodes", "credential", "credentials", "password", "passwords", "token", "tokens",
    "secret", "secrets", "alert", "alerts", "rule", "rules", "custom", "blast", "radius", "blind",
    "spots", "telemetry", "findings", "finding", "overview", "system", "network", "security",
})

# Publicly known IDS ruleset prefixes whose rule names carry no organisation-private information.
# ETPRO is generalized to ET so the commercial feed tier is not disclosed; any non-public rule is withheld.
_PUBLIC_IDS_PREFIX_RE = re.compile(
    r"^(?:ETPRO|ET|GPL|SURICATA|SNORT|SERVER-[A-Z]+|EXPLOIT-[A-Z]+|MALWARE-[A-Z]+|INDICATOR-[A-Z]+|"
    r"OS-[A-Z]+|BROWSER-[A-Z]+|FILE-[A-Z]+|PROTOCOL-[A-Z]+|POLICY-[A-Z]+|PUA-[A-Z]+|APP-DETECT|"
    r"ATTACK-RESPONSES|BAD-TRAFFIC|BOTCC|CIARMY|COMPROMISED|DROP|DSHIELD|TOR|SCAN|SHELLCODE|"
    r"TROJAN|USER_AGENTS|WORM|WEB-[A-Z]+|CVE-\d{4}-\d+)\b",
    re.I,
)
_ETPRO_RE = re.compile(r"(?i)\bETPRO\b")
_IDS_ANSWER_RE = re.compile(r"^(\s*-\s+\*\*IDS alerts\*\*:\s*)(.+?)(\s*\([^)]*\)\.)\s*$")
_IDS_ITEM_RE = re.compile(r"^(.*?):\s*([\d,]+)\s+alerts?$", re.I)
_CRED_OF_RE = re.compile(
    r"\b(?:password|[A-Za-z0-9_.-]*(?:pass|pwd|secret|token|key)[A-Za-z0-9_.-]*)\s+of\s+([A-Za-z0-9_.@$\\-]{2,64})(?=$|[\s,;.)])",
    re.I,
)
_CRED_OF_STOP = frozenset({
    "not", "named", "the", "a", "an", "this", "that", "one", "all", "any", "each", "some",
    "user", "users", "account", "accounts", "host", "hosts", "server", "client", "key", "keys",
    "clear", "plain", "text", "value", "values",
})


def _sanitize_ids_signature(sig: str) -> str:
    """Keep publicly known ruleset names (generalising ETPRO -> ET); withhold custom/private rule names."""
    s = str(sig or "").strip()
    if not s:
        return "a custom rule"
    if _PUBLIC_IDS_PREFIX_RE.match(s):
        return _ETPRO_RE.sub("ET", s)
    return "a custom rule"


def _sanitize_ids_answer_line(line: str) -> str:
    """Sanitise `- **IDS alerts**: sig1: N alerts; sig2: M alerts (E#).` and merge withheld custom rules."""
    m = _IDS_ANSWER_RE.match(line)
    if not m:
        return line
    prefix, body, suffix = m.group(1), m.group(2), m.group(3)
    merged = {}
    custom_rules = 0
    for chunk in body.split("; "):
        im = _IDS_ITEM_RE.match(chunk.strip())
        if not im:
            clean = _sanitize_ids_signature(chunk.strip())
            merged[clean] = merged.get(clean, 0) + 1
            if clean == "a custom rule":
                custom_rules += 1
            continue
        raw_sig, cnt = im.group(1).strip(), int(im.group(2).replace(",", ""))
        clean = _sanitize_ids_signature(raw_sig)
        if clean == "a custom rule":
            custom_rules += 1
        merged[clean] = merged.get(clean, 0) + cnt
    parts = []
    for sig, cnt in sorted(merged.items(), key=lambda kv: (-kv[1], kv[0])):
        lbl = f"a custom rule ({custom_rules} custom rules)" if (sig == "a custom rule" and custom_rules > 1) else sig
        parts.append(f"{lbl}: {cnt:,} alert{'s' if cnt != 1 else ''}")
    return f"{prefix}{'; '.join(parts)}{suffix}"


def _rules_version() -> str:
    from voyager.analyzers.anomalies import rules
    spec = [(r.id, r.criterion, r.rx.pattern if r.rx is not None else "") for r in (*rules.RULES, rules.IDS_RULE)]
    return hashlib.sha256(json.dumps([encoded.MATCH_VERSION, spec]).encode("utf-8")).hexdigest()[:8]


def versions() -> dict:
    """F5: what a digest was made with; a release that changes any of it digests every investigation again."""
    from voyager.analyzers import incident

    return {"digest": VERSION, "report": incident.REPORT_VERSION, "families": families.versions(), "rules": _rules_version()}


def stored_report(ed):
    """Local-only observation: a workspace generation and the standalone report's own bounded stamp."""
    from voyager.analyzers.incident import workspace

    return {"generation": workspace.report_generation(ed), "file": workspace.report_file_stamp(ed),
            "unread": unread.line(ed)}


_LOCAL_REFRESH = "Local refresh: generation agreement, collection revision and ranges unknown."
_PROVENANCE = (
    re.compile(r"Digest builder: app commit (?:unknown|[0-9a-f]{7,64}); report version [1-9][0-9]{0,8}\."),
    re.compile(r"Standalone report HTML: version (?:[1-9][0-9]{0,8}; complete (?:yes|no)|unknown; complete no)\."),
    re.compile(re.escape(_LOCAL_REFRESH)),
)


def issue_provenance(body):
    """Only the fixed provenance fields in the digest header may bypass section selection."""
    lines = body.partition("\n### ")[0].splitlines()[2:]
    return [line for field in _PROVENANCE
            if (line := next((line for line in lines if field.fullmatch(line)), None)) is not None]


def _provenance(report, report_version):
    from voyager import updater

    sha = updater.running_version().get("sha") or ""
    commit = sha if re.fullmatch(r"[0-9a-f]{7,64}", sha) else "unknown"
    version, complete, _ = report["file"]
    # The saved metadata identifies the report generation, not the collection revision and exact ranges used to render it.
    return [f"Digest builder: app commit {commit}; report version {report_version}.",
            f"Standalone report HTML: version {version if version is not None else 'unknown'}; "
            f"complete {'yes' if complete else 'no'}.",
            _LOCAL_REFRESH]


def withhold(lines: list, values, names: set, own=()) -> list:
    """F2: each line still holding a value or a name becomes "(withheld)"; a closing line says how many, where.
    `own`: texts of this program (rule titles and criteria), left out of the check: a sourcetype named like a
    word of them is no reason to hide them. In the incident report the report's own words are prose, as `_known`
    keeps them: field digest v12 withheld its Commands and Credentials lines for one of them."""
    nms = _checked_names(names)
    own = sorted({t for t in own if t}, key=len, reverse=True)
    words = _report_words()
    out, where, part = [], Counter(), "header"
    for line in lines:
        if line.startswith("### "):
            part = line[4:].strip().lower()
        checked = line
        for t in own:
            checked = checked.replace(t, " ")
        words_arg = words if part == "incident report" else frozenset()
        try:
            unsafe = any(text.strip() and _found(text, values, nms, words_arg)
                         for text in encoded.views(checked.strip("` \t"), strict=True))
        except encoded.DecodeLimit:
            unsafe = True
        if unsafe:
            where[part] += 1
            line = "(withheld)"
        out.append(line)
    if where:
        n = sum(where.values())
        out += ["", f"{n} line{'s' if n != 1 else ''} withheld ("
                + ", ".join(f"{k} {v}" if v > 1 else k for k, v in sorted(where.items()))
                + "): the leak check found a value or name, or could not inspect all encoded text."]
    return out


def _offset(t, base) -> str:
    if t is None or base is None:
        return "?"
    s = max(0, int(t - base))
    return f"+{s // 3600}h{s % 3600 // 60:02d}m"


class _Masker:
    """Sample events as templates: the case's values as placeholders where they stood, the rest masked as in the
    shape reports (K3), keys shown only when they are generic field words (K2)."""

    def __init__(self, seed_of: dict, banned, names: set, seed_bare: dict = None):
        self.seed_of = seed_of                    # lowercased value or variant -> SEED_N
        self.seed_bare = seed_bare or {}          # unambiguous bare account name -> SEED_N
        self.ent = {}                             # "typ:low" -> TYPE_N, numbered as first shown
        self.n = Counter()
        self.banned = banned
        self.name_segs = frozenset(seg for nm in names for seg in segments(nm) if len(seg) >= 3
                                   and seg not in keywords())

    def placeholder(self, typ, low):
        if low in self.seed_of:
            return self.seed_of[low]
        if typ in ("account", "email"):
            bare = str(low or "").rsplit("\\", 1)[-1].split("@", 1)[0]
            if bare and bare in self.seed_bare:
                return self.seed_bare[bare]
        k = f"{typ}:{low}"
        if k not in self.ent:
            self.n[typ] += 1
            self.ent[k] = f"{typ.upper()}_{self.n[typ]}"
        return self.ent[k]

    def _shown(self, kind, x):
        if kind == "k":
            return ["k", x if key_ok(x, self.banned, set(), self.name_segs) else "<key>"]
        if kind == "w" and (x.lower() in self.banned or any(s in self.name_segs for s in segments(x))):
            return ["t", token(x)]
        return [kind, x]

    def values(self, text: str, hosts=(), known=None, firm=None) -> str:
        """text with the mapped values, the entity map's `known` values ({low: type}), the given hosts and the
        extracted entities as their typed placeholders, where they stand alone; nothing else masked (the incident
        report's own wording). A map value or host that is a segment of a Windows path (`C:\\Windows\\System32`)
        stays: a path segment is not a host (field digest, 2026-12-10); a UNC host (`\\\\host`) is still replaced."""
        from voyager import pivot_graph as pg
        low_text = text.lower()
        repl = {low: ph for low, ph in self.seed_of.items()
                if low and len(low) >= 3 and not low.isdigit() and low in low_text}
        soft = set()
        for low, typ in (firm or {}).items():
            min_len = 2 if typ == "account" else 3
            if len(low) >= min_len and not low.isdigit() and low in low_text and low not in repl:
                repl[low] = self.placeholder(typ, low)
        for low, typ in (known or {}).items():
            min_len = 2 if typ == "account" else 3
            if len(low) >= min_len and not low.isdigit() and low in low_text and low not in repl:
                repl[low] = self.placeholder(typ, low)
                soft.add(low)
        words = _report_words() | _TEMPLATE_WORDS  # "user:password" & template headings ("Windows") stay prose
        for h in hosts:
            hl = str(h or "").strip().lower()
            if (len(hl) >= 3 and not hl.isdigit() and any(c.isalpha() for c in hl)
                    and hl not in words and hl in low_text and hl not in repl):
                repl[hl] = self.placeholder("host", hl)
                soft.add(hl)
        for typ, val in sorted(pg.extract(pg.redact(text))):
            vl = val.lower()
            if len(vl) >= 3 and not vl.isdigit() and vl not in repl and vl not in words:
                repl[vl] = self.placeholder(typ, vl)
                soft.discard(vl)
        if not repl:
            return text
        rx = re.compile("(?<![A-Za-z0-9])(?:" + "|".join(re.escape(v) for v in sorted(repl, key=lambda v: (-len(v), v)))
                        + ")(?![A-Za-z0-9])", re.I)

        def sub(m):
            low, i = m.group(0).lower(), m.start()
            if low in soft and i >= 1 and text[i - 1] == "\\" and (i < 2 or text[i - 2] != "\\"):
                return m.group(0)
            return "{" + repl[low] + "}"
        return rx.sub(sub, text)

    def template(self, raw: str):
        """(masked text, family name or "none", the canonical fields it filled as `name=shape`)."""
        from voyager import pivot_graph as pg
        repl = {}
        lower = raw.lower()
        for low, ph in self.seed_of.items():
            if low and low in lower:
                repl[low] = ph
        for typ, val in sorted(pg.extract(pg.redact(raw))):
            low = val.lower()
            repl.setdefault(low, self.placeholder(typ, low))
        keep, sub = [], raw.replace(KEEP_OPEN, " ").replace(KEEP_CLOSE, " ")
        if repl:
            # Release 10.2: only where the value stands alone, not inside a longer word or an encoded payload (a
            # short value was replaced 1,842 times in one event and near-identical events no longer grouped)
            rx = re.compile("(?<![A-Za-z0-9])(?:" + "|".join(re.escape(v) for v in sorted(repl, key=lambda v: (-len(v), v)))
                            + ")(?![A-Za-z0-9])", re.I)

            def mark(m):
                keep.append("{" + repl[m.group(0).lower()] + "}")
                return f"{KEEP_OPEN}{len(keep) - 1}{KEEP_CLOSE}"
            sub = rx.sub(mark, sub)
        out = [self._shown(k, x) for k, x in pieces(sub, keep=keep)]
        text = "".join(x for _, x in normalize(out)).strip().replace("~~~", "~ ~ ~")
        fam, got = families.read({"_raw": raw})
        filled = []
        for name, v in sorted((got or {}).items()) if isinstance(got, dict) else ():
            if v in (None, "", [], {}):
                continue
            s = str(v)
            filled.append(f"{name}={'{' + repl[s.lower()] + '}' if s.lower() in repl else token(s)}")
        return text, fam.name if fam is not None else "none", " ".join(filled) or "-"


def build(ed, pseudonym, inv_ps: str, report=None):
    """The digest of the case in `ed` (an investigation's entities folder) as markdown, or None when it has no
    entity map. `pseudonym(kind, name)`: the source store's (`ix-`, `st-`)."""
    from voyager import mapper_store as ms
    from voyager import pivot_graph as pg
    ed = Path(ed)
    probe = ms.connect(ed) if (ed / "case.json").is_file() else None
    if probe is None:
        return None
    probe.close()
    seeds = [s for s in pg.case_load(ed).get("seeds", []) if isinstance(s, dict) and s.get("value")]
    rd = ms.Reader(ed)
    con = rd.con
    values = ValueSet()
    try:
        seed_of, seed_key, bare_cands = {}, {}, defaultdict(set)
        for i, sd in enumerate(seeds, 1):
            ph = f"SEED_{i}"
            ek = pg.ent_key_for_seed(sd["value"])
            seed_key[ek] = ph
            s_typ = ek.split(":", 1)[0]
            for _, var in pg.variants(sd["value"]):
                vl = var.lower()
                seed_of.setdefault(vl, ph)
                values.add(var)
                if s_typ not in ("ip", "url", "domain") and sd.get("kind") != "credential":
                    b = vl.rsplit("\\", 1)[-1].split("@", 1)[0]
                    if len(b) >= 2 and not b.isdigit():
                        bare_cands[b].add(ph)
        seed_bare = {b: next(iter(phs)) for b, phs in bare_cands.items() if len(phs) == 1}
        delivery.stage('values')
        for (v,) in con.execute("SELECT DISTINCT val FROM ent"):
            values.add(v)
        names, hosts = set(), set()
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "anom_hit" in have:
            hosts = {h for (h,) in con.execute("SELECT DISTINCT host FROM anom_hit") if h}

        delivery.stage('sources')
        # sources: the pulls by their node.json's index and sourcetype, stage-1 counts per seed
        src_runs, stage1, pulled, seed_srcs, seed_pulled = defaultdict(list), Counter(), Counter(), {}, Counter()
        for i, sd in enumerate(seeds, 1):
            try:
                s1 = pg.seed_stage1(ed, sd)
            except Exception:                            # noqa: BLE001 - a seed whose stage 1 never ran
                s1 = {}
            seed_srcs[i] = set(s1)
            for k, d in s1.items():
                stage1[k] += d["count"]
            for meta, tag in pg.seed_raw(ed, sd):
                m = json.loads(Path(meta).read_text(encoding="utf-8"))
                k = (m.get("index", ""), m.get("sourcetype", ""))
                run = ms.run_of(ed, Path(meta).parent)
                if run not in src_runs[k]:
                    src_runs[k].append(run)
                p = (con.execute('SELECT nev FROM pt WHERE run=? AND tag=?',
                                 (run, '' if tag is None else tag)).fetchone() if 'pt' in have else None)
                if p:
                    pulled[k] += p[0]
                    seed_pulled[i] += p[0]
                seed_srcs[i].add(k)
        # every run the store holds names its source too (the incident report labels a run "index · sourcetype"
        # from its node.json or its folder name, also for a pull no seed lists any more)
        run_srcs = set()
        for tb in ("pt", "dir_stats", "kind"):
            if tb in have:
                for (r,) in con.execute(f"SELECT DISTINCT run FROM {tb}"):
                    k = _run_source(ed, r)
                    if k:
                        run_srcs.add(k)
        if "anom_run" in have:                         # a pull's events by their own index and sourcetype
            run_srcs.update((str(i or ""), str(t or "")) for i, t in con.execute("SELECT DISTINCT idx, st FROM anom_run")
                            if i or t)
        for idx, st in set(stage1) | set(src_runs) | run_srcs:
            names.update(x for x in (idx, st) if x)
        names |= hosts
        masker = _Masker(seed_of, _Banned(values, names), names, seed_bare=seed_bare)

        delivery.stage('saved-report')
        v = versions()
        parts, reason = digest_inputs.published_parts(ed, PARTS, v)
        try:
            res = digest_inputs.detections(ed, parts, lambda saved: case_base(con, saved))
        except Exception:                                # noqa: BLE001 - the digest goes on without detections
            res = None
        base = case_base(con, res)

        @functools.cache
        def src_name(k):
            return f"{pseudonym('sourcetype', k[1])} | {pseudonym('index', k[0])}"

        out = [f"<!-- splunktego:{inv_ps} -->", f"## Investigation {inv_ps}", "",
               f"Digest {v['digest']} · families " + ", ".join(f"{n} {x}" for n, x in sorted(v["families"].items()))
               + f" · rules {v['rules']}. Times are offsets from the investigation's first event; sources are their "
               "sourcetype and index pseudonyms; values are placeholders, the same one wherever a value appears."]
        provenance_at = len(out)
        out += ["", "### Mapped values", "", "| Value | Type | Sources | Events pulled |", "| --- | --- | --- | --- |"]
        for i, sd in enumerate(seeds, 1):
            typ = pg.ent_key_for_seed(sd["value"]).split(":", 1)[0]
            if sd.get("kind") == "credential":            # Y4: a password searched again: its shape, no value
                from voyager.analyzers.incident import creds
                typ = f"credential ({creds.shape(sd['value'])})"
            out.append(f"| SEED_{i} | {typ} | {len(seed_srcs[i])} | {seed_pulled[i]} |")

        delivery.stage('pairs')
        pairs = Counter()
        for a, b, n in digest_inputs.pairs(con, seed_key):
            if a in seed_key and b in seed_key:
                pairs[tuple(sorted((seed_key[a], seed_key[b]), key=lambda s: int(s[5:])))] += n
        if pairs:
            out += ["", "### Values seen together", "", "One event holding both.", "", "| Pair | Events |",
                    "| --- | --- |"]
            out += [f"| {a} <-> {b} | {n} |" for (a, b), n in sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))]

        # per source: entity types, family read share and templates of the kept sample events
        delivery.stage('samples')
        rows, samples = [], []
        for k in sorted(set(stage1) | set(src_runs), key=lambda k: (-pulled[k], -stage1[k], src_name(k))):
            runs = src_runs.get(k, [])
            q = ",".join("?" * len(runs))
            ents = (con.execute(f"SELECT typ, count(DISTINCT low), sum(n) FROM ent WHERE run IN ({q}) GROUP BY typ "
                                "ORDER BY typ", runs).fetchall() if runs else [])
            tmpl, fams, n_ev = Counter(), Counter(), 0
            if runs:
                for (raw,) in con.execute(f"SELECT raw FROM sample_ev WHERE id IN (SELECT ev FROM ent_sample WHERE "
                                          f"run IN ({q})) ORDER BY t, id", runs):
                    t = masker.template(raw)
                    tmpl[t] += 1
                    fams[t[1]] += 1
                    n_ev += 1
            share = ", ".join(f"{f} {n}/{n_ev}" for f, n in sorted(fams.items(), key=lambda kv: (-kv[1], kv[0])))
            rows.append(f"| {src_name(k)} | {stage1[k]} | {pulled[k]} | {share or '-'} | "
                        + (", ".join(f"{t} {d} ({n} events)" for t, d, n in ents) or "-") + " |")
            if tmpl:
                samples += ["", f"#### {src_name(k).replace(' | ', ' (')})", "", "~~~", "events\tfamily\tfields\ttemplate"]
                samples += [(n, t) for t, n in sorted(tmpl.items(), key=lambda kv: (-kv[1], kv[0]))]
                samples.append("~~~")
        out += ["", "### Sources", "", "Family read: the family parser that read each kept sample event (none: no "
                "family read it).", "",
                "| Source | Index | Stage-1 events | Pulled | Family read (samples) | Entities by type (distinct, events) |",
                "| --- | --- | --- | --- | --- | --- |", *rows]

        if res and res.get("findings"):
            out += ["", "### Detections", ""]
            delivery.stage('templates')
            templates = digest_inputs.templates(con, res, masker)
            for f in res["findings"]:
                k = (f.get("idx", ""), f.get("st", ""))
                f_title = f["title"]
                if f.get("rule") == "ids.alert" or f.get("cat") == "ids":
                    # Preserve generic title prefix ("IDS alert: ...") while withholding custom rule names
                    if ":" in f_title:
                        head_t, _, sig_t = f_title.partition(":")
                        f_title = f"{head_t}: {_sanitize_ids_signature(sig_t)}"
                    else:
                        f_title = _ETPRO_RE.sub("ET", f_title)
                out += [f"#### {f.get('id', '')} · {f['sev']} · {f.get('rule', f['cat'])} · {f_title}", "",
                        f"Category {f['cat']}. Criterion: {f['criterion']}.",
                        f"Source {src_name(k).replace(' | ', ' (')}); {f['count']} "
                        f"{'bytes' if f['cat'] == 'volume' else 'event(s)'}, "
                        f"{_offset(f.get('t0'), base)} to {_offset(f.get('t1'), base)}."]
                held = Counter(templates(f.get('hits')))
                if held:
                    out += ["", "~~~", "events\tfamily\tfields\ttemplate"]
                    out += [(n, t) for t, n in sorted(held.items(), key=lambda kv: (-kv[1], kv[0]))]
                    out.append("~~~")
                out.append("")
        if (res and res.get("findings")) or (parts and parts['base'] == base):
            delivery.fallback('base' if parts and parts['base'] != base else reason)
            fail_cls = []
            report_lines = _incident(ed, res, masker, src_name, base, con, parts=parts,
                                     sources=set(stage1) | set(src_runs) | run_srcs, failure_out=fail_cls)
            if report_lines is None:
                # Only a successfully rendered report gets the section consumed by report_markdown().
                msg = (f"(report not produced: {fail_cls[0]})" if fail_cls
                       else "(the report could not be written for this investigation)")
                out += ["", "### Report status", "", msg]
            else:
                out += report_lines
        if samples:
            out += ["", "### Samples", "", "The kept sample events of each source as templates: values masked, the "
                    "mapped values and extracted entities as their placeholders, with the family that read each and "
                    "the canonical fields it filled. Identical templates are counted together."] + samples
        out = _share_templates(out)
        own = [x for f in (res or {}).get("findings") or [] for x in (f.get("title"), f.get("criterion"))]
        delivery.stage('leak-check')
        out = withhold(out, values, names, own)
        # Only fixed prose, checked numbers/booleans and a validated app commit bypass the case-value filter.
        report = report if report is not None else stored_report(ed)
        line = report.get("unread", unread.UNKNOWN)
        if not isinstance(line, str) or not unread.LINE.fullmatch(line):
            line = unread.UNKNOWN
        # Saved report parts can predate the latest successful re-read.
        if "##### Module Coverage" in out:
            out.insert(out.index("##### Module Coverage") + 2, line)
        else:
            out[provenance_at:provenance_at] = ["", "### Module Coverage", "", line]
        out[provenance_at:provenance_at] = ["", *_provenance(report, v["report"])]
        return "\n".join(out).rstrip("\n") + "\n"
    finally:
        values.close()
        rd.close()


_WHEN = re.compile(r"\b(\d{4}-\d\d-\d\d \d\d:\d\d(?::\d\d)?)(?: UTC\b)?")
_TOKEN = re.compile(r"[^\s`'\"(),;<>{}\[\]|*]+")


@functools.lru_cache(maxsize=1)
def _report_words():
    """The words the incident report writes itself (the string literals of the modules that write its text: the
    report, the rules' criteria, the detections' details): its prose stays prose when an entity is named like one of
    them (field digest v6: "which {ACCOUNT_98} have used them" for "may", "the source {ACCOUNT_89} fewer").
    Read through the syntax tree: an f-string's literal parts are string constants on every Python version, while
    the tokenizer splits f-strings into other tokens from 3.12 on and missed "may" there."""
    import ast
    from voyager.analyzers import incident
    from voyager.analyzers.incident import kerberos, workspace
    from voyager.analyzers.anomalies import detect, rules
    words = set(_TEMPLATE_WORDS)
    paths = [mod.__file__ for mod in (incident, rules, detect, kerberos)]
    paths += sorted(str(p) for p in Path(workspace.__file__).parent.glob("*.py"))     # every module of the package
    for path in paths:
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        # a docstring is not text the report writes: its examples ("password of jdoe") would keep a value as prose
        docs = {id(n.body[0].value) for n in ast.walk(tree)
                if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and ast.get_docstring(n, clean=False) is not None}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
                words.update(w.lower() for w in re.findall(r"[A-Za-z]{3,}", node.value))
    return frozenset(words)


def _known(con, lines):
    """{lowercased value: entity type} of the report's words that the entity map holds: a value is replaced by its
    typed placeholder because the map read it from a key field, not because it looks like an address (owner,
    2026-12-10). One pass over the map's distinct values, kept only where the report has them."""
    cand = set()
    for line in lines:
        for m in _TOKEN.finditer(line):
            w = m.group(0).strip(".:").lower()
            cand.add(w)
            cand.update(x for x in re.split(r"[=/?&:@]", w) if x)
    from voyager.sources.shape import STOPWORDS, keywords
    common = keywords() | STOPWORDS | _report_words()   # "and", "event", "may": words, not entities (field digest)
    cand = {w for w in cand if len(w) >= 3 and w not in common and re.search(r"[a-z0-9]", w)}
    known = {}
    if cand:
        for typ, low in con.execute("SELECT DISTINCT typ, low FROM ent"):
            if low in cand:
                known.setdefault(low, typ)
    return known


def _firm(creds, common):
    """L5: {low: "account"} for each account named with a credential, a value wherever it stands, its domain and
    name parts too; never a word of the report's prose (field digest, 2026-12-11: an account read as "the" replaced
    the word everywhere)."""
    firm = {}
    for r in creds:
        a = (r.get("account") or "").lower()
        if a and a not in common:
            firm[a] = "account"
            firm.update({p: "account" for p in re.split(r"[\\/@:]", a) if len(p) >= 2 and p not in common})
    return firm


def _workspace_triage(ed, res, model, secrets, snap=None, base=None, seed_keys=None, *, allow_snapshot=True):
    """Build a compact, strictly sanitized Workspace Triage & Compromise Assessment section for LLM
    evaluation and self-improvement: exposure vs. compromise counts, password quality distribution,
    time-consistent compromise chains, blast radius, and verification blind spots.
    Returns (lines, extra_hosts, extra_accounts, extra_ents)."""
    from voyager.analyzers.incident import gaps as _gaps, workspace as ws_mod
    if snap is None:
        if not allow_snapshot:
            return [], set(), set(), {}
        try:
            snap = ws_mod.snapshot(res, model, ed=ed)
        except Exception:                                    # noqa: BLE001 - digest proceeds without workspace triage
            return [], set(), set(), {}
    assess = snap.get("assessment") or {}
    summary = assess.get("summary") or {}
    creds_assess = assess.get("credentials") or []
    chains = assess.get("chains") or {}
    blast = assess.get("blast_radius") or []
    blind = assess.get("blind_spots") or []
    ka_chk = (snap.get("kerberos_analysis") or {}).get("stats") or {}
    cov_map = snap.get("coverage") or {}
    has_cov_issue = any(
        isinstance(c, dict) and str(c.get("status") or "") in ("failed", "incomplete", "skipped")
        for c in cov_map.values()
    )
    has_cmd_ev = bool(((snap.get("command_evidence") or {}).get("groups")))
    if not creds_assess and not blast and not blind and not snap.get("gaps") and not chains.get("paths") and not ka_chk.get("total_auth_events") and not has_cov_issue and not has_cmd_ev:
        return [], set(), set(), {}

    ref_to_secret = {}
    val_to_secret = {}
    for r in (model.get("creds") or []):
        ph = secrets.setdefault(r["value"], f"SECRET_{len(secrets) + 1}")
        ref_to_secret[r["n"]] = ph
        if r.get("value"):
            val_to_secret[str(r["value"]).lower()] = ph

    def _scrub_secret(txt):
        s = str(txt or "").strip()
        if not s:
            return ""
        low = s.lower()
        if low in val_to_secret:
            return val_to_secret[low]
        for v_low, ph in sorted(val_to_secret.items(), key=lambda kv: -len(kv[0])):
            if len(v_low) >= 4 and v_low in low:
                s = re.sub(re.escape(v_low), ph, s, flags=re.I)
                low = s.lower()
        return s

    extra_hosts, extra_accounts, extra_ents = set(), set(), {}
    for p_acc in ((snap.get("logons") or {}).get("accounts") or ()):
        if p_acc.get("account"):
            extra_accounts.add(str(p_acc["account"]).strip().lower())
        for tgt_o in (p_acc.get("targets") or ()):
            for fld in ("label", "host", "target"):
                if tgt_o.get(fld):
                    extra_hosts.add(str(tgt_o[fld]).strip())

    def _track_ent(val, typ=""):
        v = _scrub_secret(val)
        if not v or v.lower() in ("not named", "unknown", "-") or v.startswith("SECRET_"):
            return v
        t = (typ or "").lower()
        if t == "host":
            extra_hosts.add(v)
        elif t == "account":
            extra_accounts.add(v.lower())
        elif t in ("ip", "domain", "url"):
            extra_ents.setdefault(v.lower(), t)
        return v

    lines = ["#### Workspace Triage & Compromise Assessment", ""]
    comp_n = int(summary.get("compromise_count") or 0)
    risk_n = int(summary.get("at_risk_count") or 0)
    leak_n = int(summary.get("log_leak_count") or 0)
    non_n = int(summary.get("non_secret_creds") or 0)
    lines.append(
        f"- **Exposure vs. Compromise**: {comp_n} likely compromise · {risk_n} at risk · "
        f"{leak_n} passive log leak(s) · {non_n} non-secret verification row(s)."
    )
    anchor_obj = chains.get("anchor")
    if isinstance(anchor_obj, dict):
        anchor = _track_ent(anchor_obj.get("label") or "", anchor_obj.get("typ") or "")
    else:
        anchor = _track_ent(anchor_obj or "", chains.get("anchor_type") or "")
    if anchor:
        cands = chains.get("candidates") or []
        lines.append(f"- **Main anchor**: {anchor} ({len(cands)} anchor candidate(s)).")
    qc = summary.get("quality_counts") or {}
    if any(qc.values()):
        lines.append(
            f"- **Clear password quality**: Strong {int(qc.get('strong') or 0)} · "
            f"Moderate {int(qc.get('moderate') or 0)} · Weak {int(qc.get('weak') or 0)} · "
            f"Word+Digits (verify) {int(qc.get('identifier_like') or 0)}."
        )

    # Keep front Credential Triage table strictly to passwords and private keys that matter
    # (tokens/JWTs/API keys get their own concise verdict summary below — never flood the front table).
    ep_info = model.get("episodes") or {}
    scen_eps = {e["n"] for e in ((ep_info.get("groups") or [[]])[0] if ep_info.get("groups") else ())}

    def _is_front_password(c):
        if c.get("tier") == "non_secret":
            return False
        ct = str(c.get("cred_type") or "")
        vd = str(c.get("verdict") or "")
        return (ct in ("Password", "Private Key") and vd in ("in clear", "private key"))

    cand_pw = [c for c in creds_assess if _is_front_password(c)]
    if scen_eps:
        pri_creds = [c for c in cand_pw if (set(c.get("episodes") or ()) & scen_eps)
                     or c.get("tier") in ("compromise", "at_risk")]
    else:
        pri_creds = [c for c in cand_pw if c.get("tier") in ("compromise", "at_risk")]
    pri_refs = {c.get("ref") for c in pri_creds}
    other_creds = [c for c in creds_assess if c.get("ref") not in pri_refs]
    passive_pw = sum(1 for c in other_creds if c.get("cred_type") == "Password" and c.get("verdict") == "in clear")
    passive_api = sum(1 for c in other_creds if c.get("cred_type") in ("API Key", "API Key ID"))
    passive_toks = sum(1 for c in other_creds if c.get("cred_type") in ("Token", "Session Token", "JWT", "UUID / ID") or c.get("verdict") == "token")
    passive_other = max(0, len(other_creds) - passive_pw - passive_api - passive_toks)
    if pri_creds:
        # Deduplicate rows sharing the same SECRET placeholder across multiple accounts into ONE row.
        tier_ord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
        grouped = {}
        order_keys = []
        for c in pri_creds:
            sec_ph = ref_to_secret.get(c.get("ref"), c.get("ref") or "-")
            acct = _track_ent(c.get("account") or "not named", "account") or "not named"
            for h in c.get("hosts") or []:
                extra_hosts.add(h)
            g = grouped.get(sec_ph)
            if g is None:
                order_keys.append(sec_ph)
                grouped[sec_ph] = {
                    "sec": sec_ph,
                    "cred_type": c.get("cred_type") or "Password",
                    "qual": c.get("quality_label") or "-",
                    "tier": c.get("tier") or "log_leak",
                    "tier_label": c.get("tier_label") or c.get("tier") or "-",
                    "chain_label": c.get("chain_label") or "-",
                    "accounts": [acct],
                }
            else:
                if acct not in g["accounts"]:
                    g["accounts"].append(acct)
                if tier_ord.get(c.get("tier"), 3) < tier_ord.get(g["tier"], 3):
                    g["tier"] = c.get("tier") or g["tier"]
                    g["tier_label"] = c.get("tier_label") or g["tier_label"]
                    g["chain_label"] = c.get("chain_label") or g["chain_label"]
        lines += ["", "##### Credential Triage & Password Quality", "",
                  "| Secret | Type | Quality | Tier | Chain | Account(s) |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for k in order_keys:
            g = grouped[k]
            accts_clean = [a for a in g["accounts"] if a != "not named"] or ["not named"]
            accts_s = ", ".join(accts_clean)
            lines.append(
                f"| {g['sec']} | {g['cred_type']} | {g['qual']} | {g['tier_label']} | {g['chain_label']} | {accts_s} |"
            )
    if other_creds:
        bits = []
        if passive_toks:
            bits.append(f"{passive_toks} token/JWT/session row(s) (token verdict, not expanded)")
        if passive_api:
            bits.append(f"{passive_api} API key(s)")
        if passive_pw:
            bits.append(f"{passive_pw} passive/outside-scenario password(s)")
        if passive_other:
            bits.append(f"{passive_other} hash/redacted/placeholder row(s)")
        lines.append("\n- **Tokens, keys & other credential rows**: " + " · ".join(bits) + ".")

    paths = chains.get("paths") or []
    if paths:
        claim_rows = []
        folded_hygiene = 0
        for p in paths:
            tgt = _track_ent(p.get("target") or "", p.get("target_kind") or p.get("target_type") or "")
            hops = p.get("hops") or []
            trail_parts = []
            for i, h in enumerate(hops):
                fr = _track_ent(h.get("from") or "", h.get("from_type") or "")
                to = _track_ent(h.get("to") or "", h.get("to_type") or "")
                if i == 0 and fr:
                    trail_parts.append(fr)
                if to:
                    trail_parts.append(to)
            raw_blocked = str(p.get("blocked_reason") or p.get("blocked") or "").strip()
            lk_raw = str(p.get("likelihood") or "").strip().lower()
            lk_lbl = str(p.get("likelihood_label") or p.get("label") or p.get("likelihood") or "-").strip()
            if lk_lbl.lower().startswith("out of time order"):
                lk_lbl = "Out of time order"
            elif lk_lbl.lower().startswith("unlinked to "):
                lk_lbl = "Unlinked"
            elif lk_lbl.lower().startswith("independent abuse"):
                lk_lbl = "Independent abuse"
            tier_val = str(p.get("tier") or "").strip().lower()
            tier_lbl = str(p.get("tier_label") or p.get("tier") or "-").strip()
            is_passive_hygiene = (
                (tier_val == "log_leak" or tier_lbl.lower().startswith("log leak"))
                and (lk_raw in ("unlinked", "weak") or lk_lbl.lower() in ("out of time order", "unlinked"))
            )
            if is_passive_hygiene:
                folded_hygiene += 1
                continue
            if trail_parts:
                trail = " -> ".join(trail_parts)
            elif raw_blocked:
                # Never repeat Likelihood text word for word in Trail
                m_par = re.match(r"^(?:Out of time order|Unlinked)\s*\((.+)\)$", raw_blocked, re.I)
                if m_par:
                    trail = m_par.group(1).strip()
                    trail = trail[0].upper() + trail[1:] if trail else "-"
                elif raw_blocked.lower() == lk_lbl.lower():
                    trail = "-"
                else:
                    trail = raw_blocked
            else:
                trail = "-"
            claim_rows.append(f"| {tgt or '-'} | {tier_lbl} | {lk_lbl} | {trail} |")
        if claim_rows or folded_hygiene:
            lines += ["", "##### Time-Consistent Compromise Chains", ""]
            if claim_rows:
                lines += ["| Target | Tier | Likelihood | Trail |",
                          "| --- | --- | --- | --- |"] + claim_rows
            if folded_hygiene:
                lines.append(
                    f"\n- **Folded passive hygiene rows**: {folded_hygiene} passive log-leak target(s) "
                    "ended before the key entity or were unlinked (not shown as compromise claims)."
                )

    chain_targets = {str(p.get("target") or "").strip().lower() for p in paths if p.get("target")}
    step_titles_low = {str(s["f"].get("title") or "").strip().lower() for s in (model.get("steps") or []) if s.get("f")}
    # Deduplicate Blast Radius by canonical asset (one row per asset, highest tier wins)
    br_tier_ord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
    merged_blast = {}
    merged_blast_order = []
    for b in blast:
        reasons = [r for r in (b.get("reasons") or ([b["reason"]] if b.get("reason") else [])) if r]
        if not reasons:
            continue
        if b.get("tier") == "compromise" and b.get("chain_likelihood") in ("weak", "unlinked") and not b.get("direct_abuse"):
            continue
        kind = str(b.get("kind") or "Asset")
        asset_s = str(b.get("asset") or "").strip()
        if not asset_s:
            continue
        canon_k = ("account" if "account" in kind.lower() else "host", asset_s.lower())
        post_use = _scrub_secret(b.get("post_use") or "")
        cur = merged_blast.get(canon_k)
        if cur is None:
            merged_blast_order.append(canon_k)
            merged_blast[canon_k] = {
                "kind": kind,
                "asset": asset_s,
                "tier": b.get("tier") or "at_risk",
                "tier_label": b.get("tier_label") or b.get("tier") or "At Risk",
                "reasons": list(dict.fromkeys(reasons)),
                "post_use": post_use,
            }
        else:
            if br_tier_ord.get(b.get("tier"), 3) < br_tier_ord.get(cur["tier"], 3):
                cur["tier"] = b.get("tier") or cur["tier"]
                cur["tier_label"] = b.get("tier_label") or cur["tier_label"]
                cur["kind"] = kind
            for r_it in reasons:
                if r_it not in cur["reasons"]:
                    cur["reasons"].append(r_it)
            if post_use and not cur["post_use"]:
                cur["post_use"] = post_use

    def _is_chain_restatement(canon_kind, reason_txt):
        low = str(reason_txt or "").strip().lower()
        if low.startswith("time-consistent chain from "):
            return True
        if canon_kind == "host":
            if re.match(r"^host\s+\S+\s+had\s+(?:active\s+|attack detection\s*\()", low):
                return True
            if low in step_titles_low or low in ("shell command", "command injection", "sql injection", "web shell"):
                return True
        return False

    verifiable_blast = []
    for ck in merged_blast_order:
        b = merged_blast[ck]
        canon_kind, asset_low = ck
        reasons = list(b["reasons"])
        if asset_low in chain_targets:
            reasons = [r for r in reasons if not _is_chain_restatement(canon_kind, r)]
        post_use = b["post_use"]
        if not reasons and not post_use:
            continue
        verifiable_blast.append((b, reasons, post_use))
    if verifiable_blast:
        lines += ["", "##### Blast Radius", ""]
        for b, reasons, post_use in verifiable_blast:
            kind = str(b["kind"])
            asset = _track_ent(b["asset"], "account" if "account" in kind.lower() else "host")
            reason_s = _scrub_secret("; ".join(reasons[:2]))
            tail = f" · post-exposure: {post_use}" if post_use else ""
            detail = f"{reason_s}{tail}" if reason_s else f"post-exposure: {post_use}"
            lines.append(f"- **{b['tier_label']}** · {kind} {asset}: {detail}")

    ka = snap.get("kerberos_analysis") or {}
    kst = ka.get("stats") or {}
    if kst.get("total_auth_events"):
        lines += ["", "##### Kerberos & Windows Authentication Summary", ""]
        lines.append(
            f"- **Telemetry**: {int(kst.get('total_auth_events') or 0):,} auth events · "
            f"TGT (4768): {int(kst.get('tgt_requests') or 0):,} · "
            f"TGS (4769): {int(kst.get('tgs_requests') or 0):,} · "
            f"Renewals (4770): {int(kst.get('ticket_renewals') or 0):,} · "
            f"Pre-Auth Fail (4771): {int(kst.get('preauth_failures') or 0):,} · "
            f"RC4: {int(kst.get('rc4_tickets') or 0):,} · AES: {int(kst.get('aes_tickets') or 0):,} · "
            f"Kerberos logons: {int(kst.get('kerb_logons') or 0):,} · "
            f"NTLM logons: {int(kst.get('ntlm_logons') or 0):,} · "
            f"Explicit 4648: {int(kst.get('explicit_4648') or 0):,} · "
            f"Elevated: {int(kst.get('elevated_logons') or 0):,} · "
            f"Distinct SPNs: {int(kst.get('distinct_spns') or 0):,} · "
            f"Explicit targets: {int(kst.get('distinct_explicit_targets') or 0):,}."
        )
        # Merge identical Kerberos findings on the same account(s) and attribute account, host, IP, and time offset
        key_set = {str(k).lower() for k in (seed_keys or (model.get("keys") or ()))}
        key_bare = {k.rsplit("\\", 1)[-1].split("@", 1)[0] for k in key_set}
        kf_merged = {}
        kf_order = []
        for kf in (ka.get("findings") or []):
            rule_k = str(kf.get("rule") or "")
            sev_k = str(kf.get("severity") or "medium").lower()
            title_k = str(kf.get("title") or "")
            accts_raw = [str(a).strip() for a in (kf.get("accounts") or ()) if str(a).strip()]
            accts_key = tuple(sorted(a.lower() for a in accts_raw))
            mk = (rule_k, sev_k, title_k.lower(), accts_key)
            rec = kf_merged.get(mk)
            if rec is None:
                kf_order.append(mk)
                rec = kf_merged[mk] = {
                    "rule": rule_k, "severity": sev_k, "title": title_k,
                    "count": 0, "accounts": [], "hosts": [], "src_ips": [],
                    "t0": None, "t1": None,
                }
            rec["count"] += int(kf.get("count") or 0)
            for a in accts_raw:
                if a.lower() not in {x.lower() for x in rec["accounts"]}:
                    rec["accounts"].append(a)
            for h in (kf.get("hosts") or ()):
                hs = str(h).strip()
                if hs and hs.lower() not in {x.lower() for x in rec["hosts"]}:
                    rec["hosts"].append(hs)
            for ip in (kf.get("src_ips") or ()):
                ips = str(ip).strip()
                if ips and ips not in rec["src_ips"]:
                    rec["src_ips"].append(ips)
            for t_val in (kf.get("t0"), kf.get("t1")):
                if t_val is not None:
                    rec["t0"] = t_val if rec["t0"] is None else min(rec["t0"], t_val)
                    rec["t1"] = t_val if rec["t1"] is None else max(rec["t1"], t_val)
        for mk in kf_order:
            rec = kf_merged[mk]
            acct_parts = []
            for a in rec["accounts"]:
                al = a.lower()
                a_bare = al.rsplit("\\", 1)[-1].split("@", 1)[0]
                is_key = al in key_set or a_bare in key_bare
                tracked = _track_ent(a, "account")
                acct_parts.append(f"{tracked} (key entity)" if is_key else tracked)
            host_parts = [_track_ent(h, "host") for h in rec["hosts"]]
            ip_parts = [_track_ent(ip, "ip") for ip in rec["src_ips"]]
            when_s = ""
            if rec["t0"] is not None:
                off0 = _offset(rec["t0"], base)
                off1 = _offset(rec["t1"], base) if rec["t1"] is not None else off0
                when_s = f", {off0}" if off0 == off1 else f", {off0} to {off1}"
            who_bits = []
            if acct_parts:
                who_bits.append(f"account{'s' if len(acct_parts) != 1 else ''} {', '.join(acct_parts)}")
            if host_parts:
                who_bits.append(f"on {', '.join(host_parts)}")
            if ip_parts:
                who_bits.append(f"from {', '.join(ip_parts)}")
            who_s = f" — {' '.join(who_bits)}" if who_bits else ""
            lines.append(
                f"- **Kerberos finding ({rec['severity'].upper()})** · "
                f"`{rec['rule']}` ({rec['count']:,} event(s){when_s}): {rec['title']}{who_s}."
            )
        for kbs in (ka.get("blind_spots") or []):
            lines.append(f"- **Kerberos visibility note**: {kbs}")

    cmd_ev = snap.get("command_evidence") or {}
    if cmd_ev.get("groups"):
        lines += _command_evidence_lines(cmd_ev)

    if cov_map:
        from voyager.analyzers.incident import coverage as _cov_mod
        lines += ["", "##### Module Coverage", ""]
        for mod_key in ("splunk_export", "logons", "kerberos", "http", "windows"):
            cov = cov_map.get(mod_key)
            if isinstance(cov, dict):
                lbl = _cov_mod.MODULE_LABELS.get(mod_key, mod_key)
                lines.append(f"- **{lbl}**: {_cov_mod.format_line(cov)}.")

    if blind:
        lines += ["", "##### Verification Blind Spots", ""]
        for bs in blind:
            lines.append(f"- {_scrub_secret(bs)}")

    # E(g): what is missing, by state and field category only (no names, sources or windows): parser priorities
    gap_n = _gaps.counts(snap.get("gaps") or ())
    if gap_n:
        lines += ["", "##### Missing Evidence", ""]
        lines += [f"- {g['n']:,} {g['field']}: {g['state']}" for g in gap_n]

    lines.append("")
    return lines, extra_hosts, extra_accounts, extra_ents


_JSON_KV_RE = re.compile(r'"[^"\n]{1,120}"\s*:\s*(?:"[^"\n]*"|\[[^\]\n]*\]|\{[^}\n]*\}|-?\d+(?:\.\d+)?|true|false|null)', re.I)
_MOST_COMMON_RE = re.compile(
    r'(most common\s+)"(.+?)"(?=(?:\s+and\s+\d+\s+other\s+pattern|\s+outside\s+the\s+URL|[;.,]|$))'
)


def _is_json_or_encoded_body(s):
    low = s.lower()
    if any(tok in low for tok in ("%0a", "%7b", "%7d", "%22")):
        return True
    if len(_JSON_KV_RE.findall(s)) >= 2:
        return True
    if re.search(r'(?i)(?:--data(?:-(?:raw|binary|urlencode|ascii))?|-d)\s*[\'"]?\s*(?:\{|%7b)', s):
        return True
    return False


def _mask_json_literals(s):
    # Mask every quoted JSON key/value pair regardless of case or length (e.g. ALL-CAPS short org/product tokens)
    s = re.sub(r'"[^"\n]{1,120}"\s*:\s*"[^"\n]*"', '"<key>": "<val>"', s)
    s = re.sub(r'"[^"\n]{1,120}"\s*:\s*\[[^\]\n]*\]', '"<key>": [<val>]', s)
    s = re.sub(r'"[^"\n]{1,120}"\s*:\s*(?:true|false|null|-?\d+(?:\.\d+)?)', '"<key>": <val>', s, flags=re.I)
    return s


def _mask_cmd_payloads(line, masker=None):
    """Never leak raw JSON/percent-encoded command bodies, JSON key names, or short ALL-CAPS JSON values
    inside Answers > Commands or anywhere else in the incident digest."""
    if not any(tok in line for tok in ("**Commands**:", 'most common "', "%0a", "%0A", "%22", "%7b", "%7B",
                                       "--data", " -d ", '":')):
        return line
    out_line = line
    if 'most common "' in out_line:
        def _sub_most_common(m):
            prefix, raw_cmd = m.group(1), m.group(2)
            if _is_json_or_encoded_body(raw_cmd) or _is_json_or_encoded_body(unquote_plus(raw_cmd)):
                return f'{prefix}"command body withheld"'
            dec_cmd = unquote_plus(raw_cmd)
            dec_cmd = re.sub(r'(?i)(--data(?:-(?:raw|binary|urlencode|ascii))?|-d)\s+(?:"[^"]*"|\'[^\']*\'|\S+)',
                             r'\1 <masked-body>', dec_cmd)
            dec_cmd = _mask_json_literals(dec_cmd)
            dec_cmd = re.sub(r'\{[^{}]{8,}\}', '{<masked-json>}', dec_cmd)
            masked_cmd = masker.template(dec_cmd)[0] if masker is not None else dec_cmd
            return f'{prefix}"{masked_cmd}"'
        out_line = _MOST_COMMON_RE.sub(_sub_most_common, out_line)
    # Catch any remaining percent-encoded or JSON bodies outside `most common "..."`
    if any(tok in out_line.lower() for tok in ("%0a", "%7b", "%22")) or '":' in out_line:
        out_line = re.sub(r'(?i)(--data(?:-(?:raw|binary|urlencode|ascii))?|-d)\s+(?:"[^"]*"|\'[^\']*\'|\S+)',
                          r'\1 <masked-body>', out_line)
        out_line = _mask_json_literals(out_line)
        out_line = re.sub(r'(?:%7[bB]|\{)(?:[^\s`]{12,})(?:%7[dD]|\})', '{<masked-json>}', out_line)
        out_line = re.sub(r'\S*%0[aA]\S*', '<masked-multiline-payload>', out_line)
    # Collapse consecutive repeated <masked-multiline-payload> tokens into a single counted token
    if "<masked-multiline-payload>" in out_line:
        out_line = re.sub(
            r'<masked-multiline-payload>(?:[\s,;]+<masked-multiline-payload>)+',
            lambda m: f"<masked-multiline-payload> (x{m.group(0).count('<masked-multiline-payload>')})",
            out_line,
        )
    return out_line


def _run_source(ed, run):
    """(index, sourcetype) of a pull folder, read as the incident report labels it."""
    run = str(run or "")
    if not run:
        return None
    try:
        nd = json.loads((Path(ed) / run / "node.json").read_text(encoding="utf-8"))
        k = (str(nd.get("index") or "").strip(), str(nd.get("sourcetype") or "").strip())
        if k[0] or k[1]:
            return k
    except (OSError, ValueError):
        pass
    leaf = run.rsplit("/", 1)[-1]
    if "__" in leaf:
        a, _, b = leaf.partition("__")
        return (a, b)
    return None


_BEH_KEYS = {"accounts": "account", "accts_disp": "account", "hosts": "host", "hosts_disp": "host"}


def _behaviour_entities(*trees):
    """(type, value) of every account and host the behaviour verdict holds: its chains' named lists and its
    observations' subjects and targets, wherever they sit in it."""
    out, stack, seen = set(), [t for t in trees if t], set()
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, dict):
            for k, v in node.items():
                if k in _BEH_KEYS and isinstance(v, (list, tuple, set)):
                    out.update((_BEH_KEYS[k], str(x).strip()) for x in v if isinstance(x, str) and x.strip())
                elif isinstance(v, (dict, list, tuple)):
                    stack.append(v)
            for tk, vk in (("subject_typ", "subject_val"), ("target_typ", "target_val")):
                t = str(node.get(tk) or "").lower()
                v = str(node.get(vk) or "").strip()
                if v and t in ("account", "user"):
                    out.add(("account", v))
                elif v and t in ("host", "domain", "site"):
                    out.add(("host", v))
        elif isinstance(node, (list, tuple)):
            stack.extend(x for x in node if isinstance(x, (dict, list, tuple)))
    return out


from voyager.sources.digest_inputs import (  # noqa: E402
    PARTS,
    case_base,
    incident_parts,
    keep_parts as keep_parts,
    parts_of as parts_of,
)


def _common():
    from voyager.sources.shape import STOPWORDS, keywords
    return keywords() | STOPWORDS | _report_words() | _TEMPLATE_WORDS  # a word, not a value (as _known)


FAILURE_FILE = "digest_report_failure.json"
_ERROR_CLASSES = frozenset({
    "OSError", "PermissionError", "FileNotFoundError", "TimeoutError", "ConnectionError",
    "MemoryError", "MemoryLimit", "CalledProcessError", "ValueError", "KeyError", "RuntimeError",
    "TypeError", "AttributeError", "IndexError", "ZeroDivisionError", "UnboundLocalError",
    "NameError", "ImportError", "AssertionError", "LookupError",
    "JSONDecodeError", "UnicodeDecodeError", "UnicodeEncodeError",
    "OperationalError", "DatabaseError", "IntegrityError", "ProgrammingError",
    "InterfaceError", "DataError", "StoreFailed", "SystemExit",
})


def _parse_ts(value):
    try:
        stamp = (datetime.fromtimestamp(value, timezone.utc) if type(value) in (int, float)
                 else datetime.fromisoformat(value))
        return stamp.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _is_report_step(step) -> bool:
    if not isinstance(step, dict):
        return False
    argv = step.get("argv") or []
    return ("voyager.analyzers.run" in argv and "incident" in argv) or step.get("name") == "Incident report"


def _safe_err_class(raw_cls, limit_phase=None, rc=None) -> str:
    if limit_phase or rc == 137:
        return "MemoryLimit"
    if isinstance(raw_cls, str):
        cls = raw_cls.split(":", 1)[0].strip()
        if cls in _ERROR_CLASSES:
            return cls
    return "error"


def _report_failure(ed: Path, base) -> str | None:
    """Allowlisted failure class if the investigation's last report attempt failed for the same base/revision,
    reading the same job records as status.py plus any recorded guarded digest-fallback failure."""
    from voyager import topup
    ed = Path(ed)
    case = ed.parent if ed.name == "entities" else ed
    cur_rev = topup.revision(ed)
    latest = None  # ((end_dt, id_str), outcome, err_cls)

    def consider(key, outcome, err_cls=None):
        nonlocal latest
        if latest is None or key > latest[0]:
            latest = (key, outcome, err_cls)

    jobs_dir = case / "jobs"
    if jobs_dir.is_dir():
        for path in jobs_dir.glob("*/job.json"):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            status = raw.get("status")
            if status in ("queued", "waiting", "running", "stopped"):
                continue
            end = _parse_ts(raw.get("ended"))
            if end is None:
                continue
            jid = path.parent.name
            key = (end, jid)
            meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
            steps = raw.get("steps") if isinstance(raw.get("steps"), list) else []
            if meta.get("topup"):
                trec = {}
                try:
                    tpath = topup.home(case, jid) / topup.RECORD
                    if tpath.is_file():
                        trec = json.loads(tpath.read_text(encoding="utf-8"))
                except (OSError, ValueError, TypeError):
                    trec = {}
                rr = trec.get("report_result") if isinstance(trec, dict) else None
                if rr == "published":
                    consider(key, "ok")
                elif rr == "failed":
                    err = _safe_err_class(trec.get("report_error") or raw.get("error_class"),
                                          trec.get("limit_phase") or raw.get("limit_phase"), raw.get("rc"))
                    consider(key, "failed", err)
                elif status in ("failed", "interrupted") and isinstance(trec, dict) and trec.get("phase") == "local report":
                    err = _safe_err_class(raw.get("error_class") or trec.get("reason"),
                                          raw.get("limit_phase") or trec.get("limit_phase"), raw.get("rc"))
                    consider(key, "failed", err)
                elif status == "done" and isinstance(trec, dict) and trec.get("outcome") in ("ok", "partial"):
                    consider(key, "data")
                continue

            has_report = bool(meta.get("report")) or any(_is_report_step(st) for st in steps)
            if has_report:
                if status == "done":
                    consider(key, "ok")
                elif status in ("failed", "interrupted"):
                    step_idx = raw.get("step")
                    failed_report = (len(steps) <= 1 or bool(meta.get("report"))
                                     or (isinstance(step_idx, int) and 0 <= step_idx < len(steps)
                                         and _is_report_step(steps[step_idx])))
                    if failed_report:
                        err = _safe_err_class(raw.get("error_class"), raw.get("limit_phase"), raw.get("rc"))
                        consider(key, "failed", err)
            elif status == "done" and raw.get("kind") in ("entities", "network", "rebuild"):
                consider(key, "data")

    fpath = ed / FAILURE_FILE
    if fpath.is_file():
        try:
            df = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            df = None
        if isinstance(df, dict) and df.get("base") == base and df.get("rev") == cur_rev:
            dend = _parse_ts(df.get("ended"))
            if dend is not None:
                err = _safe_err_class(df.get("error_class"), df.get("limit_phase"))
                consider((dend, "digest"), "failed", err)

    if latest is not None and latest[1] == "failed":
        return latest[2]
    return None


def _record_fallback_failure(ed: Path, base, error_class: str, mg: dict | None = None) -> None:
    from voyager import memguard, topup
    ed = Path(ed)
    mg = mg if isinstance(mg, dict) else {}
    rec = {
        "base": base,
        "rev": topup.revision(ed),
        "ended": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "error_class": _safe_err_class(error_class, mg.get("limit_phase")),
    }
    lp = mg.get("limit_phase")
    if isinstance(lp, str) and lp in memguard.ALLOWED_PHASES:
        rec["limit_phase"] = lp
    la = mg.get("limit_analyzer")
    if isinstance(la, str) and memguard.safe_analyzer(la):
        rec["limit_analyzer"] = la
    if type(mg.get("peak_rss_mb")) is int and mg["peak_rss_mb"] >= 0:
        rec["peak_rss_mb"] = mg["peak_rss_mb"]
    if type(mg.get("cpu_s")) in (int, float) and mg["cpu_s"] >= 0:
        rec["cpu_s"] = mg["cpu_s"]
    if isinstance(mg.get("phase_rss_mb"), dict):
        rec["phase_rss_mb"] = mg["phase_rss_mb"]
    if isinstance(mg.get("phase_cpu_s"), dict):
        rec["phase_cpu_s"] = mg["phase_cpu_s"]
    try:
        p = ed / FAILURE_FILE
        tmp = p.with_name(FAILURE_FILE + ".tmp")
        tmp.write_text(json.dumps(rec, sort_keys=True), encoding="utf-8")
        os.replace(tmp, p)
    except OSError:
        pass


def _analyze_parts(ed, res, base):
    from voyager import memguard
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace as ws_mod
    with memguard.scope("analyze", "incident"):
        res, model, _, _ = incident.prepare(ed, res)
    delivery.stage('snapshot')
    snap_err = ""
    try:
        with memguard.scope("snapshot", "incident"):
            snap = ws_mod.snapshot(res, model, ed=ed)
    except memguard.MemoryLimit:
        raise
    except Exception as exc:                         # noqa: BLE001 - report class + function only, never message/values
        snap = None
        snap_err = f"(summary paragraph unavailable: {type(exc).__name__} in snapshot)"
    with memguard.scope("snapshot", "incident"):
        return incident_parts(ed, res, model, snap, base, snap_err)


def _run_fallback_child(ed: Path, base) -> tuple[dict | None, str | None]:
    """Run fallback incident analysis in a memguard-protected child process so a ceiling breach never kills
    the app server process and is recorded cleanly."""
    ed = Path(ed)
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="sv-digest-") as tmp:
        td = Path(tmp)
        out_file = td / "parts.json"
        stage_file = td / "stage.json"
        err_file = td / "error.json"
        argv = [sys.executable, "-B", "-m", "voyager.sources.digest", "--fallback",
                str(ed), str(out_file), str(stage_file), str(err_file)]
        if base is not None:
            argv += ["--base", repr(float(base))]
        env = dict(os.environ, VOYAGER_STAGE_FILE=str(stage_file), PYTHONIOENCODING="utf-8")
        kw = {"cwd": str(root), "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
              "stderr": subprocess.DEVNULL, "env": env}
        if os.name == "nt":
            kw["creationflags"] = 0x08000000 | 0x00004000
        try:
            proc = subprocess.run(argv, check=False, **kw)
            rc = proc.returncode
        except OSError as exc:
            err_cls = _safe_err_class(type(exc).__name__)
            _record_fallback_failure(ed, base, err_cls)
            return None, err_cls
        mg = {}
        mg_path = stage_file.with_name("memguard.json")
        if mg_path.is_file():
            try:
                mg = json.loads(mg_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                mg = {}
        if rc == 0 and out_file.is_file():
            try:
                parts = json.loads(out_file.read_text(encoding="utf-8"))
                if isinstance(parts, dict):
                    return parts, None
            except (OSError, ValueError):
                pass
        raw_err = None
        if err_file.is_file():
            try:
                raw_err = json.loads(err_file.read_text(encoding="utf-8")).get("error_class")
            except (OSError, ValueError):
                raw_err = None
        err_cls = _safe_err_class(raw_err, mg.get("limit_phase"), rc)
        _record_fallback_failure(ed, base, err_cls, mg)
        return None, err_cls


def _incident(ed, res, masker, src_name, base, con, sources=(), parts=None, *, failure_out=None) -> list[str] | None:
    """Release 11.3 (owner: feed the generated report back, sanitised, to judge how it reads): the incident report
    as the app writes it, its sources as pseudonyms, the entity map's values, its hosts and anything else that
    looks like a value as the digest's typed placeholders, its times as offsets. Payloads stay as they read; the
    withhold check still runs over every line. None means no report was produced. The published report's own
    section inputs are read when they match; only without them is the case analysed again."""
    if parts is None or parts.get('base') != base:
        if ed is not None:
            prior = _report_failure(Path(ed), base)
            if prior is not None:
                if failure_out is not None:
                    failure_out.append(prior)
                return None
            delivery.stage('analysis')
            parts, err_cls = _run_fallback_child(Path(ed), base)
            if parts is None:
                if failure_out is not None and err_cls:
                    failure_out.append(err_cls)
                return None
        else:
            delivery.stage('analysis')
            try:
                parts = _analyze_parts(ed, res, base)
            except Exception as exc:                     # noqa: BLE001 - the digest goes on without the report
                if failure_out is not None:
                    failure_out.append(_safe_err_class(type(exc).__name__))
                return None
    from voyager.sources.shape import STOPWORDS
    delivery.stage('masking')
    common = _common()
    labels = {}
    for source, idx, st in parts["sources"]:
        labels[source] = src_name((idx, st)).replace(" | ", " (") + ")"
    for lab in parts["series"]:
        idx, _, st = lab.partition(" · ")
        labels.setdefault(lab, src_name((idx, st)).replace(" | ", " (") + ")")
    for idx, st in sources:                              # every pulled source, wherever a line names it by label
        if idx and st:
            labels.setdefault(f"{idx} · {st}", src_name((idx, st)).replace(" | ", " (") + ")")
    hosts, accounts, firm, extra = set(parts["hosts"]), set(parts["accounts"]), dict(parts["firm"]), parts["extra"]
    ids_custom_sorted = parts["ids"]

    def offset(m):
        t = datetime.strptime(m.group(1)[:16], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).timestamp()
        return _offset(t, base)
    lines = ["", "### Incident report", "", "The incident report this investigation's analyzers write, as it reads: "
             "sources as pseudonyms, values as the placeholders above, times as offsets.", ""]

    body = []
    for line in parts["lines"]:
        if line.startswith("## "):
            line = "#### " + line[3:]
        elif line.startswith("### "):
            line = "##### " + line[4:]
        for lab in sorted(labels, key=len, reverse=True):
            line = line.replace(lab, labels[lab])
        if "**IDS alerts**:" in line:
            line = _sanitize_ids_answer_line(line)
        else:
            for raw_sig in ids_custom_sorted:
                if raw_sig in line:
                    line = line.replace(raw_sig, "a custom rule")
            if "ETPRO" in line or "etpro" in line.lower():
                line = _ETPRO_RE.sub("ET", line)
        # Also catch any "<cred_field> of <account>" inside rendered prose lines (e.g. Answers > Credentials in clear)
        if " of " in line:
            for cm in _CRED_OF_RE.finditer(line):
                acc_l = cm.group(1).strip().lower()
                if acc_l and acc_l not in _CRED_OF_STOP and acc_l not in STOPWORDS:
                    firm.setdefault(acc_l, "account")
                    for p in re.split(r"[\\/@:]", acc_l):
                        if len(p) >= 2 and p not in _CRED_OF_STOP and p not in STOPWORDS:
                            firm.setdefault(p, "account")
        line = _mask_cmd_payloads(line, masker)
        body.append(_WHEN.sub(offset, line))
    # a logon's account is a value whatever its length ("jd"); only a word of the report's own stays
    known = {**{k: t for k, t in extra.items() if len(k) >= 3 and k not in common},
             **{a: "account" for a in accounts if a not in common}, **_known(con, body)}
    return lines + [masker.values(line, hosts, known, firm) for line in body]


_INLINE = re.compile(r"\*\*(.+?)\*\*")
_DETAILS = re.compile(r"\s*<details( open)?><summary>(.*)</summary>\s*$")


def report_markdown(body: str, ps: str) -> str:
    """The digest's Incident report section as a document of its own: the report the app writes, sanitised as the
    digest is (owner, 2026-12-11: publish it as a file rather than in comments). "" when the digest has none."""
    a = body.find("\n### Incident report\n")
    if a < 0:
        return ""
    b = body.find("\n### ", a + 1)
    sec = body[a + 1:b + 1 if b >= 0 else len(body)].splitlines()[1:]
    out = [f"# Incident report of {ps}"]
    for line in sec:
        if line.startswith("#### "):
            line = "## " + line[5:]
        elif line.startswith("##### "):
            line = "### " + line[6:]
        out.append(line)
    return "\n".join(out).rstrip() + "\n"


def _inline(text: str) -> str:
    out = []
    for i, p in enumerate(re.split(r"`([^`]*)`", text)):     # plain, code, plain...; a lone backtick stays text
        out.append(f"<code>{html.escape(p, quote=False)}</code>" if i % 2 else
                   _INLINE.sub(r"<b>\1</b>", html.escape(p, quote=False)))
    return "".join(out)


def report_html(md: str) -> str:
    """The report's Markdown (report_markdown) as one HTML page with the app's style: headings, paragraphs, lists,
    tables and the report's folded lists; every text escaped (nothing in it is markup but what the report writes)."""
    from voyager.analyzers import incident
    lines = md.splitlines()
    title = lines[0][2:] if lines and lines[0].startswith("# ") else "Incident report"
    H = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">', f"<title>{html.escape(title)}</title>",
         f"<style>{incident.CSS}</style></head><body>"]
    lists, table = [], None

    def close_lists(depth=0):
        while len(lists) > depth:
            H.append(f"</li></{lists.pop()}>")

    def close_table():
        nonlocal table
        if table is not None:
            H.append("</table>")
            table = None
    for line in lines:
        m = re.match(r"( *)(- |\d+\. )(.*)", line)
        if m and not line.startswith("|"):
            close_table()
            depth, kind = len(m.group(1)) // 3 + 1, "ul" if m.group(2) == "- " else "ol"
            close_lists(depth)
            if len(lists) == depth:
                H.append("</li>")
            else:
                while len(lists) < depth:
                    lists.append(kind)
                    H.append(f"<{kind}>")
            H.append(f"<li>{_inline(m.group(3))}")
            continue
        d = _DETAILS.match(line)
        if d:
            close_table()
            H.append(f"<details{d.group(1) or ''}><summary>{_inline(d.group(2))}</summary>")
            continue
        if line.strip() == "</details>":
            close_lists()
            close_table()
            H.append("</details>")
            continue
        if line.startswith("|"):
            close_lists()
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]
            if all(re.fullmatch(r"-+", c) for c in cells):
                continue
            tag = "th" if table is None else "td"
            if table is None:
                H.append("<table>")
                table = True
            H.append("<tr>" + "".join(f"<{tag}>{_inline(c.replace(chr(92) + '|', '|'))}</{tag}>" for c in cells)
                     + "</tr>")
            continue
        if not line.strip():
            close_table()
            continue
        close_lists()
        close_table()
        h = re.match(r"(#{1,4}) (.*)", line)
        H.append(f"<h{len(h.group(1))}>{_inline(h.group(2))}</h{len(h.group(1))}>" if h else f"<p>{_inline(line)}</p>")
    close_lists()
    close_table()
    H.append("</body></html>")
    return "\n".join(H) + "\n"


def _share_templates(out):
    """Template rows are `(events, (template, family, fields))` until here. A template that appears in more than one
    block (a source's samples and each detection holding it) is written once, in a final Templates section, and its
    rows name it: the first field digest repeated 784 distinct templates over 1,049 rows, 6.1 MB of 6.3."""
    uses = Counter(x[1][0] for x in out if isinstance(x, tuple))
    ids = {}
    for x in out:
        if isinstance(x, tuple) and uses[x[1][0]] > 1 and x[1][0] not in ids:
            ids[x[1][0]] = f"T{len(ids) + 1}"
    lines = []
    for x in out:
        if not isinstance(x, tuple):
            lines.append(x)
            continue
        n, (txt, fam, fields) = x
        lines.append(f"{n}\t{fam}\t{fields}\t" + (f"see {ids[txt]}" if txt in ids else txt))
    if ids:
        lines += ["", "### Templates", "", "Templates that appear in more than one row above, written once; a row "
                  "that reads `see T<n>` stands for template T<n>.", "", "~~~", "id\ttemplate"]
        lines += [f"{i}\t{txt}" for txt, i in ids.items()]
        lines.append("~~~")
    return lines


class _Banned:
    """`in` over the case's lowercased values (a ValueSet) and names, for the key test and the word masking."""

    def __init__(self, values, names):
        self.values, self.names = values, {str(n).lower() for n in names}

    def __contains__(self, s) -> bool:
        s = str(s).lower()
        return s in self.names or s in self.values


def _fallback_main(argv=None) -> int:
    import argparse
    from voyager import memguard
    ap = argparse.ArgumentParser()
    ap.add_argument("--fallback", nargs=4, metavar=("ED", "OUT", "STAGE", "ERR"), required=True)
    ap.add_argument("--base", type=float, default=None)
    args = ap.parse_args(argv)
    ed_s, out_s, stage_s, err_s = args.fallback
    guard = memguard.MemoryGuard(on_limit=lambda *_: guard.write_sidecar(stage_s))
    guard.start()
    try:
        parts = _analyze_parts(Path(ed_s), None, args.base)
        tmp = Path(out_s).with_name(Path(out_s).name + ".tmp")
        tmp.write_text(json.dumps(parts), encoding="utf-8")
        os.replace(tmp, out_s)
        return 0
    except memguard.MemoryLimit:
        guard.write_sidecar(stage_s)
        raise SystemExit(137)
    except Exception as exc:  # noqa: BLE001 - record exception class only, never message/values
        try:
            Path(err_s).write_text(json.dumps({"error_class": type(exc).__name__}), encoding="utf-8")
        except OSError:
            pass
        return 1
    finally:
        guard.stop()
        guard.write_sidecar(stage_s)


if __name__ == "__main__":
    raise SystemExit(_fallback_main())
