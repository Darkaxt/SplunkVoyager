"""The checks performed: what each kind of finding counted and what its coverage records allow it to say."""
from voyager.analyzers.incident.pdf_report.analyses import _sec_http_network, _sec_windows_powershell
from voyager.analyzers.incident.pdf_report.episodes import _n_changes, _sec_attack_chain, _sec_key_events
from voyager.analyzers.incident.pdf_report.fmt import _e


# One check per kind of finding: its section, and the coverage records that say whether its logs were collected
# AND analysed by the analysis that makes that finding (a complete export alone says nothing about it): the
# detections read the timelines and raw pulls; the chain is then built from them by the temporal evidence
_EV = ("splunk_export", "detections")
CHECKS = (
    ("episodes", "Attack chain & signal episodes", "sec-chain", _EV + ("temporal_evidence",)),
    ("spikes", "Activity spikes & sudden sources", "sec-forest", _EV),
    ("creds", "Credentials in logs", "sec-creds", _EV),
    ("logons", "Logons & account activity", "sec-logons", ("splunk_export", "logons")),
    ("events", "Key interpreted events", "sec-events", _EV),
    ("http", "HTTP & network payloads", "sec-http", ("splunk_export", "http")),
    ("windows", "PowerShell & Windows execution", "sec-powershell", ("splunk_export", "windows")),
    ("kerberos", "Kerberos & Windows authentication", "sec-kerberos", ("splunk_export", "kerberos")),
    ("indicators", "Signal indicators", "sec-scope", _EV),
)
# worst first: what a check can say is bounded by its least complete record
_COV_RANK = {"failed": 0, "incomplete": 1, "skipped": 2, "": 3, "unobserved": 4, "complete": 5, "verified_zero": 5}
# state -> (word, colour): the word carries the meaning in monochrome print
CHECK_STATES = {"found": ("FOUND", "red"), "clear": ("CHECKED", "green"), "partial": ("PARTIAL", "amber"),
                "failed": ("FAILED", "amber"), "nologs": ("NO LOGS", "grey"), "notrun": ("NOT RUN", "grey"),
                "unknown": ("UNKNOWN", "grey")}


def section_counts(snap, creds=None, marked=(), include_base=False):
    """How many relevant things each check found, as the sections count them (the Python fallback has no
    sections of its own to count with)."""
    marked_set = set(marked or ())
    _, n_sig, _ = _sec_attack_chain(snap, marked_set, str, include_base=include_base)
    return finding_counts(snap, creds, marked_set, n_sig, _sec_key_events(snap, marked_set)[1],
                          _sec_http_network(snap)[1], _sec_windows_powershell(snap, str)[1])


def finding_counts(snap, creds, marked_set, n_sig, n_events, n_http, n_windows):
    """The per-check counts from the section counts already made (the report renders each section once)."""
    return {
        "episodes": n_sig,
        "spikes": _n_changes(snap, marked_set),
        "creds": len(list(creds or [])),
        "logons": _relevant_logons(snap),
        "events": n_events,
        "http": n_http,
        "windows": n_windows,
        "kerberos": len((snap.get("kerberos_analysis") or {}).get("findings") or []),
        "indicators": len(snap.get("indicators") or []),
    }


def _relevant_logons(snap):
    """Accounts whose logons gave a reason to look at them (normal logons alone are no finding)."""
    return sum(1 for p in ((snap.get("logons") or {}).get("accounts") or []) if p.get("compromise_reasons"))


def checks(snap, counts):
    """[(key, label, anchor, state, detail)]: found with its count; otherwise what its coverage says. Missing or
    unread logs are never an all-clear."""
    cov_map = snap.get("coverage") if isinstance(snap.get("coverage"), dict) else {}
    out = []
    for key, label, anchor, modules in CHECKS:
        n = int(counts.get(key) or 0)
        recs = [cov_map.get(m) if isinstance(cov_map.get(m), dict) else None for m in modules]
        cov = min(recs, key=lambda c: _COV_RANK.get(str((c or {}).get("status") or ""), 3))
        st = str((cov or {}).get("status") or "")
        part = ""
        if st == "incomplete":
            part = f"partly checked (scanned {int(cov.get('scanned') or 0):,} of {int(cov.get('eligible') or 0):,})"
        elif st == "failed":
            part = f"checking failed ({int(cov.get('failed') or 0):,} failed)"
        if n:
            out.append((key, label, anchor, "found", f"{n:,} found" + (f"; {part}" if part else "")))
        elif cov is None:
            out.append((key, label, anchor, "unknown", "not recorded for this report"))
        elif st in ("complete", "verified_zero"):
            out.append((key, label, anchor, "clear", "checked, nothing relevant"))
        elif st == "incomplete":
            out.append((key, label, anchor, "partial", part + ", nothing relevant in what was read"))
        elif st == "failed":
            out.append((key, label, anchor, "failed", part))
        elif st == "unobserved":
            out.append((key, label, anchor, "nologs", "no logs of this kind were pulled"))
        else:
            out.append((key, label, anchor, "notrun", "not run"))
    return out


def _sec_checks(rows, present):
    """The checks performed, on the first page: one row each, a found row pointing to its section."""
    trs = []
    for _key, label, anchor, state, detail in rows:
        word, colour = CHECK_STATES[state]
        where = f' · <a href="#{_e(anchor)}">see section</a>' if state == "found" and anchor in present else ""
        trs.append(f'<tr><td class="pdf-chk-name">{_e(label)}</td>'
                   f'<td class="pdf-chk-state"><span class="pdf-chk pdf-chk-{colour}">{word}</span></td>'
                   f'<td class="small">{_e(detail)}{where}</td></tr>')
    return (
        '<section class="pdf-checks-box" id="sec-checks"><h2>Checks performed</h2>'
        '<table class="pdf-tbl pdf-checks"><tbody>' + "".join(trs) + '</tbody></table>'
        '<p class="pdf-muted small">FOUND: relevant findings, in their section. CHECKED: its logs were read in full and '
        'nothing relevant was found. PARTIAL or FAILED: not all of its logs were read. NO LOGS, NOT RUN or UNKNOWN: '
        'nothing can be said either way.</p></section>'
    )


_NEGATIVE_ANSWERS = frozenset({"result", "not_fully_checked"})


def _exec_relevant(snap, rows):
    """The executive summary is worth a page when something was found or an answer says more than 'nothing'."""
    if any(r[3] == "found" for r in rows) or snap.get("actions"):
        return True
    if ((snap.get("assessment") or {}).get("summary") or {}).get("has_findings"):
        return True
    return any(a.get("key") not in _NEGATIVE_ANSWERS for a in (snap.get("answers") or []))
