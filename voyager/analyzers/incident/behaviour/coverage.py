"""The coverage word on the status line: stored coverage, unpulled sources, bin read errors, unmeasured behaviour."""
from __future__ import annotations

def _coverage_summary(res: dict | None) -> tuple[str, str, bool]:
    """Return `(word, reason, is_incomplete)` for the compact status line."""
    from voyager.analyzers.incident import coverage as _cov
    cov_map = (res or {}).get("coverage") or {}
    lims = _cov.limitation_reasons(cov_map)
    unpulled_n = 0
    unpulled_err = False
    if isinstance(res, dict) and res.get("pulled") is not None:
        from voyager.analyzers import incident as inc
        try:
            unpulled = sorted(inc._unpulled(res, {"steps": [], "context": []}))
            unpulled_n = len(unpulled)
        except Exception as exc:                             # noqa: BLE001 - surface explicit error, never silent zero
            unpulled_err = True
            lims.append(f"unpulled source check failed ({type(exc).__name__})")
    if unpulled_n and not any("not pulled" in x for x in lims):
        lims.append(f"{unpulled_n} profiled source(s) not pulled")
    has_failed = unpulled_err or any(
        isinstance(c, dict) and str(c.get("status") or "") == "failed"
        for c in cov_map.values()
    )
    has_incomplete = has_failed or bool(lims) or any(
        isinstance(c, dict) and str(c.get("status") or "") in _cov.INCOMPLETE_STATES
        for c in cov_map.values()
    )
    if has_failed:
        return "incomplete", "; ".join(lims) or "stored evidence could not be fully read", True
    if has_incomplete:
        return "partial", "; ".join(lims) or "some sources unobserved or skipped", True
    return "complete", "pulled sources checked", False


CRITICAL_GAP = "the links and the other explanations could not be checked against all stored evidence"
_SAVE_ONLY = "stored evidence could not be saved"


def critical_gap(res: dict | None, bin_scan: dict) -> str:
    """What a coverage gap stops being checked for every chain, or "" (#48). Only the stored evidence the links and the
    competing explanations rest on counts: the temporal evidence (witnessed hops, revocations) not fully read, or the
    behaviour bins (hub checks, post-reset weighing) not fully read. A failure to save it afterwards checked nothing
    less. Module coverage is case-wide, not per source, so a gap in another module never caps."""
    from voyager.analyzers.incident import coverage as _cov
    if bin_scan.get("errors"):
        return CRITICAL_GAP
    te = ((res or {}).get("coverage") or {}).get("temporal_evidence")
    if not isinstance(te, dict) or str(te.get("status") or "") not in _cov.INCOMPLETE_STATES:
        return ""
    reasons = {r.strip() for r in str(te.get("reason") or "").split(";") if r.strip()}
    return "" if reasons == {_SAVE_ONLY} else CRITICAL_GAP


def behaviour_coverage(res: dict | None, bin_scan: dict) -> tuple[str, str, bool, list[str]]:
    """`(word, reason, is_incomplete, coverage_notes)`: `_coverage_summary` plus what the bin scan could not read or
    measure (role and sequence order)."""
    unmeasured_role_sources = list(bin_scan.get("unmeasured_role_sources") or ())
    unmeasured_seq_sources = list(bin_scan.get("unmeasured_seq_sources") or ())
    cov_word, cov_reason, cov_incomplete = _coverage_summary(res)
    if bin_scan["errors"]:
        cov_word = "incomplete"
        cov_reason = "; ".join(bin_scan["errors"])
        cov_incomplete = True

    roles_unmeasured = bool(unmeasured_role_sources) or any(
        ds["stopped_early"] or ds["measured"] == 0 or ds["parse_errors"] > 0
        for ds in bin_scan.get("dir_stats_rows") or ()
    )
    if roles_unmeasured and unmeasured_seq_sources:
        coverage_notes = ["role and sequence order not fully measured"]
    elif roles_unmeasured:
        coverage_notes = ["role not measured across all sources"]
    elif unmeasured_seq_sources:
        coverage_notes = ["sequence order not measured across all sources"]
    else:
        coverage_notes = []
    if coverage_notes and not cov_incomplete:
        cov_word, cov_reason, cov_incomplete = "partial", "some behaviour was not measured", True
    return cov_word, cov_reason, cov_incomplete, coverage_notes
