"""Unified coverage accounting for incident report modules and Splunk export manifests.

Keeps six outcome states distinct across reports, workspace snapshots, exports, and digests:
  - complete:      all eligible telemetry was scanned and yielded findings/rows
  - verified_zero: all eligible telemetry was scanned completely with zero findings
  - unobserved:    no eligible telemetry/manifests were present for this module
  - incomplete:    some eligible telemetry/windows were skipped, truncated, or unfinished
  - skipped:       module did not run (e.g., optional dependency or input unavailable)
  - failed:        one or more runtime, query, parse, or export failures occurred
"""
from __future__ import annotations

import json
from pathlib import Path

MODULE_LABELS = {
    "splunk_export": "Splunk export windows",
    "logons": "Logons",
    "kerberos": "Kerberos & auth",
    "http": "HTTP & network payloads",
    "windows": "Windows & PowerShell",
}

INCOMPLETE_STATES = frozenset({"failed", "incomplete", "skipped"})


def make(
    module: str,
    *,
    eligible: int = 0,
    scanned: int = 0,
    skipped: int = 0,
    failed: int = 0,
    found: int = 0,
    status: str | None = None,
    reason: str = "",
) -> dict:
    """Build a normalized coverage record with explicit eligible/scanned/skipped/failed counts."""
    elig = max(0, int(eligible or 0))
    scan = max(0, int(scanned or 0))
    skip = max(0, int(skipped or 0))
    fail = max(0, int(failed or 0))
    if status is None:
        if fail > 0:
            status = "failed"
        elif skip > 0 or (elig > 0 and scan < elig):
            status = "incomplete"
        elif elig == 0 and scan == 0:
            status = "unobserved"
        elif int(found or 0) > 0:
            status = "complete"
        else:
            status = "verified_zero"
    return {
        "module": str(module),
        "status": str(status),
        "eligible": elig,
        "scanned": scan,
        "skipped": skip,
        "failed": fail,
        "reason": str(reason or ""),
    }


def splunk_export_coverage(ed) -> dict:
    """Inspect Splunk export manifest.json files under an investigation's entities dir (and sibling network/)."""
    if ed is None:
        return make("splunk_export", status="unobserved", reason="No investigation directory")
    ed_path = Path(ed)
    roots = [ed_path]
    net_dir = ed_path.parent / "network"
    if net_dir.is_dir():
        roots.append(net_dir)

    seen_files = set()
    eligible = scanned = skipped = failed = 0
    bad_manifests = 0
    for root in roots:
        if not root.is_dir():
            continue
        for mp in sorted(root.rglob("manifest.json")):
            rp = str(mp.resolve())
            if rp in seen_files:
                continue
            seen_files.add(rp)
            try:
                data = json.loads(mp.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                bad_manifests += 1
                failed += 1
                eligible += 1
                continue
            windows = data.get("windows") if isinstance(data, dict) else None
            if not isinstance(windows, list):
                continue
            for w in windows:
                if not isinstance(w, dict):
                    continue
                eligible += 1
                state = str(w.get("state") or "").strip().lower()
                if state == "done" and not w.get("truncated"):
                    scanned += 1
                elif state == "failed":
                    failed += 1
                else:
                    skipped += 1

    if eligible == 0 and failed == 0:
        return make("splunk_export", status="unobserved")
    parts = []
    if failed:
        parts.append(f"{failed:,} failed")
    if skipped:
        parts.append(f"{skipped:,} unfinished/interrupted")
    if bad_manifests:
        parts.append(f"{bad_manifests:,} unreadable manifest(s)")
    reason = (", ".join(parts) + " export window(s)") if parts else ""
    status = "failed" if failed else ("incomplete" if skipped else "complete")
    return make(
        "splunk_export",
        eligible=eligible,
        scanned=scanned,
        skipped=skipped,
        failed=failed,
        found=scanned,
        status=status,
        reason=reason,
    )


def limitation_reasons(coverage_map: dict | None, unpulled=(), *, sources_read: int | None = None) -> list[str]:
    """Return human-readable reasons why coverage is incomplete, failed, skipped, or overall unobserved."""
    reasons = []
    for mod_key in ("splunk_export", "logons", "kerberos", "http", "windows"):
        cov = (coverage_map or {}).get(mod_key)
        if not isinstance(cov, dict):
            continue
        st = str(cov.get("status") or "")
        if st in INCOMPLETE_STATES:
            lbl = MODULE_LABELS.get(mod_key, mod_key)
            detail = cov.get("reason") or (
                f"eligible {cov.get('eligible', 0):,}, scanned {cov.get('scanned', 0):,}, "
                f"skipped {cov.get('skipped', 0):,}, failed {cov.get('failed', 0):,}"
            )
            reasons.append(f"{lbl} {st} ({detail})")
    for mod_key, cov in sorted((coverage_map or {}).items()):
        if mod_key in MODULE_LABELS or not isinstance(cov, dict):
            continue
        st = str(cov.get("status") or "")
        if st in INCOMPLETE_STATES:
            detail = cov.get("reason") or f"failed {cov.get('failed', 0):,}, skipped {cov.get('skipped', 0):,}"
            reasons.append(f"{mod_key} {st} ({detail})")
    unpulled_list = list(unpulled or ())
    if unpulled_list:
        reasons.append(f"{len(unpulled_list):,} profiled source(s) not pulled")
    if sources_read is not None and int(sources_read) == 0:
        reasons.append("no sources were read")
    return reasons


def format_line(cov: dict) -> str:
    """Single-line status summary safe for reports, PDF, and sanitised digests."""
    st = str(cov.get("status") or "unobserved")
    base = (
        f"{st} (eligible {int(cov.get('eligible') or 0):,}, "
        f"scanned {int(cov.get('scanned') or 0):,}, "
        f"skipped {int(cov.get('skipped') or 0):,}, "
        f"failed {int(cov.get('failed') or 0):,})"
    )
    reason = str(cov.get("reason") or "").strip()
    return f"{base} — {reason}" if reason else base
