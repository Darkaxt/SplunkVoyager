"""Code-derived parser-analyzer ledger (M0).

Derives which registered source families have at least one compatible analyzer directly from
`voyager.families.FAMILIES` and the installed analyzers' `consumes` / `legacy_consumes`
declarations — never from a hand-maintained list.
"""
from __future__ import annotations

import hashlib
import json

VALID_ANALYZER_STATUS = frozenset({"required", "not_yet"})


def _families(families_list=None):
    if families_list is not None:
        return tuple(families_list)
    from voyager import families
    return families.FAMILIES


def _analyzers(analyzers=None):
    if analyzers is not None:
        items = analyzers.values() if isinstance(analyzers, dict) else analyzers
        return [a for a in items if not getattr(a, "broken", False)]
    from voyager import analyzers as an_reg
    return [a for a in an_reg.installed().values() if not getattr(a, "broken", False)]


def _inline_parsers() -> tuple[str, ...]:
    """Module paths of legacy inline parsers discovered dynamically from auth.parsers."""
    from voyager.analyzers.auth import parsers as auth_parsers
    return tuple(m.__name__ for m in auth_parsers.MODULES)


def analyzers_for(family_name: str, *, include_legacy: bool = True, analyzers=None) -> tuple[str, ...]:
    """Sorted names of non-broken analyzers declaring coverage for `family_name`."""
    if not family_name:
        return ()
    found: set[str] = set()
    for a in _analyzers(analyzers):
        if family_name in (getattr(a, "consumes", None) or {}):
            found.add(a.name)
        elif include_legacy and family_name in (getattr(a, "legacy_consumes", None) or {}):
            found.add(a.name)
    return tuple(sorted(found))


def is_analyzed(family_name: str, *, analyzers=None) -> bool:
    """Whether `family_name` has at least one compatible analyzer."""
    return bool(family_name and analyzers_for(family_name, analyzers=analyzers))


def analyzer_signature(*, families_list=None, analyzers=None) -> str:
    """Deterministic digest of each registered family's analyzed boolean (gates shapes label sync)."""
    fams = _families(families_list)
    state = [[f.name, is_analyzed(f.name, analyzers=analyzers)] for f in fams]
    return hashlib.sha1(json.dumps(state, separators=(",", ":")).encode("utf-8")).hexdigest()[:16]


def build_ledger(*, families_list=None, analyzers=None) -> dict:
    """Build the full parser-analyzer ledger from live code declarations."""
    fams = _families(families_list)
    ans = _analyzers(analyzers)
    rows = []
    for fam in fams:
        typed: list[str] = []
        legacy: list[str] = []
        undeclared_fields: list[str] = []
        used: set[str] = set()
        for a in ans:
            if fam.name in (getattr(a, "consumes", None) or {}):
                typed.append(a.name)
                declared = (getattr(a, "reads_fields", None) or {}).get(fam.name)
                if declared:
                    used.update(declared)
                else:
                    undeclared_fields.append(a.name)
            if fam.name in (getattr(a, "legacy_consumes", None) or {}):
                legacy.append(a.name)
                declared = (getattr(a, "legacy_consumes", None) or {}).get(fam.name)
                if declared:
                    used.update(declared)
                else:
                    undeclared_fields.append(a.name)
        typed_t = tuple(sorted(set(typed)))
        legacy_t = tuple(sorted(set(legacy)))
        all_t = tuple(sorted(set(typed_t) | set(legacy_t)))
        undeclared_t = tuple(sorted(set(undeclared_fields)))
        analyzed = bool(all_t)
        all_fields = set(getattr(fam, "fields", ()))
        fields_used = tuple(sorted(used & all_fields))
        remaining = tuple(sorted(all_fields - used))
        field_usage_complete = not undeclared_t
        rows.append({
            "name": fam.name,
            "version": getattr(fam, "version", 1),
            "analyzed": analyzed,
            "status": "analyzed" if analyzed else "parsed, no analyzer",
            "analyzer_status": getattr(fam, "analyzer_status", "required"),
            "analyzer_note": getattr(fam, "analyzer_note", ""),
            "typed_analyzers": typed_t,
            "legacy_analyzers": legacy_t,
            "analyzers": all_t,
            "field_usage_complete": field_usage_complete,
            "undeclared_field_analyzers": undeclared_t,
            "fields_used": fields_used,
            "fields_unused": remaining if field_usage_complete else (),
            "fields_unknown_usage": () if field_usage_complete else remaining,
        })
    return {
        "families": rows,
        "inline_parsers": _inline_parsers(),
        "signature": analyzer_signature(families_list=fams, analyzers=ans),
    }


def validate_ledger(*, families_list=None, analyzers=None) -> list[str]:
    """Return a list of drift errors between registered families and analyzer declarations."""
    fams = _families(families_list)
    ans = _analyzers(analyzers)
    by_name = {f.name: f for f in fams}
    errors: list[str] = []

    for fam in fams:
        status = getattr(fam, "analyzer_status", "required")
        note = str(getattr(fam, "analyzer_note", "") or "").strip()
        covered = analyzers_for(fam.name, analyzers=ans)
        if status not in VALID_ANALYZER_STATUS:
            errors.append(f"family {fam.name!r}: invalid analyzer_status {status!r}")
        if not covered:
            if status != "not_yet":
                errors.append(
                    f"family {fam.name!r}: has no compatible analyzer and analyzer_status is not 'not_yet'"
                )
            elif not note:
                errors.append(
                    f"family {fam.name!r}: analyzer_status='not_yet' requires a non-empty analyzer_note"
                )
        elif status == "not_yet":
            errors.append(
                f"family {fam.name!r}: stale analyzer_status='not_yet' (now consumed by {', '.join(covered)})"
            )

    for a in ans:
        for attr in ("consumes", "legacy_consumes", "reads_fields"):
            mapping = getattr(a, attr, None) or {}
            if not isinstance(mapping, dict):
                errors.append(f"analyzer {a.name!r}: {attr} must be a dict")
                continue
            for fname, val in mapping.items():
                if fname not in by_name:
                    errors.append(f"analyzer {a.name!r}: {attr} references unknown family {fname!r}")
                    continue
                if attr in ("legacy_consumes", "reads_fields") and val:
                    known_fields = set(getattr(by_name[fname], "fields", ()))
                    bad_fields = sorted(set(val) - known_fields)
                    if bad_fields:
                        errors.append(
                            f"analyzer {a.name!r}: {attr}[{fname!r}] references unknown field(s): "
                            + ", ".join(bad_fields)
                        )
    return errors
