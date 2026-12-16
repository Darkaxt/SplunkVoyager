"""Credential scrubbing for every section before `Credentials found` (security invariant Y2/L2)."""
import re


def _protected_entities(snap):
    """Collect known non-credential entity names (accounts, hosts, IPs, domains, URLs, sources) so
    credential scrubbing never corrupts legitimate usernames, hostnames, or endpoints."""
    out = set()
    if not isinstance(snap, dict):
        return out
    for e in (snap.get("entities") or []):
        if not isinstance(e, dict):
            continue
        t = str(e.get("kind") or e.get("typ") or "").lower()
        if t in ("cred", "cred_key"):
            continue
        v = str(e.get("value") or "").strip().lower()
        if v:
            out.add(v)
    for p in ((snap.get("logons") or {}).get("accounts") or []):
        if isinstance(p, dict):
            a = str(p.get("account") or "").strip().lower()
            if a:
                out.add(a)
    for r in ((snap.get("logons") or {}).get("rows") or []):
        if isinstance(r, (list, tuple)):
            for idx in (0, 1):
                if len(r) > idx and r[idx]:
                    out.add(str(r[idx]).strip().lower())
    for sg in (snap.get("sources_graph") or []):
        if isinstance(sg, dict) and sg.get("name"):
            out.add(str(sg["name"]).strip().lower())
    return out


def _make_scrubber(creds, snap=None):
    """Return a single-pass, boundary-aware function that replaces real clear-text credential values
    with a clean descriptive label (NEVER a K## placeholder, NEVER mid-word/endpoint/username substring
    corruption, NEVER cascading replacement text) for all sections BEFORE `<h2>Credentials found</h2>`."""
    from voyager.analyzers.incident import creds as cr
    protected = _protected_entities(snap)
    exact_map = {}
    prose_entries = []  # (val, lbl, case_insensitive)
    for c in (creds or []):
        v = str(c.get("value") or "").strip()
        if not v or c.get("verdict") != "in clear":
            continue
        if len(v) < 4:
            # Never globally replace 1–3 char tokens ("1", "id", "api", "us") across prose/endpoints/usernames
            continue
        acc = str(c.get("account") or "").strip()
        lbl = f"password ({acc})" if acc and acc.lower() != "not named" else "[redacted password]"
        exact_map.setdefault(v, lbl)
        if v.lower() in protected:
            # Do not overwrite a known account/host/endpoint name with a password label in prose
            continue
        pq_code = c.get("quality") or cr.password_quality(v, verd=cr.CLEAR).get("code") or ""
        # Only allow case-insensitive prose matching for longer, non-identifier-like secrets (>=6 chars)
        ci = len(v) >= 6 and pq_code not in ("identifier_like",) and not (v.isascii() and (v.islower() or v.isdigit()))
        prose_entries.append((v, lbl, ci))

    if not exact_map and not prose_entries:
        return lambda s: str(s or "")

    prose_entries.sort(key=lambda it: -len(it[0]))
    pat_parts = []
    lookup_exact = {}
    lookup_ci = {}
    for val, lbl, ci in prose_entries:
        left = r"(?<![A-Za-z0-9_./-])" if val[0].isalnum() else ""
        right = r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])" if val[-1].isalnum() else ""
        esc = re.escape(val)
        if ci:
            pat_parts.append(f"{left}(?i:{esc}){right}")
            lookup_ci.setdefault(val.lower(), lbl)
        else:
            pat_parts.append(f"{left}{esc}{right}")
            lookup_exact.setdefault(val, lbl)

    rx = re.compile("|".join(pat_parts)) if pat_parts else None

    def scrub(text):
        out = str(text or "")
        if not out:
            return out
        stripped = out.strip()
        if stripped in exact_map and stripped.lower() not in protected:
            return exact_map[stripped]
        if rx is None:
            return out
        return rx.sub(lambda m: lookup_exact.get(m.group(0)) or lookup_ci.get(m.group(0).lower(), m.group(0)), out)

    return scrub
