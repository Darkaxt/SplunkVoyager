"""Investigation report file publication, manifest planning, and issue reconciliation."""
from __future__ import annotations

import hashlib
import json

REPORT_FILES = ("incident_report.html", "incident_report.md", "digest.md")
_REPORT_UNAVAILABLE = "Report unavailable: this digest does not contain an incident report."
_LINKS_MAX_CHARS = 8_000


def _issue_summary(short: str, sections: list[str], *, part_chars: int) -> str:
    """Keep the opening readable even when a whole section exceeds the issue limit."""
    omitted = "\n\n*Issue summary: some report detail was omitted.*"
    budget = part_chars - len(omitted) - 1
    trimmed = False
    if len(short) > budget:
        short = short[:budget].rstrip()
        trimmed = True
    for section in sections:
        room = budget - len(short) - 2
        if len(section) > room:
            trimmed = True
            # Leave room for other sections if one consumes the whole budget. Prefer a complete line,
            # but retain a prefix if the first paragraph is itself too long.
            limit = min(room, 8000)
            if limit < 128:
                continue
            excerpt = section[:limit].rstrip()
            start = excerpt.find("\n")
            end = excerpt.rfind("\n")
            if end > start and excerpt[start:end].strip():
                excerpt = excerpt[:end].rstrip()
            else:
                excerpt = excerpt.rsplit(None, 1)[0].rstrip()
            section = excerpt
        short += "\n\n" + section
    return short + (omitted if trimmed else "") + "\n"


def _investigation_generation(file_parts: list[tuple[str, str, str]]) -> str:
    """Stable hash of the run's complete sanitised file manifest."""
    h = hashlib.sha256()
    for part_name, base_name, part_text in file_parts:
        raw = part_text.encode("utf-8")
        h.update(f"{part_name}\0{base_name}\0{len(raw)}\0".encode("utf-8"))
        h.update(raw)
        h.update(b"\0")
    return h.hexdigest()[:16]


def _unavailable_generation(notice: str) -> str:
    """Stable hash for an unavailable-report notice so unchanged notices are not repeated."""
    return "unavailable:" + hashlib.sha256(notice.encode("utf-8")).hexdigest()[:16]


def load_inv_pub_state(store, ps: str) -> dict:
    from voyager.sources.github import _load_json_meta
    return _load_json_meta(store, f"inv_pub:{ps}") or {}


def save_inv_pub_state(store, ps: str, state: dict) -> None:
    store.set_meta(f"inv_pub:{ps}", json.dumps(state, sort_keys=True))


def _manifest_markdown(ps: str, generation: str, file_parts: list[tuple[str, str, str]]) -> str:
    from voyager.sources.github import _git_blob_sha
    lines = [
        f"# Investigation {ps} manifest",
        "",
        f"Generation: `{generation}` ({len(file_parts)} files)",
        "",
        "| File | Source | Bytes | Blob SHA-1 |",
        "| --- | --- | ---: | --- |",
    ]
    for part_name, base_name, part_text in file_parts:
        raw = part_text.encode("utf-8")
        lines.append(f"| `{part_name}` | `{base_name}` | {len(raw)} | `{_git_blob_sha(raw)[:12]}` |")
    return "\n".join(lines) + "\n"


def plan_investigation(gh, ps: str, body: str, log=None, prev_state: dict | None = None) -> dict:
    from voyager.sources import digest, github, unread
    log = log or (lambda m: None)
    prev_state = prev_state or {}
    md = digest.report_markdown(body, ps)
    counts = next((line for line in body.splitlines() if unread.LINE.fullmatch(line)), None)
    heading = f"<!-- splunktego:{ps} -->\n## Investigation {ps}"
    provenance = "\n".join(digest.issue_provenance(body))
    if provenance:
        heading += "\n\n" + provenance
    report_text = md.partition("\n")[2].strip()
    legacy_diagnostic = "(the report could not be written for this investigation)"
    if report_text == legacy_diagnostic or not any(
            line.strip() and not line.startswith("#") for line in report_text.splitlines()):
        if counts:
            heading += "\n\n### Module Coverage\n\n" + counts
        text = heading + "\n\n" + _REPORT_UNAVAILABLE + "\n"
        notice = text.split("\n", 2)[2].strip()
        return {
            "text": text,
            "note": _REPORT_UNAVAILABLE,
            "notice": notice,
            "unavailable": True,
            "files_ok": False,
            "upload_error": "",
            "generation": _unavailable_generation(notice),
            "mode": "unavailable",
            "commit": "",
        }
    texts = {"incident_report.html": digest.report_html(md), "incident_report.md": md, "digest.md": body}
    file_parts: list[tuple[str, str, str]] = []
    for name in REPORT_FILES:
        if texts[name]:
            for part_name, part_text in github.split_file_parts(name, texts[name], github.FILE_MAX_BYTES):
                file_parts.append((part_name, name, part_text))
    generation = _investigation_generation(file_parts)

    base_labels = {
        "incident_report.html": "report (HTML, download to read)",
        "incident_report.md": "report",
        "digest.md": "whole digest (sources, samples, templates)",
    }
    part_counts: dict[str, int] = {}
    for _, base_name, _ in file_parts:
        part_counts[base_name] = part_counts.get(base_name, 0) + 1

    def _build_links(ref: str) -> str:
        links = []
        for part_name, base_name, _ in file_parts:
            url = f"https://github.com/{gh.repo}/blob/{ref}/investigations/{ps}/{part_name}"
            label = base_labels[base_name] if part_counts[base_name] == 1 else f"{base_labels[base_name]} ({part_name})"
            links.append(f"[{label}]({url})")
        return ", ".join(links)

    use_manifest = len(_build_links("0" * 40)) > _LINKS_MAX_CHARS
    upload_items = list(file_parts)
    if use_manifest:
        upload_items.append(("manifest.md", "manifest.md", _manifest_markdown(ps, generation, file_parts)))

    sha, files_ok, uploaded, upload_error = "", True, [], ""
    for part_name, _, part_text in upload_items:
        try:
            commit_sha = gh.put_file(f"investigations/{ps}/{part_name}", part_text, f"{ps}: {part_name}")
            if commit_sha:
                sha = commit_sha
                uploaded.append(part_name)
        except github.PostError as x:
            log(f"{ps}: file upload failed ({x.category}); falling back to issue text")
            files_ok = False
            upload_error = x.category
            sha = ""
            uploaded = []
            break
    if files_ok and not sha and prev_state.get("uploaded_gen") == generation:
        sha = str(prev_state.get("uploaded_commit") or "")
    ref = sha or "HEAD"
    if use_manifest:
        manifest_url = f"https://github.com/{gh.repo}/blob/{ref}/investigations/{ps}/manifest.md"
        folder_url = f"https://github.com/{gh.repo}/tree/{ref}/investigations/{ps}"
        files_desc = f"[manifest]({manifest_url}), [folder]({folder_url})"
        intro_ok = f"Published {len(file_parts)} files in this repository{f' (commit {sha[:7]})' if sha else ''}: {files_desc}."
    else:
        files_desc = _build_links(ref)
        intro_ok = f"Published as files in this repository{f' (commit {sha[:7]})' if sha else ''}: {files_desc}."
    intro = (
        intro_ok
        if files_ok else
        "Sanitized investigation report published directly in this issue "
        "(repository file upload unavailable; fell back to issue text)."
    )
    want_sections = (
        ("## What happened",)
        if files_ok else
        (
            "## What happened",
            "## Workspace Triage & Compromise Assessment",
            "## Credentials found",
            "## Timeline and episodes",
        )
    )
    keep = []
    for want in want_sections:
        a = md.find("\n" + want + "\n")
        if a >= 0:
            b = md.find("\n## ", a + 1)
            keep.append("#" + md[a + 1:b if b >= 0 else len(md)].strip())
    opening = heading + "\n\n" + intro
    text = _issue_summary(opening, keep or [report_text], part_chars=github.PART_CHARS)
    if counts and counts not in text.splitlines():
        text = _issue_summary(
            opening + "\n\n### Module Coverage\n\n" + counts,
            keep or [report_text],
            part_chars=github.PART_CHARS,
        )
    if files_ok:
        if use_manifest:
            count_updated = len(uploaded) or len(file_parts)
            note = f"Updated {count_updated} file(s){f' (commit {sha[:7]})' if sha else ''}: {files_desc}."
        else:
            changed_names = ", ".join(uploaded) if uploaded else ", ".join(p[0] for p in file_parts)
            note = f"Updated {changed_names}{f' (commit {sha[:7]})' if sha else ''}: {files_desc}."
            if len(note) > github.PART_CHARS:
                folder_url = f"https://github.com/{gh.repo}/tree/{ref}/investigations/{ps}"
                note = f"Updated {len(uploaded) or len(file_parts)} file(s){f' (commit {sha[:7]})' if sha else ''}: [folder]({folder_url})."
    else:
        note = f"Updated sanitized investigation report in issue body above ({len(text):,} chars)."
    return {
        "text": text,
        "note": note,
        "notice": "",
        "unavailable": False,
        "files_ok": files_ok,
        "upload_error": upload_error,
        "generation": generation,
        "mode": "files" if files_ok else "fallback",
        "commit": sha,
    }


def publish_investigation(gh, ps: str, body: str, log=None) -> tuple:
    """Owner, 2026-12-11 & 2026-12-13: an investigation's sanitized copy is published cleanly in ONE issue
    (and as files in the repository when the token allows Contents: write) for LLM evaluation and
    self-improvement — never flooded across dozens of continuation comments.
    Returns (the issue's concise sanitized body, the one-line note of an update or '' if unchanged)."""
    plan = plan_investigation(gh, ps, body, log=log)
    return plan["text"], plan["note"]


def record_uploaded_commit(store, ps: str, plan: dict, pub_state: dict) -> None:
    if plan["files_ok"] and plan["commit"]:
        pub_state["uploaded_gen"] = plan["generation"]
        pub_state["uploaded_commit"] = plan["commit"]
        save_inv_pub_state(store, ps, pub_state)


def reconcile_existing_investigation(store, gh, ps: str, number: int, plan: dict, pub_state: dict,
                                     known: dict | None, log) -> bool:
    """Reconcile an existing investigation issue. Returns False if the issue is retired/archived."""
    info = gh.issue_info(number)
    retired = (
        info.get("state") == "closed"
        or ("body" in info and f"<!-- splunktego:{ps} -->" not in (info.get("body") or ""))
    )
    if retired:
        store.forget_issue(ps, number)
        if known is not None:
            known.pop(ps, None)
        log(f"{ps}: issue #{number} was closed/archived; making a new issue")
        return False
    same_issue = pub_state.get("issue") == number
    if plan["unavailable"]:
        if not (same_issue and pub_state.get("noted_gen") == plan["generation"]):
            gh.comment(number, plan["notice"])
            pub_state.update(issue=number, noted_gen=plan["generation"])
            save_inv_pub_state(store, ps, pub_state)
        return True
    need_body = not (
        same_issue
        and pub_state.get("body_gen") == plan["generation"]
        and pub_state.get("body_mode") == plan["mode"]
    )
    need_note = bool(plan["note"]) and not (
        same_issue
        and pub_state.get("noted_gen") == plan["generation"]
    )
    if need_body:
        gh.edit_issue(number, plan["text"])
        pub_state.update(issue=number, body_gen=plan["generation"], body_mode=plan["mode"])
        save_inv_pub_state(store, ps, pub_state)
    if need_note:
        gh.comment(number, plan["note"])
        pub_state.update(issue=number, noted_gen=plan["generation"])
        save_inv_pub_state(store, ps, pub_state)
    return True


def record_created_investigation(store, ps: str, number: int, plan: dict, pub_state: dict) -> None:
    if plan["unavailable"]:
        pub_state.update(issue=number, noted_gen=plan["generation"])
    else:
        pub_state.update(
            issue=number,
            body_gen=plan["generation"],
            body_mode=plan["mode"],
            noted_gen=plan["generation"],
        )
    save_inv_pub_state(store, ps, pub_state)
