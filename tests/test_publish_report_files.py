"""Tests for feature 5: publishing anonymised investigation reports as repository files."""
from __future__ import annotations

import json
import threading
from http.server import ThreadingHTTPServer

import pytest

import mock_github
from mock_github import TOKEN
from voyager.sources import digest, github
from voyager.sources.store import open_sources


@pytest.fixture()
def gh_server():
    mock_github.reset()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_github.H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        yield base
    finally:
        srv.shutdown()
        srv.server_close()


def _make_gh(base: str) -> github.GitHub:
    return github.GitHub("owner/shapes", TOKEN, base=base, sleep=lambda s: None)


def _sample_digest(ps: str, summary_line: str = "**Key figures**: 1 high-severity episode.") -> str:
    return "\n".join([
        f"<!-- splunktego:{ps} -->",
        f"## Investigation {ps}",
        "",
        "Digest builder: app commit abcdef1; report version 15.",
        "Standalone report HTML: version 15; complete yes.",
        "",
        "### Incident report",
        "",
        "#### What happened",
        "",
        summary_line,
        "",
        "#### Workspace Triage & Compromise Assessment",
        "",
        "- **Exposure vs. Compromise**: 1 likely compromise.",
        "",
        "#### Credentials found",
        "",
        "| Ref | Value |",
        "| --- | --- |",
        "| K1 | SECRET_1 |",
        "",
        "#### Timeline and episodes",
        "",
        "| Episode | When |",
        "| --- | --- |",
        "| E1 | +0h00m |",
        "",
    ])


def _queue_investigation(st, ps: str, body: str, shape_hash: str = "h1") -> None:
    st.queue(ps, "investigation", body, shape_hash, "pending", "", {}, "investigation")


def test_planted_credential_absent_from_uploaded_report_html_and_digest(tmp_path, gh_server):
    """Key acceptance check: a planted credential (and host/user/IP) never appears in uploaded files or issue."""
    planted_cred = "Sup3rS3cretP@ssw0rd!99"
    planted_host = "app01.corp.example"
    planted_user = "jdoe_analyst"
    planted_ip = "198.51.100.42"

    inv_dir = tmp_path / "investigations" / "case-cred"
    inv_dir.mkdir(parents=True)
    (inv_dir / "investigation.json").write_text(json.dumps({
        "name": "case-cred",
        "key_entities": [{"type": "account", "value": planted_user}],
    }), encoding="utf-8")

    # Build a raw incident report markdown containing the planted credential, host, user and IP,
    # then pass it through the digest sanitiser (masker + withhold) just as digest.build() does.
    raw_report = "\n".join([
        "### Incident report",
        "",
        "#### What happened",
        "",
        f"Account {planted_user} logged into {planted_host} from {planted_ip} using {planted_cred}.",
        "",
        "#### Credentials found",
        "",
        "| Ref | Value |",
        "| --- | --- |",
        f"| K1 | {planted_cred} |",
        "",
    ])

    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-cred")
        banned = digest._Banned({planted_cred, planted_user, planted_host, planted_ip}, set())
        seed_of = {planted_user.lower(): "S1", planted_cred.lower(): "K1"}
        masker = digest._Masker(seed_of, banned, set())
        hosts = {planted_host: "host-1"}
        known = {planted_user: "account", planted_cred: "secret", planted_ip: "ip"}
        sanitised_lines = [
            f"<!-- splunktego:{ps} -->",
            f"## Investigation {ps}",
            "",
            "Digest builder: app commit abcdef1; report version 15.",
            "",
        ] + [masker.values(line, hosts, known, set()) for line in raw_report.splitlines()]
        sanitised_lines = digest.withhold(
            sanitised_lines,
            values={planted_cred, planted_user, planted_host, planted_ip},
            names=set(),
        )
        body = "\n".join(sanitised_lines) + "\n"
        _queue_investigation(st, ps, body, "h-cred")

        gh = _make_gh(gh_server)
        res = github.post_pending(st, gh, pause_s=0)
        assert res == {"posted": 1, "failed": 0}
    finally:
        st.close()

    # Verify files were uploaded under investigations/<ps>/
    expected_prefix = f"investigations/{ps}/"
    uploaded = {k: v["text"] for k, v in mock_github.STATE["files"].items() if k.startswith(expected_prefix)}
    assert f"{expected_prefix}incident_report.html" in uploaded
    assert f"{expected_prefix}incident_report.md" in uploaded
    assert f"{expected_prefix}digest.md" in uploaded

    issue = next(iter(mock_github.STATE["issues"].values()))
    all_payloads = list(uploaded.values()) + [issue["body"]] + list(issue["comments"])
    for secret in (planted_cred, planted_host, planted_user, planted_ip):
        for payload in all_payloads:
            assert secret not in payload, f"Leaked {secret!r} in published payload"


def test_unchanged_content_skips_upload_and_posts_no_comment(tmp_path, gh_server):
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-same")
        body = _sample_digest(ps)
        _queue_investigation(st, ps, body, "h-same-1")

        gh = _make_gh(gh_server)
        res1 = github.post_pending(st, gh, pause_s=0)
        assert res1 == {"posted": 1, "failed": 0}
        first_puts = [r for r in mock_github.STATE["requests"] if r["method"] == "PUT"]
        assert len(first_puts) == 3

        # Re-queue the exact same body as pending (simulating a second run with unchanged content)
        _queue_investigation(st, ps, body, "h-same-2")
        mock_github.STATE["requests"].clear()

        res2 = github.post_pending(st, gh, pause_s=0)
        assert res2 == {"posted": 1, "failed": 0}
    finally:
        st.close()

    second_puts = [r for r in mock_github.STATE["requests"] if r["method"] == "PUT"]
    assert second_puts == [], f"Expected 0 PUTs when content is unchanged, got {len(second_puts)}"
    issue = next(iter(mock_github.STATE["issues"].values()))
    assert issue["comments"] == [], f"Expected 0 comments when content is unchanged, got {issue['comments']}"


def test_changed_content_puts_changed_files_and_posts_one_comment(tmp_path, gh_server):
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-change")
        body1 = _sample_digest(ps, "**Key figures**: 1 high-severity episode.")
        _queue_investigation(st, ps, body1, "h-change-1")

        gh = _make_gh(gh_server)
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}

        # Second run with changed report content
        body2 = _sample_digest(ps, "**Key figures**: 2 high-severity episodes.")
        _queue_investigation(st, ps, body2, "h-change-2")
        mock_github.STATE["requests"].clear()

        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
    finally:
        st.close()

    puts = [r for r in mock_github.STATE["requests"] if r["method"] == "PUT"]
    assert len(puts) == 3
    for req in puts:
        assert req["body"].get("sha"), "In-place update must pass current file sha"
    issue = next(iter(mock_github.STATE["issues"].values()))
    assert len(issue["comments"]) == 1
    assert f"investigations/{ps}/incident_report.html" in issue["comments"][0]


@pytest.mark.parametrize("fail_code", [403, 422, 500])
def test_upload_failure_falls_back_to_issue_text_and_logs_reason(tmp_path, gh_server, fail_code):
    st = open_sources(tmp_path)
    logs: list[str] = []
    try:
        ps = st.pseudonym("investigation", f"case-fail-{fail_code}")
        body = _sample_digest(ps)
        _queue_investigation(st, ps, body, f"h-fail-{fail_code}")

        mock_github.STATE["fail_contents"] = fail_code
        gh = _make_gh(gh_server)
        res = github.post_pending(st, gh, pause_s=0, log=logs.append)
        assert res == {"posted": 0, "failed": 1}
        assert len(st.outbox(["pending"])) == 1
        assert st.get_meta(f"delivery:sent:{ps}") == "summary"
    finally:
        st.close()

    issue = next(iter(mock_github.STATE["issues"].values()))
    assert "### What happened" in issue["body"]
    assert any("falling back" in m.lower() or "skipped" in m.lower() for m in logs)


def test_oversized_file_splits_into_numbered_parts(tmp_path, gh_server, monkeypatch):
    monkeypatch.setattr(github, "FILE_MAX_BYTES", 400)
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-big")
        long_lines = "\n".join(f"- Finding line {i}: " + ("x" * 60) for i in range(20))
        body = _sample_digest(ps, long_lines)
        _queue_investigation(st, ps, body, "h-big")

        gh = _make_gh(gh_server)
        res = github.post_pending(st, gh, pause_s=0)
        assert res == {"posted": 1, "failed": 0}
    finally:
        st.close()

    part_keys = sorted(k for k in mock_github.STATE["files"] if ".part" in k)
    assert len(part_keys) >= 2
    digest_parts = sorted(
        (k for k in mock_github.STATE["files"] if k.startswith(f"investigations/{ps}/digest.part")),
        key=lambda k: int(k.rsplit(".part", 1)[1].split(".")[0]),
    )
    assert len(digest_parts) >= 2
    rejoined = "".join(mock_github.STATE["files"][k]["text"] for k in digest_parts)
    assert rejoined == body
    issue = next(iter(mock_github.STATE["issues"].values()))
    assert digest_parts[0] in issue["body"]


def test_retry_after_transient_edit_failure_reconciles_issue_and_posts_one_note(tmp_path, gh_server, monkeypatch):
    """Audit #202: transient edit_issue failure after PUTs must still PATCH and post one note on retry."""
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-retry-edit")
        body1 = _sample_digest(ps, "**Key figures**: 1 high-severity episode.")
        _queue_investigation(st, ps, body1, "h-retry-1")

        gh = _make_gh(gh_server)
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}

        body2 = _sample_digest(ps, "**Key figures**: 2 high-severity episodes.")
        _queue_investigation(st, ps, body2, "h-retry-2")
        mock_github.STATE["requests"].clear()

        real_edit = gh.edit_issue
        calls = {"n": 0}

        def flaky_edit(number, body, *, strict=False):
            calls["n"] += 1
            if calls["n"] == 1:
                raise github.PostError("GitHub error 502", status=502)
            return real_edit(number, body, strict=strict)

        monkeypatch.setattr(gh, "edit_issue", flaky_edit)
        res_fail = github.post_pending(st, gh, pause_s=0)
        assert res_fail == {"posted": 0, "failed": 1}
        assert len(st.outbox(["pending"])) == 1
        issue = next(iter(mock_github.STATE["issues"].values()))
        assert "1 high-severity episode." in issue["body"]
        assert issue["comments"] == []

        # Retry: blobs already match (0 PUTs), yet issue body must be reconciled and 1 note posted.
        mock_github.STATE["requests"].clear()
        res_ok = github.post_pending(st, gh, pause_s=0)
        assert res_ok == {"posted": 1, "failed": 0}
        assert st.outbox(["pending"]) == []
        retry_puts = [r for r in mock_github.STATE["requests"] if r["method"] == "PUT"]
        assert retry_puts == []
        issue = next(iter(mock_github.STATE["issues"].values()))
        assert "2 high-severity episodes." in issue["body"]
        assert len(issue["comments"]) == 1
        assert "/blob/HEAD/" not in issue["body"]
        assert "/blob/HEAD/" not in issue["comments"][0]

        # Re-queueing the same generation again must do 0 PUTs, 0 PATCHes, 0 new comments.
        _queue_investigation(st, ps, body2, "h-retry-2b")
        mock_github.STATE["requests"].clear()
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
        assert [r for r in mock_github.STATE["requests"] if r["method"] in ("PUT", "PATCH")] == []
        assert len(issue["comments"]) == 1
    finally:
        st.close()


def test_fallback_unchanged_requeue_suppresses_duplicate_comments(tmp_path, gh_server):
    """Audit #202: persistent upload error with unchanged content must not spam repeated comments."""
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-fb-dedup")
        body1 = _sample_digest(ps, "**Key figures**: 1 high-severity episode.")
        _queue_investigation(st, ps, body1, "h-fb-1")

        gh = _make_gh(gh_server)
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}

        body2 = _sample_digest(ps, "**Key figures**: 2 high-severity episodes.")
        _queue_investigation(st, ps, body2, "h-fb-2")
        mock_github.STATE["fail_contents"] = 500
        github.post_pending(st, gh, pause_s=0)
        issue = next(iter(mock_github.STATE["issues"].values()))
        assert "2 high-severity episodes." in issue["body"]
        assert len(issue["comments"]) == 1

        # Second attempt (still pending or requeued) with same content under persistent upload error.
        _queue_investigation(st, ps, body2, "h-fb-2b")
        mock_github.STATE["requests"].clear()
        github.post_pending(st, gh, pause_s=0)
        assert len(issue["comments"]) == 1
        assert [r for r in mock_github.STATE["requests"] if r["method"] == "PATCH"] == []
    finally:
        st.close()


def test_fallback_marks_summary_and_retries_full_files_when_upload_recovers(tmp_path, gh_server):
    """Audit #203: fallback summary leaves entry pending so full files are uploaded once uploads recover."""
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-fb-recover")
        body = _sample_digest(ps, "**Key figures**: 3 high-severity episodes.")
        _queue_investigation(st, ps, body, "h-fb-rec-1")

        mock_github.STATE["fail_contents"] = 500
        gh = _make_gh(gh_server)
        res1 = github.post_pending(st, gh, pause_s=0)
        assert res1 == {"posted": 0, "failed": 1}
        assert len(st.outbox(["pending"])) == 1
        assert st.get_meta(f"delivery:sent:{ps}") == "summary"
        issue = next(iter(mock_github.STATE["issues"].values()))
        assert "3 high-severity episodes." in issue["body"]

        # Uploads recover: full files are uploaded, issue body updated to links, entry marked posted.
        mock_github.STATE["fail_contents"] = None
        res2 = github.post_pending(st, gh, pause_s=0)
        assert res2 == {"posted": 1, "failed": 0}
        assert st.outbox(["pending"]) == []
        assert st.get_meta(f"delivery:sent:{ps}") == "report"
        assert f"investigations/{ps}/digest.md" in mock_github.STATE["files"]
        assert f"investigations/{ps}/incident_report.html" in issue["body"]
        assert len(issue["comments"]) == 0
    finally:
        st.close()


def test_many_file_parts_uses_bounded_manifest_link_without_overflow(tmp_path, gh_server, monkeypatch):
    """Audit #203: many file parts must not overflow the issue body or update comment; link a manifest."""
    monkeypatch.setattr(github, "FILE_MAX_BYTES", 200)
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-many-parts")
        long_lines = "\n".join(f"- Finding line {i:04d}: " + ("a" * 80) for i in range(80))
        body1 = _sample_digest(ps, long_lines)
        _queue_investigation(st, ps, body1, "h-many-1")

        gh = _make_gh(gh_server)
        res1 = github.post_pending(st, gh, pause_s=0)
        assert res1 == {"posted": 1, "failed": 0}

        issue = next(iter(mock_github.STATE["issues"].values()))
        assert len(issue["body"]) <= github.PART_CHARS
        manifest_key = f"investigations/{ps}/manifest.md"
        assert manifest_key in mock_github.STATE["files"]
        assert "manifest.md" in issue["body"]

        digest_parts = sorted(
            (k for k in mock_github.STATE["files"] if k.startswith(f"investigations/{ps}/digest.part")),
            key=lambda k: int(k.rsplit(".part", 1)[1].split(".")[0]),
        )
        assert len(digest_parts) >= 40
        assert "".join(mock_github.STATE["files"][k]["text"] for k in digest_parts) == body1
        manifest_text = mock_github.STATE["files"][manifest_key]["text"]
        assert digest_parts[0].rsplit("/", 1)[1] in manifest_text
        assert digest_parts[-1].rsplit("/", 1)[1] in manifest_text

        # Second run with changed content also keeps update comment bounded.
        body2 = _sample_digest(ps, long_lines + "\n- Extra finding line.")
        _queue_investigation(st, ps, body2, "h-many-2")
        res2 = github.post_pending(st, gh, pause_s=0)
        assert res2 == {"posted": 1, "failed": 0}
        assert len(issue["body"]) <= github.PART_CHARS
        assert len(issue["comments"]) == 1
        assert len(issue["comments"][0]) <= github.PART_CHARS
        assert "manifest.md" in issue["comments"][0]
    finally:
        st.close()


def test_existing_issue_fallback_then_files_recovery_posts_one_comment(tmp_path, gh_server):
    """Audit #202 (A7): existing issue + changed digest + upload failure -> retry succeeds must post 0 -> 1 -> 1 comments."""
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-a7-mode")
        body1 = _sample_digest(ps, "**Key figures**: 1 high-severity episode.")
        _queue_investigation(st, ps, body1, "h-a7-1")

        gh = _make_gh(gh_server)
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
        issue = next(iter(mock_github.STATE["issues"].values()))
        assert len(issue["comments"]) == 0

        # Changed digest with upload failure -> fallback body + 1 comment.
        body2 = _sample_digest(ps, "**Key figures**: 2 high-severity episodes.")
        _queue_investigation(st, ps, body2, "h-a7-2")
        mock_github.STATE["fail_contents"] = 500
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 0, "failed": 1}
        assert len(issue["comments"]) == 1
        assert "2 high-severity episodes." in issue["body"]

        # Retry succeeds -> files uploaded, body PATCHed to files mode, NO second comment.
        mock_github.STATE["fail_contents"] = None
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
        assert f"investigations/{ps}/incident_report.html" in issue["body"]
        assert len(issue["comments"]) == 1
    finally:
        st.close()


def test_unchanged_unavailable_notice_not_repeated(tmp_path, gh_server):
    """Audit #202 (A7): unchanged 'report unavailable' notice must not spam duplicate comments."""
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-unavail")
        body1 = _sample_digest(ps, "**Key figures**: 1 high-severity episode.")
        _queue_investigation(st, ps, body1, "h-unavail-1")

        gh = _make_gh(gh_server)
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
        issue = next(iter(mock_github.STATE["issues"].values()))
        assert len(issue["comments"]) == 0

        unavail = "\n".join([
            f"<!-- splunktego:{ps} -->",
            f"## Investigation {ps}",
            "",
            "Digest builder: app commit abcdef1; report version 15.",
            "",
        ])
        _queue_investigation(st, ps, unavail, "h-unavail-2")
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
        assert len(issue["comments"]) == 1

        _queue_investigation(st, ps, unavail, "h-unavail-3")
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
        assert len(issue["comments"]) == 1
    finally:
        st.close()


def test_files_mode_issue_body_is_short_what_happened_and_links_only(tmp_path, gh_server):
    """Owner request: files-mode issue body has heading, version, counts, What happened, and links only."""
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-short-body")
        cov_line = "- Unread: actions 2; old-limit 0; invalid-encoding 2; error 0; not-read 0; lacking 0"
        body = _sample_digest(ps, "**Key figures**: 1 high-severity episode.") + cov_line + "\n"
        _queue_investigation(st, ps, body, "h-short-1")

        gh = _make_gh(gh_server)
        assert github.post_pending(st, gh, pause_s=0) == {"posted": 1, "failed": 0}
        issue = next(iter(mock_github.STATE["issues"].values()))
        ibody = issue["body"]
        assert f"## Investigation {ps}" in ibody
        assert "Digest builder: app commit abcdef1; report version 15." in ibody
        assert cov_line in ibody
        assert "### What happened" in ibody
        assert f"investigations/{ps}/incident_report.html" in ibody
        assert "### Workspace Triage & Compromise Assessment" not in ibody
        assert "### Credentials found" not in ibody
        assert "### Timeline and episodes" not in ibody
        assert len(ibody) < github.PART_CHARS // 2
    finally:
        st.close()
