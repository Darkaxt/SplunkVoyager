"""
Q4: post outbox entries as shape-only GitHub issues, through the configured proxy (Basic authentication).

    python -m voyager.sources.github --data-dir DATA --post --repo owner/name [--proxy-url URL --proxy-user U]

One issue per source, found by the hidden marker `<!-- splunktego:<pseudonym> -->` (the issue number is also kept
locally); a changed shape becomes a comment. Bodies longer than one GitHub comment are split at line ends across
comments, never cut. A pause separates issue creations, and 403/429 replies wait for `Retry-After` (up to 900 s;
longer leaves the rest pending), or a minute for a rate limit that names no wait. A failed post leaves its entry pending, with a category as the reason, for the
next run. The token travels only in the Authorization header and the proxy password only in the proxy URL given
to `requests`; error texts are never stored or logged, only categories.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests


API = "https://api.github.com"
TIMEOUT_S = 30
RETRY_CAP_S = 900
PAGE = 100                               # issues per listing page (GitHub's largest)
REASON_CHARS = 300                       # of GitHub's words kept with a refused entry
_MARKER = re.compile(r"<!-- splunktego:([A-Za-z0-9_-]+) -->")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
PART_CHARS = 60_000                      # GitHub takes 65,536 per body; room for the continuation line
FILE_MAX_BYTES = 700_000                 # UTF-8 bytes per repo file; base64 stays under GitHub's 1 MiB contents threshold
CONTINUED = "<!-- splunktego:continued -->\n"
COVERAGE_LABEL = "coverage:"             # the share of events the family reads, in V7 bands
COVERAGE_LABELS = frozenset({f"{COVERAGE_LABEL}80-100", f"{COVERAGE_LABEL}50-79", f"{COVERAGE_LABEL}0-49"})
FAMILY_LABEL = "family:"                 # M3: issue labels, so unsupported sources list themselves
ANALYZER_LABEL = "analyzer:"             # M0: whether the source's family has a compatible analyzer
ANALYZER_LABELS = frozenset({f"{ANALYZER_LABEL}yes", f"{ANALYZER_LABEL}none"})
SOURCE_PREFIX = "st-"
MAX_LABEL_SYNC_ATTEMPTS = 5
UNSUPPORTED = "unsupported"


class PostError(Exception):
    """`category` is safe to store and show; `stop` means later entries would fail the same way."""

    def __init__(self, category: str, stop: bool = False, status: int = 0):
        super().__init__(category)
        self.category, self.stop, self.status = category, stop, status


def proxy_url_with(proxy_url: str, user: str, password: str) -> str:
    u = urlsplit(proxy_url)
    auth = f"{quote(user, safe='')}:{quote(password or '', safe='')}@" if user else ""
    return f"{u.scheme}://{auth}{u.netloc}"


class GitHub:
    def __init__(self, repo, token, proxy_url="", proxy_user="", proxy_password="", base=None, sleep=time.sleep):
        self.repo, self.base, self.sleep = repo, (base or API).rstrip("/"), sleep
        self._secrets = [x for x in (token, proxy_password, proxy_user) if x]   # never in a stored reason
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Voyager-source-reporting"})
        if proxy_url:
            p = proxy_url_with(proxy_url, proxy_user, proxy_password)
            self.s.proxies = {"http": p, "https": p}
            self.s.trust_env = False                       # the configured proxy, not the environment's

    def _call(self, method, path, *, strict=False, **kw):
        if strict:
            kw["allow_redirects"] = False
        for _ in range(4):
            try:
                r = self.s.request(method, self.base + path, timeout=TIMEOUT_S, **kw)
            except requests.exceptions.ProxyError as e:
                if "407" in repr(e):                       # inspected, never stored
                    raise PostError("proxy credentials rejected", stop=True, status=407) from None
                raise PostError("network: could not connect", stop=True) from None
            except requests.exceptions.Timeout:
                raise PostError("network: timed out", stop=True) from None
            except requests.exceptions.RequestException:
                raise PostError("network: could not connect", stop=True) from None
            if r.status_code in (403, 429):
                wait = self._wait(r)
                if wait is not None:
                    if wait > RETRY_CAP_S:
                        raise PostError(f"rate limited: GitHub asks to wait {wait} s", stop=True, status=r.status_code)
                    self.sleep(wait)
                    continue
            if strict and not 200 <= r.status_code < 300 and r.status_code < 400:
                raise PostError("unexpected GitHub response", status=r.status_code)
            if r.status_code >= 400:
                raise self._error(r.status_code, self._reason(r))
            try:
                return r.json()
            except ValueError:
                return None
        raise PostError("rate limited: still limited after waiting", stop=True)

    @staticmethod
    def _wait(r):
        if r.headers.get("Retry-After", "").strip().isdigit():
            return int(r.headers["Retry-After"])
        if r.headers.get("x-ratelimit-remaining") == "0" and r.headers.get("x-ratelimit-reset", "").isdigit():
            return max(1, int(r.headers["x-ratelimit-reset"]) - int(time.time()))
        if r.status_code == 429:
            return 60
        try:                    # GitHub's secondary limit may say so in the message only: wait at least a minute
            said = str((r.json() or {}).get("message") or "")
        except (ValueError, AttributeError):
            said = ""
        if "rate limit" in said.lower():
            return 60
        return None

    def _reason(self, r) -> str:
        """GitHub's own words for a refusal (its message and each error's), as one plain line without secrets."""
        try:
            j = r.json()
        except ValueError:
            return ""
        if not isinstance(j, dict):
            return ""
        said = [j.get("message")] + [e.get("message") or e.get("code") for e in j.get("errors") or []
                                     if isinstance(e, dict)]
        text = "; ".join(str(x) for x in said if x)
        for secret in self._secrets:
            text = text.replace(secret, "[hidden]")
        return " ".join(_CONTROL.sub(" ", text).split())[:REASON_CHARS]

    @staticmethod
    def _error(status, reason=""):
        if status == 422:
            return PostError("GitHub refused the request" + (f": {reason}" if reason else ""), status=422)
        return {401: PostError("token rejected", stop=True, status=401),
                403: PostError("the token may not do this (it needs Issues: read and write)", stop=True, status=403),
                404: PostError("repository not found, or the token has no access", stop=True, status=404),
                407: PostError("proxy credentials rejected", stop=True, status=407)}.get(
            status, PostError(f"GitHub error {status}", status=status))

    def repo_info(self, *, strict=False):
        return self._call("GET", f"/repos/{self.repo}", strict=strict)

    def issues(self, *, strict=False):
        for page in range(1, sys.maxsize):
            rows = self._call("GET", f"/repos/{self.repo}/issues", strict=strict, params={
                "state": "all", "sort": "created", "direction": "asc", "per_page": PAGE, "page": page})
            if strict and not isinstance(rows, list):
                raise PostError("invalid GitHub issue listing")
            rows = rows or []
            yield from (row for row in rows if isinstance(row, dict) and "pull_request" not in row)
            if len(rows) < PAGE:
                return

    def issue_numbers(self) -> dict:
        """Pseudonym -> number of its oldest issue, open or closed. The search API needs additional access."""
        found = {}
        for it in self.issues():
            for ps in _MARKER.findall(it.get("body") or ""):
                found.setdefault(ps, int(it["number"]))
        return found

    def create_issue_info(self, title: str, body: str, *, strict=False):
        return self._call("POST", f"/repos/{self.repo}/issues", strict=strict, json={"title": title, "body": body})

    def create_issue(self, title: str, body: str) -> int:
        return int(self.create_issue_info(title, body)["number"])

    def edit_issue(self, number: int, body: str, *, strict=False):
        return self._call("PATCH", f"/repos/{self.repo}/issues/{int(number)}", strict=strict, json={"body": body})

    def issue_info(self, number: int, *, strict=False) -> dict:
        return self._call("GET", f"/repos/{self.repo}/issues/{int(number)}", strict=strict) or {}

    def labels(self, number: int) -> list:
        return [str(x.get("name")) for x in self.issue_info(number).get("labels") or [] if isinstance(x, dict)]

    def add_labels(self, number: int, names: list, *, strict: bool = False):
        self._call("POST", f"/repos/{self.repo}/issues/{int(number)}/labels", strict=strict,
                   json={"labels": list(names)})

    def remove_label(self, number: int, name: str, *, strict: bool = False):
        try:
            self._call("DELETE", f"/repos/{self.repo}/issues/{int(number)}/labels/{quote(name, safe='')}",
                       strict=strict)
        except PostError as x:
            if strict or x.status != 404:
                raise

    def comment(self, number: int, body: str):
        self._call("POST", f"/repos/{self.repo}/issues/{int(number)}/comments", json={"body": body})

    def put_file(self, path: str, text: str, message: str) -> str:
        """Write one file of the repository (the contents API, one commit). Returns the commit's sha,
        or '' when the remote file already has the exact same content hash (upload skipped)."""
        url = f"/repos/{self.repo}/contents/{quote(path)}"
        raw = text.encode("utf-8")
        try:
            sha = (self._call("GET", url) or {}).get("sha")
        except PostError as x:
            if x.status != 404:
                raise
            sha = None
        if sha and sha in (_git_blob_sha(raw), hashlib.sha1(raw).hexdigest()):
            return ""
        payload = {"message": message, "content": base64.b64encode(raw).decode("ascii")}
        if sha:
            payload["sha"] = sha
        return str(((self._call("PUT", url, json=payload) or {}).get("commit") or {}).get("sha") or "")


def _git_blob_sha(raw: bytes) -> str:
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()


def split_file_parts(name: str, text: str, max_bytes: int = FILE_MAX_BYTES) -> list[tuple[str, str]]:
    """Split a file over `max_bytes` (UTF-8) at line boundaries into numbered parts; nothing dropped."""
    if len(text.encode("utf-8")) <= max_bytes:
        return [(name, text)]
    chunks, cur, cur_b = [], [], 0
    for line in text.splitlines(keepends=True):
        lb = len(line.encode("utf-8"))
        if lb > max_bytes:
            if cur:
                chunks.append("".join(cur))
                cur, cur_b = [], 0
            part_chars, part_b = [], 0
            for ch in line:
                cb = len(ch.encode("utf-8"))
                if part_b + cb > max_bytes and part_chars:
                    chunks.append("".join(part_chars))
                    part_chars, part_b = [], 0
                part_chars.append(ch)
                part_b += cb
            if part_chars:
                cur, cur_b = part_chars, part_b
            continue
        if cur_b + lb > max_bytes and cur:
            chunks.append("".join(cur))
            cur, cur_b = [], 0
        cur.append(line)
        cur_b += lb
    if cur or not chunks:
        chunks.append("".join(cur))
    stem, dot, ext = name.rpartition(".")
    return [(f"{stem}.part{i}.{ext}" if dot else f"{name}.part{i}", chunk)
            for i, chunk in enumerate(chunks, 1)]


def split_body(body: str) -> list:
    """Parts of at most PART_CHARS (+ the continuation line), split at line ends; their text joins back whole."""
    parts, cur = [], ""
    for line in body.splitlines(keepends=True):
        while len(line) > PART_CHARS:                      # one giant line: split it too, still nothing dropped
            if cur:
                parts.append(cur)
                cur = ""
            parts.append(line[:PART_CHARS])
            line = line[PART_CHARS:]
        if len(cur) + len(line) > PART_CHARS:
            parts.append(cur)
            cur = ""
        cur += line
    if cur or not parts:
        parts.append(cur)
    return [parts[0]] + [CONTINUED + p for p in parts[1:]]


def strip_continued(part: str) -> str:
    return part[len(CONTINUED):] if part.startswith(CONTINUED) else part


def _known_family(name) -> str | None:
    if not isinstance(name, str) or not name:
        return None
    from voyager import families
    return name if families.get(name) is not None else None


def family_label(name) -> str:
    known = _known_family(name)
    return f"{FAMILY_LABEL}{known}" if known else UNSUPPORTED


def analyzer_label(name) -> str:
    """Whether the source's family currently has at least one compatible analyzer."""
    known = _known_family(name)
    from voyager.families import ledger
    return f"{ANALYZER_LABEL}{'yes' if known and ledger.is_analyzed(known) else 'none'}"


def coverage_label(share) -> str | None:
    """The V7 bands of the share of events read: 80% is the bar, 50% the family detection threshold."""
    if share is None:
        return None
    pct = round(share * 100, 2)
    return f"{COVERAGE_LABEL}{'80-100' if pct >= 80 else '50-79' if pct >= 50 else '0-49'}"


def _owned_family_labels() -> frozenset[str]:
    from voyager import families
    return frozenset({UNSUPPORTED, *(f"{FAMILY_LABEL}{f.name}" for f in families.FAMILIES)})


def _ours(label: str) -> bool:
    return label in ANALYZER_LABELS or label in COVERAGE_LABELS or label in _owned_family_labels()


def _is_source_st(ps) -> bool:
    return isinstance(ps, str) and ps.startswith(SOURCE_PREFIX)


def _issue_matches_source(info, ps: str) -> bool:
    if not isinstance(info, dict) or "pull_request" in info:
        return False
    if info.get("title") != f"Source {ps}":
        return False
    body = info.get("body")
    return isinstance(body, str) and body.partition("\n")[0].removesuffix("\r") == f"<!-- splunktego:{ps} -->"


def _labels_from_info(info: dict) -> list[str]:
    return [str(x.get("name")) for x in info.get("labels") or [] if isinstance(x, dict) and x.get("name")]


def _source_want_labels(store, ps: str, name, *, full: bool) -> list[str]:
    if not full:
        return [analyzer_label(name)]
    return [x for x in (family_label(name), coverage_label(store.coverage_of(ps)), analyzer_label(name)) if x]


def _cur_analyzer_state() -> dict[str, bool]:
    from voyager import families
    from voyager.families import ledger
    return {f.name: ledger.is_analyzed(f.name) for f in families.FAMILIES}


def _load_json_meta(store, key: str) -> dict | None:
    raw = store.get_meta(key)
    if not raw:
        return None
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else None
    except ValueError:
        return None


def _load_pending(store) -> dict[str, dict]:
    raw = _load_json_meta(store, "analyzer_labels_pending") or {}
    out = {}
    for ps, info in raw.items():
        if not _is_source_st(ps) or not isinstance(info, dict):
            continue
        try:
            issue = int(info["issue"])
            attempts = int(info.get("attempts") or 0)
        except (KeyError, TypeError, ValueError):
            continue
        if issue <= 0 or attempts < 0 or attempts >= MAX_LABEL_SYNC_ATTEMPTS:
            continue
        out[ps] = {"issue": issue, "attempts": attempts, "full": bool(info.get("full"))}
    return out


def _save_pending(store, pending: dict[str, dict]) -> None:
    store.set_meta("analyzer_labels_pending", json.dumps(pending, sort_keys=True))


def _enqueue_label_retry(store, ps: str, number: int, *, full: bool = False) -> None:
    if not _is_source_st(ps):
        return
    pending = _load_pending(store)
    prev = pending.get(ps) or {}
    pending[ps] = {
        "issue": int(number),
        "attempts": 0,
        "full": bool(full or prev.get("full")),
    }
    _save_pending(store, pending)


def _clear_label_retry(store, ps: str) -> None:
    pending = _load_pending(store)
    if ps in pending:
        pending.pop(ps, None)
        _save_pending(store, pending)


def _changed_families(prev: dict | None, cur: dict[str, bool]) -> set[str] | None:
    if prev is None:
        return None
    changed = {name for name, val in cur.items() if prev.get(name) != val}
    changed |= {name for name in prev if name not in cur}
    return changed


def _delta_sources(store, changed: set[str] | None) -> list[tuple[str, int]]:
    rows = store.db.execute(
        "SELECT pseudonym, issue FROM reports WHERE issue IS NOT NULL ORDER BY issue"
    ).fetchall()
    out = []
    for ps, number in rows:
        if not _is_source_st(ps):
            continue
        name = store.family_of(ps)
        if name is False:
            continue
        if changed is not None and _known_family(name) not in changed:
            continue
        out.append((ps, int(number)))
    return out


INVESTIGATION = "inv"                 # F4: an investigation's digest (voyager/sources/digest.py)
INVESTIGATION_LABEL = "investigation"


def issue_kind(ps: str) -> str:
    return "Investigation" if ps.startswith(INVESTIGATION + "-") else "Source"


def set_investigation_label(gh: GitHub, ps: str, number: int, log, _stopped=None) -> None:
    """F4: an investigation's issue carries the label `investigation`. A failure is logged and the post stands."""
    try:
        if INVESTIGATION_LABEL not in gh.labels(number):
            gh.add_labels(number, [INVESTIGATION_LABEL])
    except PostError as x:
        if _stopped is not None and x.stop:
            _stopped.append(True)
        log(f"{ps}: issue #{number} posted, its label not set ({x.category})")


def set_family_label(store, gh: GitHub, ps: str, number: int, log, _stopped=None) -> bool:
    """M3/M0: the issue's labels say which family read the source (`family:http`), or `unsupported`, how much of
    it (`coverage:80-100`), and whether a compatible analyzer covers it (`analyzer:yes` / `analyzer:none`); earlier
    owned labels go after desired ones are added, labels set by hand stay. A failure is logged, queued for retry,
    and the post stands. Returns True on success."""
    if not _is_source_st(ps):
        return True
    name = store.family_of(ps)
    if name is False:
        return True
    want = _source_want_labels(store, ps, name, full=True)
    try:
        info = gh.issue_info(number, strict=True)
        if not _issue_matches_source(info, ps):
            log(f"{ps}: issue #{number} skipped for labelling (not a matching Source issue)")
            _clear_label_retry(store, ps)
            return False
        have = _labels_from_info(info)
        missing = [x for x in want if x not in have]
        stale = [old for old in have if old not in want and _ours(old)]
        if missing:
            gh.add_labels(number, missing, strict=True)
        for old in stale:
            gh.remove_label(number, old, strict=True)
        _clear_label_retry(store, ps)
        return True
    except PostError as x:
        _enqueue_label_retry(store, ps, number, full=True)
        if _stopped is not None and x.stop:
            _stopped.append(True)
        log(f"{ps}: issue #{number} posted, its label not set ({x.category})")
        return False


def analyzer_labels_need_sync(store) -> bool:
    """Whether any existing `st-*` Source issue needs an analyzer/label sync or has a pending bounded retry."""
    if _load_pending(store):
        return True
    cur = _cur_analyzer_state()
    prev = _load_json_meta(store, "analyzer_labels_state")
    changed = _changed_families(prev, cur)
    if changed is not None and not changed:
        return False
    return bool(_delta_sources(store, changed))


def sync_analyzer_labels(store, gh: GitHub, pause_s: float = 0, log=None) -> dict:
    """Per-family delta and bounded-retry sync of `analyzer:yes` / `analyzer:none` on verified `st-*` issues.

    Runs zero GitHub calls when `analyzer_labels_state` matches and `analyzer_labels_pending` is empty.
    Never follows redirects, never removes non-owned labels, and never forgets issue bindings on error.
    """
    log = log or (lambda m: None)
    cur = _cur_analyzer_state()
    prev = _load_json_meta(store, "analyzer_labels_state")
    changed = _changed_families(prev, cur)
    pending = _load_pending(store)

    if changed is None or changed:
        for ps, number in _delta_sources(store, changed):
            prev_item = pending.get(ps) or {}
            pending[ps] = {"issue": int(number), "attempts": 0, "full": bool(prev_item.get("full"))}
        _save_pending(store, pending)
        store.set_meta("analyzer_labels_state", json.dumps(cur, sort_keys=True))

    if not pending:
        return {"synced": 0, "failed": 0, "skipped": True}

    synced = failed = tried = 0
    items = sorted(pending.items(), key=lambda kv: (kv[1]["issue"], kv[0]))
    for ps, entry in items:
        number = store.issue_of(ps)
        name = store.family_of(ps) if number is not None else False
        if number is None or name is False or not _is_source_st(ps):
            pending.pop(ps, None)
            _save_pending(store, pending)
            continue
        full = bool(entry.get("full"))
        want = _source_want_labels(store, ps, name, full=full)
        if tried and pause_s:
            gh.sleep(pause_s)
        tried += 1
        try:
            info = gh.issue_info(int(number), strict=True)
            if not _issue_matches_source(info, ps):
                log(f"{ps}: issue #{number} skipped for analyzer label sync (not a matching Source issue)")
                pending.pop(ps, None)
                _save_pending(store, pending)
                continue
            have = _labels_from_info(info)
            missing = [x for x in want if x not in have]
            if full:
                stale = [old for old in have if old not in want and _ours(old)]
            else:
                stale = [old for old in have if old not in want and old in ANALYZER_LABELS]
            if missing:
                gh.add_labels(int(number), missing, strict=True)
            for old in stale:
                gh.remove_label(int(number), old, strict=True)
            pending.pop(ps, None)
            _save_pending(store, pending)
            if missing or stale:
                synced += 1
        except PostError as x:
            attempts = entry["attempts"] + 1
            if attempts >= MAX_LABEL_SYNC_ATTEMPTS:
                pending.pop(ps, None)
                log(f"{ps}: issue #{number} analyzer label sync gave up after "
                    f"{MAX_LABEL_SYNC_ATTEMPTS} attempts ({x.category})")
            else:
                pending[ps] = {"issue": int(number), "attempts": attempts, "full": full}
                log(f"{ps}: issue #{number} analyzer label sync failed ({x.category})")
            _save_pending(store, pending)
            failed += 1
            if x.stop:
                break
    return {"synced": synced, "failed": failed, "skipped": False}


REPORT_FILES = ("incident_report.html", "incident_report.md", "digest.md")
_REPORT_UNAVAILABLE = "Report unavailable: this digest does not contain an incident report."
_LINKS_MAX_CHARS = 8_000


def _issue_summary(short, sections):
    """Keep the opening readable even when a whole section exceeds the issue limit."""
    omitted = "\n\n*Issue summary: some report detail was omitted.*"
    budget = PART_CHARS - len(omitted) - 1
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


def _load_inv_pub_state(store, ps: str) -> dict:
    return _load_json_meta(store, f"inv_pub:{ps}") or {}


def _save_inv_pub_state(store, ps: str, state: dict) -> None:
    store.set_meta(f"inv_pub:{ps}", json.dumps(state, sort_keys=True))


def _manifest_markdown(ps: str, generation: str, file_parts: list[tuple[str, str, str]]) -> str:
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


def _publish_investigation_plan(gh: GitHub, ps: str, body: str, log=None, prev_state: dict | None = None) -> dict:
    from voyager.sources import digest, unread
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
        return {
            "text": heading + "\n\n" + _REPORT_UNAVAILABLE + "\n",
            "note": _REPORT_UNAVAILABLE,
            "unavailable": True,
            "files_ok": False,
            "upload_error": "",
            "generation": "",
            "mode": "unavailable",
            "commit": "",
        }
    texts = {"incident_report.html": digest.report_html(md), "incident_report.md": md, "digest.md": body}
    file_parts: list[tuple[str, str, str]] = []
    for name in REPORT_FILES:
        if texts[name]:
            for part_name, part_text in split_file_parts(name, texts[name], FILE_MAX_BYTES):
                file_parts.append((part_name, name, part_text))
    generation = _investigation_generation(file_parts)

    base_labels = {
        "incident_report.html": "report (HTML, download to read)",
        "incident_report.md": "report",
        "digest.md": "whole digest (sources, samples, templates)",
    }
    part_counts = {}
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
        except PostError as x:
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
        "## What happened",
        "## Workspace Triage & Compromise Assessment",
        "## Credentials found",
    ) + (() if files_ok else ("## Timeline and episodes",))
    keep = []
    for want in want_sections:                   # scenario first, then concise non-repeating triage, credentials & timeline
        a = md.find("\n" + want + "\n")
        if a >= 0:
            b = md.find("\n## ", a + 1)
            keep.append("#" + md[a + 1:b if b >= 0 else len(md)].strip())
    opening = heading + "\n\n" + intro
    text = _issue_summary(opening, keep or [report_text])
    if counts and counts not in text.splitlines():
        # Triage may be absent or trimmed to fit the issue. Reserve the line in the opening then.
        text = _issue_summary(opening + "\n\n### Module Coverage\n\n" + counts, keep or [report_text])
    if files_ok:
        if use_manifest:
            count_updated = len(uploaded) or len(file_parts)
            note = f"Updated {count_updated} file(s){f' (commit {sha[:7]})' if sha else ''}: {files_desc}."
        else:
            changed_names = ", ".join(uploaded) if uploaded else ", ".join(p[0] for p in file_parts)
            note = f"Updated {changed_names}{f' (commit {sha[:7]})' if sha else ''}: {files_desc}."
            if len(note) > PART_CHARS:
                folder_url = f"https://github.com/{gh.repo}/tree/{ref}/investigations/{ps}"
                note = f"Updated {len(uploaded) or len(file_parts)} file(s){f' (commit {sha[:7]})' if sha else ''}: [folder]({folder_url})."
    else:
        note = f"Updated sanitized investigation report in issue body above ({len(text):,} chars)."
    return {
        "text": text,
        "note": note,
        "unavailable": False,
        "files_ok": files_ok,
        "upload_error": upload_error,
        "generation": generation,
        "mode": "files" if files_ok else "fallback",
        "commit": sha,
    }


def publish_investigation(gh: GitHub, ps: str, body: str, log=None) -> tuple:
    """Owner, 2026-12-11 & 2026-12-13: an investigation's sanitized copy is published cleanly in ONE issue
    (and as files in the repository when the token allows Contents: write) for LLM evaluation and
    self-improvement — never flooded across dozens of continuation comments.
    Returns (the issue's concise sanitized body, the one-line note of an update or '' if unchanged)."""
    plan = _publish_investigation_plan(gh, ps, body, log=log)
    return plan["text"], plan["note"]


def startup_digests(store, root):
    """Only unattempted investigation entries. Keep errors and other work on their usual retry cadence."""
    from voyager import archive
    rows = store.db.execute("SELECT o.id, o.pseudonym, n.name FROM outbox o JOIN names n USING(pseudonym) "
                            "JOIN profiles p USING(pseudonym) WHERE n.kind='investigation' AND p.source='investigation' "
                            "AND o.status='pending' AND o.reason='' AND o.body<>'' ORDER BY o.id")
    for eid, ps, slug in rows:
        case = Path(root) / slug
        if (ps.startswith(INVESTIGATION + '-') and case.parent == Path(root) and case.name == slug
                and case.resolve() == case and (case / 'investigation.json').is_file() and archive.frozen(case) is None):
            yield {'id': eid, 'pseudonym': ps}


def post_pending(store, gh: GitHub, pause_s: float = 10, log=None, frozen=None, _stopped=None, *,
                 startup_root=None) -> dict:
    """Post every pending entry with a body, oldest first. Returns {"posted", "failed"}. `frozen(slug)`: whether
    that investigation is archived; its digest stays pending, unposted, until it is unarchived."""
    log = log or (lambda m: None)
    from voyager import families
    counts, created, known = {"posted": 0, "failed": 0}, False, None
    stopped = _stopped if _stopped is not None else []
    current, waiting = families.versions(), 0
    entries = (list(startup_digests(store, startup_root)) if startup_root is not None else
               sorted(store.outbox(["pending"]), key=lambda e: e["id"]))
    for e in entries:
        entry = store.entry(e["id"]) or {}
        if startup_root is not None and (entry.get('status') != 'pending' or entry.get('reason')
                                         or entry.get('pseudonym') != e['pseudonym']):
            continue
        body = entry.get("body") or ""
        if not body:
            continue
        if store.stale(e["pseudonym"], current):
            waiting += 1
            continue
        ps, number = e["pseudonym"], None
        if frozen is not None and ps.startswith(INVESTIGATION + "-"):
            name = store.name_of(ps)
            if name and frozen(name[1]):
                continue
        try:
            number = store.issue_of(ps)
            if number is None:
                if known is None:
                    known = gh.issue_numbers()                     # once a run, only when some entry needs it
                number = known.get(ps)
            inv = ps.startswith(INVESTIGATION + "-")
            unavailable = False
            plan = None
            pub_state = _load_inv_pub_state(store, ps) if inv else {}
            if inv:                                        # files, a short body, one note per run
                plan = _publish_investigation_plan(gh, ps, body, log=log, prev_state=pub_state)
                short, note = plan["text"], plan["note"]
                unavailable = plan["unavailable"]
                if plan["files_ok"] and plan["commit"]:
                    pub_state["uploaded_gen"] = plan["generation"]
                    pub_state["uploaded_commit"] = plan["commit"]
                    _save_inv_pub_state(store, ps, pub_state)
                parts = [short]
            else:
                parts = split_body(body)
            if number is not None:
                try:
                    if inv:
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
                            number = None
                        else:
                            if unavailable:
                                # Keep the last readable body and files; post this run's status once.
                                gh.comment(number, short.split("\n", 2)[2].strip())
                            else:
                                same_issue = pub_state.get("issue") == number
                                need_body = not (
                                    same_issue
                                    and pub_state.get("body_gen") == plan["generation"]
                                    and pub_state.get("body_mode") == plan["mode"]
                                )
                                need_note = bool(note) and not (
                                    same_issue
                                    and pub_state.get("noted_gen") == plan["generation"]
                                    and pub_state.get("noted_mode") == plan["mode"]
                                )
                                if need_body:
                                    gh.edit_issue(number, short)
                                    pub_state.update(
                                        issue=number,
                                        body_gen=plan["generation"],
                                        body_mode=plan["mode"],
                                    )
                                    _save_inv_pub_state(store, ps, pub_state)
                                if need_note:
                                    gh.comment(number, note)
                                    pub_state.update(
                                        issue=number,
                                        noted_gen=plan["generation"],
                                        noted_mode=plan["mode"],
                                    )
                                    _save_inv_pub_state(store, ps, pub_state)
                            parts = parts[1:]
                    else:
                        gh.comment(number, parts[0])
                        parts = parts[1:]
                except PostError as x:
                    if x.status not in (404, 410):
                        raise
                    store.forget_issue(ps, number)                 # deleted on GitHub: make a new one
                    if known is not None:
                        known.pop(ps, None)
                    log(f"{ps}: issue #{number} is gone; making a new issue")
                    number = None
            if number is None:
                if created and pause_s:
                    gh.sleep(pause_s)
                number = gh.create_issue(f"{issue_kind(ps)} {ps}", parts[0])
                store.set_issue(e["id"], number)                   # before the comments: a retry reuses it
                if inv and not unavailable:
                    pub_state.update(
                        issue=number,
                        body_gen=plan["generation"],
                        body_mode=plan["mode"],
                        noted_gen=plan["generation"],
                        noted_mode=plan["mode"],
                    )
                    _save_inv_pub_state(store, ps, pub_state)
                if known is not None:
                    known[ps] = number
                created, parts = True, parts[1:]
            for p in parts:
                gh.comment(number, p)
            if ps.startswith(INVESTIGATION + "-"):
                set_investigation_label(gh, ps, number, log, _stopped=stopped)
            else:
                set_family_label(store, gh, ps, number, log, _stopped=stopped)
            if inv and not unavailable and not plan["files_ok"]:
                from voyager.sources import delivery
                reason = f"summary posted; {plan['upload_error']}" if plan["upload_error"] else "summary posted"
                store.set_status(e["id"], "pending", reason, issue=number)
                delivery.note(store, 'sent:' + ps, 'summary')
                counts["failed"] += 1
                log(f"{ps}: fallback summary posted to issue #{number}; files stay pending for retry")
            elif store.mark_posted(e["id"], body, number):
                if inv:
                    from voyager.sources import delivery
                    delivery.note(store, 'sent:' + ps, 'notice' if unavailable else 'report')
                counts["posted"] += 1
                log(f"{ps}: report unavailable notice posted to issue #{number}" if unavailable
                    else f"{ps}: posted to issue #{number}")
            else:
                log(f"{ps}: posted to issue #{number}; a newer shape arrived meanwhile and waits for the next run")
            if stopped:
                break
        except PostError as x:
            store.set_status(e["id"], "pending", x.category, issue=number)
            counts["failed"] += 1
            log(f"{ps}: not posted ({x.category}); it stays pending for the next run")
            if x.stop:
                stopped.append(True)
                break
    if waiting:
        log(f"{waiting} report(s) made by an earlier version wait for the re-profile with the current parsers")
    return counts


def test_repo(repo: str, token: str, proxy=("", "", "")) -> dict:
    """Settings' "Test connection": one GET /repos/{repo}."""
    if not repo:
        return {"ok": False, "status": 0, "message": "no repository set"}
    if not token:
        return {"ok": False, "status": 0, "message": "no GitHub token saved"}
    try:
        j = GitHub(repo, token, *proxy, sleep=lambda s: None).repo_info() or {}
    except PostError as x:
        return {"ok": False, "status": x.status, "message": x.category}
    if j.get("has_issues") is False:
        return {"ok": False, "status": 200, "message": "reachable, but the repository has issues turned off"}
    return {"ok": True, "status": 200,
            "message": "reachable" + ("" if j.get("private") else "; warning: this repository is public")}


# -- jobs ---------------------------------------------------------------------------------------------------------
def add_post_args(ap):
    ap.add_argument("--post", action="store_true", help="post pending entries afterwards (posting is on)")
    ap.add_argument("--repo", default="")
    ap.add_argument("--proxy-url", default="")
    ap.add_argument("--proxy-user", default="")
    ap.add_argument("--github-api", default="", help=argparse.SUPPRESS)
    ap.add_argument("--pause-s", type=float, default=10, help="pause between issue creations")


def _archived_cases(a):
    """Whether an investigation (by its folder name) is archived, under the job's investigations folder."""
    from voyager import archive
    root = Path(getattr(a, "inv_root", None) or Path(a.data_dir) / "investigations")
    return lambda slug: archive.frozen(root / slug) is not None


def post_after_job(a, log):
    """Post the outbox when `--post` is given. Never raises: a failed post must not fail the job."""
    if not a.post:
        return None
    from voyager.sources import delivery
    try:
        from voyager import jobrun
        from voyager import secret_store
        from voyager.sources.store import open_sources
        if not a.repo:
            delivery.poster(a.data_dir, 'no-repo')
            log("posting is on but no repository is set: entries stay pending")
            return None
        token = secret_store.get_secret(a.data_dir, "github_token")
        if not token:
            delivery.poster(a.data_dir, 'no-token')
            log("posting is on but no GitHub token is saved: entries stay pending")
            return None
        pw = secret_store.get_secret(a.data_dir, "proxy_password") or ""
        gh = GitHub(a.repo, token, a.proxy_url, a.proxy_user, pw, base=a.github_api or None)
        lock = Path(a.data_dir) / "sources" / "post"
        lock.parent.mkdir(parents=True, exist_ok=True)
        try:
            with jobrun.locked(lock, timeout=5):
                store = open_sources(a.data_dir)
                try:
                    stopped = []
                    delivery.note(store, 'poster', 'running')
                    startup = getattr(a, 'startup_digests', False)
                    counts = post_pending(store, gh, a.pause_s, log, _archived_cases(a), _stopped=stopped,
                                          startup_root=Path(a.inv_root).resolve() if startup else None)
                    delivery.note(store, 'poster', 'stopped' if stopped else 'complete')
                    if not stopped and not startup:
                        sync_analyzer_labels(store, gh, pause_s=a.pause_s, log=log)
                finally:
                    store.close()
        except TimeoutError:
            delivery.poster(a.data_dir, 'locked')
            log("another job is posting: entries stay pending for the next run")
            return None
        log(f"GitHub: posted {counts['posted']}, not posted {counts['failed']}")
        return counts
    except Exception as e:                                 # noqa: BLE001 - the category only, never the text
        delivery.poster(a.data_dir, 'error')
        log(f"posting skipped ({type(e).__name__}); entries stay pending")
        return None


def main(argv=None, log=print):
    ap = argparse.ArgumentParser(description="Post pending source reports to GitHub")
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--inv-root", default="", help="the investigations folder (archived cases are not posted)")
    ap.add_argument('--startup-digests', action='store_true', help=argparse.SUPPRESS)
    add_post_args(ap)
    a = ap.parse_args(argv)
    if a.startup_digests and not a.inv_root:
        ap.error('--startup-digests requires --inv-root')
    a.post = True
    post_after_job(a, log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
