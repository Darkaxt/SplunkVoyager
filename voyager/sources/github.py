"""
Q4: post outbox entries as shape-only GitHub issues, through the configured proxy (Basic authentication).

    python voyager/sources/github.py --data-dir DATA --post --repo owner/name [--proxy-url URL --proxy-user U]

One issue per source, found by the hidden marker `<!-- splunktego:<pseudonym> -->` (the issue number is also kept
locally); a changed shape becomes a comment. Bodies longer than one GitHub comment are split at line ends across
comments, never cut. A pause separates issue creations, and 403/429 replies wait for `Retry-After` (up to 900 s;
longer leaves the rest pending). A failed post leaves its entry pending, with a category as the reason, for the
next run. The token travels only in the Authorization header and the proxy password only in the proxy URL given
to `requests`; error texts are never stored or logged, only categories.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT))   # U1: a Release 4 jobrun starts this by path; remove after Release 4.1

API = "https://api.github.com"
TIMEOUT_S = 30
RETRY_CAP_S = 900
PART_CHARS = 60_000                      # GitHub takes 65,536 per body; room for the continuation line
CONTINUED = "<!-- splunktego:continued -->\n"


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
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Voyager-source-reporting"})
        if proxy_url:
            p = proxy_url_with(proxy_url, proxy_user, proxy_password)
            self.s.proxies = {"http": p, "https": p}
            self.s.trust_env = False                       # the configured proxy, not the environment's

    def _call(self, method, path, **kw):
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
            if r.status_code >= 400:
                raise self._error(r.status_code)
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
        return None

    @staticmethod
    def _error(status):
        return {401: PostError("token rejected", stop=True, status=401),
                403: PostError("the token may not do this (it needs Issues: read and write)", stop=True, status=403),
                404: PostError("repository not found, or the token has no access", stop=True, status=404),
                407: PostError("proxy credentials rejected", stop=True, status=407),
                422: PostError("GitHub refused the body", status=422)}.get(
            status, PostError(f"GitHub error {status}", status=status))

    def repo_info(self):
        return self._call("GET", f"/repos/{self.repo}")

    def find_issue(self, marker: str):
        j = self._call("GET", "/search/issues", params={"q": f'repo:{self.repo} in:body "{marker}"'}) or {}
        for it in j.get("items") or []:
            if marker in (it.get("body") or ""):
                return int(it["number"])
        return None

    def create_issue(self, title: str, body: str) -> int:
        return int(self._call("POST", f"/repos/{self.repo}/issues", json={"title": title, "body": body})["number"])

    def comment(self, number: int, body: str):
        self._call("POST", f"/repos/{self.repo}/issues/{int(number)}/comments", json={"body": body})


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


def post_pending(store, gh: GitHub, pause_s: float = 10, log=None) -> dict:
    """Post every pending entry with a body, oldest first. Returns {"posted", "failed"}."""
    log = log or (lambda m: None)
    counts, created = {"posted": 0, "failed": 0}, False
    for e in sorted(store.outbox(["pending"]), key=lambda e: e["id"]):
        body = (store.entry(e["id"]) or {}).get("body") or ""
        if not body:
            continue
        ps, number = e["pseudonym"], None
        try:
            number = store.issue_of(ps) or gh.find_issue(f"splunktego:{ps}")
            parts = split_body(body)
            if number is not None:
                try:
                    gh.comment(number, parts[0])
                    parts = parts[1:]
                except PostError as x:
                    if x.status not in (404, 410):
                        raise
                    store.forget_issue(ps, number)                 # deleted on GitHub: make a new one
                    log(f"{ps}: issue #{number} is gone; making a new issue")
                    number = None
            if number is None:
                if created and pause_s:
                    gh.sleep(pause_s)
                number = gh.create_issue(f"Source {ps}", parts[0])
                store.set_issue(e["id"], number)                   # before the comments: a retry reuses it
                created, parts = True, parts[1:]
            for p in parts:
                gh.comment(number, p)
            if store.mark_posted(e["id"], body, number):
                counts["posted"] += 1
                log(f"{ps}: posted to issue #{number}")
            else:
                log(f"{ps}: posted to issue #{number}; a newer shape arrived meanwhile and waits for the next run")
        except PostError as x:
            store.set_status(e["id"], "pending", x.category, issue=number)
            counts["failed"] += 1
            log(f"{ps}: not posted ({x.category}); it stays pending for the next run")
            if x.stop:
                break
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


def post_after_job(a, log):
    """Post the outbox when `--post` is given. Never raises: a failed post must not fail the job."""
    if not a.post:
        return None
    try:
        from voyager import jobrun
        from voyager import secret_store
        from voyager.sources.store import open_sources
        if not a.repo:
            log("posting is on but no repository is set: entries stay pending")
            return None
        token = secret_store.get_secret(a.data_dir, "github_token")
        if not token:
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
                    counts = post_pending(store, gh, a.pause_s, log)
                finally:
                    store.close()
        except TimeoutError:
            log("another job is posting: entries stay pending for the next run")
            return None
        log(f"GitHub: posted {counts['posted']}, not posted {counts['failed']}")
        return counts
    except Exception as e:                                 # noqa: BLE001 - the category only, never the text
        log(f"posting skipped ({type(e).__name__}); entries stay pending")
        return None


def main(argv=None, log=print):
    ap = argparse.ArgumentParser(description="Post pending source reports to GitHub")
    ap.add_argument("--data-dir", required=True)
    add_post_args(ap)
    a = ap.parse_args(argv)
    a.post = True
    post_after_job(a, log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
