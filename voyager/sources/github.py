"""GitHub REST calls for source reporting, optionally through a proxy with Basic authentication.

The token goes only into the Authorization header and the proxy password only into the proxy URL handed to
urllib (which sends it as Proxy-Authorization); neither is logged or put into a message.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

API = "https://api.github.com"
TIMEOUT_S = 30


def opener(proxy_url: str = "", proxy_user: str = "", proxy_password: str = ""):
    """A urllib opener; with `proxy_url` every request goes through that proxy (Basic auth when a user is set)."""
    if not proxy_url:
        return urllib.request.build_opener()
    u = urlsplit(proxy_url)
    auth = f"{quote(proxy_user, safe='')}:{quote(proxy_password or '', safe='')}@" if proxy_user else ""
    p = f"{u.scheme}://{auth}{u.netloc}"
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": p, "https": p}))


def request(op, method: str, path: str, token: str, body=None):
    """One call. Returns (status, parsed JSON or None). Raises OSError when nothing answered."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(API.rstrip("/") + path, data=data, method=method, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Voyager-source-reporting"})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with op.open(req, timeout=TIMEOUT_S) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    try:
        return status, json.loads(raw or b"null")
    except ValueError:
        return status, None


MESSAGES = {
    401: "GitHub rejected the token (expired or mistyped?)",
    403: "the token may not do this (it needs Issues: read and write on this repository)",
    404: "repository not found, or the token has no access to it",
    407: "the proxy rejected the user and password, or needs them",
}


def test_repo(repo: str, token: str, proxy=("", "", "")) -> dict:
    """One GET /repos/{repo}: is it reachable with this token and proxy, and are its issues on?"""
    if not repo:
        return {"ok": False, "status": 0, "message": "no repository set"}
    if not token:
        return {"ok": False, "status": 0, "message": "no GitHub token saved"}
    try:
        status, j = request(opener(*proxy), "GET", f"/repos/{repo}", token)
    except OSError as e:
        msg = str(getattr(e, "reason", e))
        for s in (token, proxy[2] if len(proxy) > 2 else ""):
            if s:
                msg = msg.replace(s, "***")
        return {"ok": False, "status": 0, "message": f"could not connect: {msg}"}
    if status == 200:
        if isinstance(j, dict) and j.get("has_issues") is False:
            return {"ok": False, "status": 200, "message": "reachable, but the repository has issues turned off"}
        private = isinstance(j, dict) and j.get("private")
        return {"ok": True, "status": 200,
                "message": "reachable" + ("" if private else "; warning: this repository is public")}
    return {"ok": False, "status": status, "message": MESSAGES.get(status, f"GitHub answered HTTP {status}")}
