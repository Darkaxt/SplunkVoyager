"""Mock GitHub REST API for the source-reporting tests: issues, comments, issue listing (search refuses,
as for a token that cannot search), rate limits, and a forward proxy with Basic authentication (requests whose path
is an absolute URL came through the proxy).

Run in-process: `srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_github.H)`; reset with `mock_github.reset()`.
"""
import base64
import json
import re
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, unquote, urlsplit

TOKEN = "github_pat_TESTONLY0123456789abcdef"
STATE = {}


def reset(proxy_auth=None):
    """proxy_auth: (user, password) the proxy demands, or None for no proxy check."""
    STATE.clear()
    STATE.update(issues={}, files={}, commits=0, requests=[], proxy_auth=proxy_auth, rate_limit=[], bare_limit=0,
                 fail=None, fail_comments=None, fail_labels=None, fail_labels_for={}, redirect_issues={},
                 fail_contents=None, next=1)


def add_issue(title, body):
    n = STATE["next"]
    STATE["next"] += 1
    STATE["issues"][n] = {"number": n, "title": title, "body": body, "comments": [], "labels": []}
    return n


reset()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj, headers=None):
        b = json.dumps(obj).encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def handle_any(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"null") if n else None
        u = urlsplit(self.path)
        STATE["requests"].append({"method": method, "path": u.path, "query": u.query, "body": body,
                                  "auth": self.headers.get("Authorization"), "proxied": bool(u.scheme)})
        if STATE["proxy_auth"] is not None:
            user, pw = STATE["proxy_auth"]
            want = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
            if not u.scheme or self.headers.get("Proxy-Authorization") != want:
                return self.reply(407, {"message": "Proxy Authentication Required"})
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self.reply(401, {"message": "Bad credentials"})
        if STATE["bare_limit"]:                    # secondary limit without any wait header
            STATE["bare_limit"] -= 1
            return self.reply(403, {"message": "You have exceeded a secondary rate limit. Please wait a few minutes before you try again."})
        if STATE["rate_limit"]:
            return self.reply(403, {"message": "secondary rate limit"},
                              {"Retry-After": str(STATE["rate_limit"].pop(0))})
        if STATE["fail"]:
            return self.reply(STATE["fail"], {"message": f"failure echoing {TOKEN}",
                                              "errors": [{"message": "a\x1b[31m second\nreason"}]})
        path = u.path
        if method == "GET" and path == "/search/issues":
            # shapes issue 1: a token that may read the repository but not search it gets this 422
            return self.reply(422, {"message": "Validation Failed", "errors": [{
                "message": "The listed users and repositories cannot be searched either because the resources do "
                           "not exist or you do not have permission to view them.", "code": "invalid"}]})
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/issues", path)
        if method == "GET" and m:
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            per, page = int(q.get("per_page", 30)), int(q.get("page", 1))
            rows = sorted(STATE["issues"].values(), key=lambda i: i["number"], reverse=q.get("direction") != "asc")
            rows = [{"number": i["number"], "title": i["title"], "body": i["body"], **i.get("extra", {})}
                    for i in rows][(page - 1) * per:page * per]
            return self.reply(200, rows)
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/issues", path)
        if method == "POST" and m:
            if len(body["body"]) > 65536:
                return self.reply(422, {"message": "body is too long"})
            n = add_issue(body["title"], body["body"])
            return self.reply(201, {"number": n})
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/issues/(\d+)/comments", path)
        if method == "POST" and m:
            if len(body["body"]) > 65536:
                return self.reply(422, {"message": "body is too long"})
            if int(m.group(1)) not in STATE["issues"]:
                return self.reply(404, {"message": "Not Found"})                    # a deleted issue
            if STATE["fail_comments"]:
                return self.reply(STATE["fail_comments"], {"message": "comment failed"})
            STATE["issues"][int(m.group(1))]["comments"].append(body["body"])
            return self.reply(201, {"id": len(STATE["issues"][int(m.group(1))]["comments"])})
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/issues/(\d+)(/labels(?:/([^/]+))?)?", path)
        if m and int(m.group(1)) in STATE.get("redirect_issues", {}):
            loc = STATE["redirect_issues"][int(m.group(1))]
            return self.reply(301, {"message": "Moved Permanently"}, {"Location": loc})
        if m and int(m.group(1)) in STATE["issues"]:
            issue = STATE["issues"][int(m.group(1))]
            num = int(m.group(1))
            lbl_err = STATE["fail_labels_for"].get(num) if m.group(2) else None
            if m.group(2) and (lbl_err or STATE["fail_labels"]):
                return self.reply(lbl_err or STATE["fail_labels"], {"message": "labels failed"})
            if method == "PATCH" and not m.group(2):
                issue["body"] = body["body"]
                return self.reply(200, {"number": issue["number"]})
            if method == "GET" and not m.group(2):
                return self.reply(200, {
                    "number": issue["number"],
                    "title": issue["title"],
                    "state": issue.get("state", "open"),
                    "body": issue["body"],
                    "labels": [{"name": n} for n in issue["labels"]],
                    **issue.get("extra", {}),
                })
            if method == "POST" and m.group(2) and not m.group(3):
                issue["labels"] += [n for n in body["labels"] if n not in issue["labels"]]
                return self.reply(200, [{"name": n} for n in issue["labels"]])
            if method == "DELETE" and m.group(3):
                name = unquote(m.group(3))
                if name not in issue["labels"]:
                    return self.reply(404, {"message": "Label does not exist"})
                issue["labels"].remove(name)
                return self.reply(200, [{"name": n} for n in issue["labels"]])
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/contents/(.+)", path)
        if m:                                      # the contents API: one file, its blob sha, one commit per write
            if STATE["fail_contents"]:
                return self.reply(STATE["fail_contents"], {"message": "Resource not accessible by personal access token"})
            import hashlib
            name = unquote(m.group(1))
            have = STATE["files"].get(name)
            if method == "GET":
                return self.reply(200, {"path": name, "sha": have["sha"]}) if have else \
                    self.reply(404, {"message": "Not Found"})
            if method == "PUT":
                if (have and body.get("sha") != have["sha"]) or (not have and body.get("sha")):
                    return self.reply(409, {"message": "sha does not match"})
                text = base64.b64decode(body["content"]).decode("utf-8")
                STATE["commits"] += 1
                STATE["files"][name] = {"text": text, "sha": hashlib.sha1(text.encode()).hexdigest(),
                                        "message": body["message"]}
                return self.reply(201 if not have else 200,
                                  {"commit": {"sha": f"{STATE['commits']:040x}"}})
        if method == "GET" and re.fullmatch(r"/repos/[^/]+/[^/]+", path):
            return self.reply(200, {"private": True, "has_issues": True})
        return self.reply(404, {"message": "Not Found"})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_DELETE(self):
        self.handle_any("DELETE")

    def do_PATCH(self):
        self.handle_any("PATCH")

    def do_PUT(self):
        self.handle_any("PUT")
