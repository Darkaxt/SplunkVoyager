#!/usr/bin/env python3
"""
splunk_export.py - Run heavy Splunk searches and save the results to disk without the
Splunk web UI rendering anything. Built to survive laptop sleep, VPN drops and expired
sessions: every run can be interrupted and resumed.

Authentication (first match wins):
  1. SPLUNK_COOKIE env var  - the Cookie header copied from the browser's dev tools
  2. --cookies FILE         - a cookie JSON or a text file holding a Cookie header
  3. SplunkVoyager's DB     - data/splunkvoyager.db next to this script (or --db PATH),
                              filled by the userscript while SplunkVoyager (run.py) is running
When the session expires mid-run, the script waits and re-reads these sources, so
reloading any Splunk page (with SplunkVoyager running) lets it continue on its own.

Main command: run (resumable, split by time windows)
  python splunk_export.py run "@query.spl" --earliest 2026-11-01 --latest 2026-11-20 \\
         --chunk 1d --app search --out-dir exports\\rps
  - Runs one Splunk job per window (--max-jobs at a time), downloads each window to its
    own file (part-0001 = first planned window), and retries windows that fail or come back with
    indexer-peer errors. Add --merge to also get one merged file.
  - Progress lives in exports\\rps\\manifest.json. After any interruption run:
        python splunk_export.py run --out-dir exports\\rps
    Jobs keep running on Splunk while the laptop sleeps and are picked up again.
  - Times: YYYY-MM-DD, YYYY-MM-DDTHH:MM[:SS] (laptop's local time), epoch seconds,
    now, or relative like -7d, -12h, -7d@d, -2h@h.

Other commands
  sid <SID|URL> -o FILE     download results of an existing job (--resume to continue)
  search <SPL> -o FILE      one job, no windows (simple cases)
  status|touch <SID>        inspect a job / extend its lifetime
  delete <SID|URL> [...]    remove jobs, even stuck ones (tries DELETE, cancel, then a 5s lifetime)
"""
import argparse
import contextlib
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse, parse_qs, quote

import requests

HERE = Path(__file__).resolve().parents[1]          # the repository root
from voyager import voyager_settings as _vs  # noqa: E402  (shared with the Voyager web app; environment variables win there too)
SETTINGS = _vs.load()
DEFAULT_BASE = SETTINGS["splunk_base"]
DEFAULT_LOCALE = SETTINGS["splunk_locale"]
PAGE_SIZE = 2000   # bounded per-page JSON size for low/mid-end laptops (Splunk server max is 50000)


def log(msg=""):
    print(f"[{datetime.now():%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


class AuthError(Exception):
    pass


MARKER_FIELD = "voyager_marker"
MAX_RESTARTS = 50          # expiries/vanishings of one window given back before they count as attempts
MAX_CANCEL_TRIES = 10      # refused cancels of a job left by an interrupted submit before it is left to its TTL


class JobGone(Exception):
    pass


# --------------------------------------------------------------------------- auth
def cookies_from_db(db_path, host, quiet=False):
    """Cookies of the most recently checked active session in SplunkVoyager's SQLite DB."""
    import sqlite3
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = con.execute(
            "SELECT id, username FROM sessions WHERE lower(domain)=? AND is_active=1 "
            "ORDER BY last_check DESC, id DESC LIMIT 1", (host.lower(),)).fetchone()
        if not row:
            return None
        pairs = con.execute("SELECT cookie_name, cookie_value FROM cookies WHERE session_id=? ORDER BY id",
                            (row[0],)).fetchall()
    finally:
        con.close()
    if not pairs:
        return None
    if not quiet:
        log(f"Using cookies of SplunkVoyager session {row[0]} ({row[1]}) from {db_path}")
    from voyager.cookie_crypt import unprotect          # values are DPAPI-encrypted by the web app on Windows (S2)
    return "; ".join(f"{k}={unprotect(v)}" for k, v in pairs)


def find_cookies(path_or_none, db_or_none, host, quiet=False):
    """Return a Cookie header string, or None if no source has one."""
    env = _vs.env("SPLUNK_COOKIE")
    if env:
        return env.strip()

    if path_or_none:
        p = Path(path_or_none)
        if not p.is_file():
            sys.exit(f"Cookie file not found: {p}")
        text = p.read_text(encoding="utf-8").strip()
        from voyager.cookie_crypt import PREFIX, unprotect
        if text.startswith(PREFIX):               # <host>_latest.json written by the web app on Windows (S2)
            text = unprotect(text).strip()
        if not text.startswith("{"):
            return text  # plain "a=b; c=d" header saved to a file
        data = json.loads(text)
        cookies = data.get("cookies", data)
        return "; ".join(f"{k}={v.get('value') if isinstance(v, dict) else v}" for k, v in cookies.items())

    db = Path(db_or_none) if db_or_none else HERE / "data" / "splunkvoyager.db"
    if db.is_file():
        header = cookies_from_db(db, host, quiet)
        if header:
            return header
    elif db_or_none:
        sys.exit(f"Database not found: {db}")

    legacy = HERE / "data" / "cookies" / f"{host}_latest.json"
    if legacy.is_file():
        return find_cookies(str(legacy), None, host, quiet)
    return None


def csrf_from_header(cookie_header):
    m = re.search(r"(?:^|;\s*)splunkweb_csrf_token_\d+=([^;]+)", cookie_header)
    return m.group(1) if m else None


# --------------------------------------------------------------------------- Splunk client
class Splunk:
    def __init__(self, base, locale, cookie_source, verify=True, timeout=300):
        self.base = base.rstrip("/")
        self.locale = locale
        self.root = f"{self.base}/{locale}/splunkd/__raw"
        self.cookie_source = cookie_source  # callable(quiet) -> header or None
        self.timeout = timeout
        self.s = requests.Session()
        self.s.verify = verify
        self.s.headers.update({"X-Requested-With": "XMLHttpRequest", "Accept": "*/*"})
        self.user = None
        self.default_app = None
        header = cookie_source(False)
        if not header:
            sys.exit("No cookies found. Start SplunkVoyager (run.py) and reload a Splunk page with the "
                     "userscript, or pass --db / --cookies, or set SPLUNK_COOKIE to the Cookie header copied "
                     "from your browser's dev tools.")
        self._apply(header)

    def _apply(self, header):
        self.cookie_header = header
        self.s.headers["Cookie"] = header
        token = csrf_from_header(header)
        if token:
            self.s.headers["X-Splunk-Form-Key"] = token
        else:
            self.s.headers.pop("X-Splunk-Form-Key", None)

    def _req(self, method, url, **kw):
        kw.setdefault("timeout", self.timeout)
        r = self.s.request(method, url, **kw)
        if r.status_code in (401, 403) or "/account/login" in r.url:
            raise AuthError(f"HTTP {r.status_code}")
        return r

    # -- session
    def whoami(self):
        r = self._req("GET", f"{self.base}/{self.locale}/config", timeout=60)
        try:
            d = r.json()
        except ValueError:
            raise AuthError("got a login page instead of /config")
        user = d.get("USERNAME")
        if not user or user.lower() == "unknown":
            raise AuthError("session user is 'unknown'")
        self.user, self.default_app = user, d.get("DEFAULT_NAMESPACE", "search")
        # /config is answered by splunkweb alone; job calls go through to splunkd, whose session can expire
        # while the web one still looks fine. Check splunkd too, so "session OK" means jobs work.
        r = self._req("GET", f"{self.root}/services/authentication/current-context",
                      params={"output_mode": "json"}, timeout=60)
        if r.status_code >= 400:
            raise AuthError(f"splunkd answered HTTP {r.status_code} (web session OK, splunkd session not)")
        self._last_ok = time.time()
        return self.user, self.default_app

    def reauth_wait(self, reason):
        """Block until a working session is available again (cookies refreshed in DB/env)."""
        log(f"Splunk session not usable ({reason}).")
        log("  -> Reload any Splunk page in your browser (SplunkVoyager running), or refresh SPLUNK_COOKIE "
            "and restart. Waiting; checking every 30s...")
        last_header, last_note, last_ask = None, time.time(), 0
        if time.time() - getattr(self, "_last_ok", 0) < 60:
            # the check passed a moment ago but the next call failed again: don't spin, wait first
            time.sleep(30)
        while True:
            if time.time() - last_ask > 120:
                self.ask_browser_refresh(reason)
                last_ask = time.time()
            header = self.cookie_source(True)
            if header and header != last_header:
                last_header = header
                self._apply(header)
                try:
                    self.whoami()
                    log(f"Session OK again as {self.user}. Continuing.")
                    return
                except AuthError:
                    pass
                except requests.exceptions.RequestException as e:
                    log(f"  network not ready yet: {type(e).__name__}")
                    last_header = None
            elif header:
                # same cookies: maybe the network was the problem, retry them
                try:
                    self.whoami()
                    log(f"Session OK again as {self.user}. Continuing.")
                    return
                except (AuthError, requests.exceptions.RequestException):
                    pass
            if time.time() - last_note > 600:
                log("  still waiting for a fresh Splunk session...")
                last_note = time.time()
            time.sleep(30)

    def ask_browser_refresh(self, reason):
        """Ask SplunkVoyager to reload the keep-alive Splunk tab (fresh SSO session -> fresh cookies in the DB)."""
        url = SETTINGS["voyager_url"].rstrip("/") + "/api/request_refresh"
        try:
            try:    # SplunkVoyager's per-install access token, next to its DB
                token = (Path(__file__).resolve().parents[1] / "data" / "access_token").read_text(encoding="utf-8").strip()
            except OSError:
                token = ""
            requests.post(url, json={"reason": reason}, timeout=5, proxies={"http": None, "https": None},
                          headers={"X-Voyager-Token": token})
            if not getattr(self, "_told_refresh", False):
                log("  -> asked SplunkVoyager to reload the keep-alive tab (a Splunk tab opened once with #voyager)")
                self._told_refresh = True
        except requests.exceptions.RequestException:
            pass  # SplunkVoyager not running: reload a Splunk page by hand

    # -- jobs
    def job(self, sid):
        r = self._req("GET", f"{self.root}/services/search/jobs/{quote(sid, safe='')}",
                      params={"output_mode": "json"})
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()["entry"][0]["content"]

    def control(self, sid, action, **extra):
        r = self._req("POST", f"{self.root}/services/search/jobs/{quote(sid, safe='')}/control",
                      data={"action": action, "output_mode": "json", **extra}, timeout=60)
        return r.status_code < 300, r.text[:300]

    def find_jobs(self, marker):
        """SIDs of this user's jobs created with run marker `marker` (see create)."""
        r = self._req("GET", f"{self.root}/services/search/jobs",
                      params={"output_mode": "json", "count": "0"}, timeout=120)
        r.raise_for_status()
        # Matched anywhere in the job's content: Splunk versions return custom fields nested ("custom":
        # {...}) or flat ("custom.voyager_marker"), and a random 32-hex marker can't match by accident.
        return [e["content"]["sid"] for e in r.json().get("entry", [])
                if marker in json.dumps(e.get("content") or {})]

    def delete_job(self, sid, verify_minutes=10):
        """Remove a job, trying progressively blunter methods. Returns True once it is gone."""
        url = f"{self.root}/services/search/jobs/{quote(sid, safe='')}"
        steps = [
            ("DELETE the job", lambda: self._req("DELETE", url, params={"output_mode": "json"})),
            ("cancel the job", lambda: self._req("POST", f"{url}/control",
                                                 data={"action": "cancel", "output_mode": "json"})),
            ("set its lifetime to 5s so Splunk's reaper removes it",
             lambda: self._req("POST", f"{url}/control",
                               data={"action": "setttl", "ttl": "5", "output_mode": "json"})),
        ]
        for label, call in steps:
            log(f"  trying to {label} (big jobs can take minutes to answer)...")
            t = time.time()
            try:
                r = call()
            except requests.exceptions.Timeout:
                log(f"    no answer after {time.time() - t:.0f}s")
                continue
            if r.status_code == 404:
                log("    Splunk says the job no longer exists")
                return True
            if r.status_code >= 300:
                log(f"    refused: HTTP {r.status_code} {r.text[:200]}")
                continue
            log(f"    accepted after {time.time() - t:.0f}s. Checking it is really gone, for up to "
                f"{verify_minutes} min (Ctrl+C is safe: Splunk already accepted the request)...")
            start = time.time()
            deadline = start + verify_minutes * 60
            check = 0
            while time.time() < deadline:
                check += 1
                t = time.time()
                try:
                    c = self.job(sid)
                except requests.exceptions.Timeout:
                    log(f"    check {check}: no answer after {time.time() - t:.0f}s")
                    c = "timeout"
                if c is None:
                    log(f"    check {check}: job no longer exists ({time.time() - start:.0f}s after the request)")
                    return True
                if c != "timeout":
                    log(f"    check {check} ({time.time() - t:.0f}s to answer): still listed, "
                        f"state={c.get('dispatchState')}; Splunk is probably still removing its data")
                time.sleep(15)
            log(f"    still listed after {verify_minutes} min; trying the next method")
        return False

    def create(self, app, query, earliest, latest, ttl, max_time=0, level="fast", marker=None):
        q = query.strip()
        if not q.startswith("|") and not q.lower().startswith("search "):
            q = "search " + q
        params = {
            "output_mode": "json",
            "search": q,
            "earliest_time": str(earliest),
            "latest_time": str(latest),
            "exec_mode": "normal",
            # Lightweight settings: no timeline buckets, no field discovery, no preview.
            "status_buckets": "0",
            "adhoc_search_level": level,
            "preview": "0",
            "auto_cancel": "0",
            "auto_pause": "0",
            "timeout": str(ttl),
            "max_time": str(max_time),
            "ui_dispatch_app": app,
            "provenance": "UI:Search",
        }
        if marker:
            # a custom job field (custom.<name>) lets find_jobs locate a job whose SID never reached the manifest
            params[f"custom.{MARKER_FIELD}"] = marker
        url = f"{self.root}/servicesNS/{quote(self.user, safe='')}/{quote(app, safe='')}/search/v2/jobs"
        r = self._req("POST", url, data=params, timeout=120)
        if r.status_code == 400:
            msgs = r.text
            try:
                msgs = "; ".join(m.get("text", "") for m in r.json().get("messages", [])) or r.text
            except ValueError:
                pass
            sys.exit(f"Splunk rejected the search (HTTP 400): {msgs[:600]}\nFix the query and run again.")
        if r.status_code >= 300:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:400]}")
        return r.json()["sid"]

    def results_page(self, sid, app, offset, count, fmt, endpoint):
        url = (f"{self.root}/servicesNS/nobody/{quote(app, safe='')}/search/v2/jobs/"
               f"{quote(sid, safe='')}/{endpoint}")
        r = self._req("GET", url, params={"output_mode": fmt, "offset": offset, "count": count})
        if r.status_code == 404:
            raise JobGone(sid)
        if r.status_code == 204:
            return None
        r.raise_for_status()
        return r


# --------------------------------------------------------------------------- job helpers
def parse_sid(arg):
    """Accept a bare SID or a Splunk search URL; return (sid, app_from_url_or_None)."""
    if arg.startswith("http"):
        u = urlparse(arg)
        sid = parse_qs(u.query).get("sid", [None])[0]
        if not sid:
            sys.exit("No sid= parameter found in that URL.")
        m = re.search(r"/app/([^/]+)/", u.path)
        return sid, (m.group(1) if m else None)
    return arg, None


def fmt_status(c):
    return (f"state={c.get('dispatchState')} progress={float(c.get('doneProgress', 0)) * 100:.1f}% "
            f"scanned={int(c.get('scanCount', 0)):,} events={int(c.get('eventCount', 0)):,} "
            f"results={int(c.get('resultCount', 0)):,} run={float(c.get('runDuration', 0)):.0f}s")


def job_messages(c):
    """Splunk returns messages either as [{"type": ..., "text": ...}] or {"level": [texts]}."""
    msgs = c.get("messages") or []
    out = []
    if isinstance(msgs, dict):
        for level, items in msgs.items():
            for m in (items if isinstance(items, list) else [items]):
                out.append((str(level).upper(), str(m)))
    elif isinstance(msgs, list):
        for m in msgs:
            if isinstance(m, dict):
                out.append((str(m.get("type", "MSG")).upper(), str(m.get("text", json.dumps(m)))))
            else:
                out.append(("MSG", str(m)))
    return out


INCOMPLETE_PATTERNS = re.compile(
    r"might be incomplete|timed out waiting|connection (reset|closed)|reading error|"
    r"unable to distribute|search process did not exit cleanly|peer", re.I)


def incomplete_reasons(c):
    """Error messages meaning the job's data is partial (indexer peers dropped out etc.)."""
    return [t for lvl, t in job_messages(c) if lvl in ("ERROR", "FATAL") and INCOMPLETE_PATTERNS.search(t)]


def truncation_warnings(c):
    return [t for _, t in job_messages(c) if re.search(r"subsearch.*(truncat|maxout)", t, re.I)]


def describe_done(c):
    flags = [k for k in ("isFinalized", "isZombie", "isSaved", "isPaused", "isFailed") if c.get(k)]
    log(f"Job done. flags={','.join(flags) or 'none'} reportSearch={'yes' if c.get('reportSearch') else 'no'} "
        f"diskUsage={int(c.get('diskUsage', 0)) / 1e6:,.1f} MB")
    for level, text in job_messages(c):
        log(f"  Splunk {level}: {text}")


# --------------------------------------------------------------------------- download
def count_records(path, fmt):
    if not Path(path).exists():
        return 0
    with open(path, "rb") as f:
        return sum(1 for line in f if line.strip())


def write_page(resp, fh, fmt, first):
    """Write one page (already fully received) to the open text file as JSONL; return record count."""
    rows = resp.json().get("results", [])
    for r in rows:
        fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return len(rows)


def page_rows(resp):
    """The rows of one JSON results page."""
    return resp.json().get("results", [])


def page_has_rows(resp, fmt):
    try:
        return bool(resp.json().get("results"))
    except ValueError:
        return False


def download_job(sp, sid, app, content, out, fmt, page_size, start_offset=0, quiet=False, notes=None):
    """Page through a finished job until an empty page. Returns records written in total. `out` is a file path,
    or a callable taking each page's rows (a sink: nothing is written to disk).
    Job counts are only a hint: they can be 0 on odd jobs while data still exists. Fewer records than the
    job announced is reported (log and notes) rather than passed off silently as a complete window."""
    sink = out if callable(out) else None
    out = None if sink else Path(out)
    counts = {"results": int(content.get("resultCount", 0)), "events": int(content.get("eventCount", 0))}
    order = ["results", "events"] if content.get("reportSearch") or counts["results"] else ["events", "results"]
    api_fmt = "json"

    endpoint = None
    for ep in order:
        try:
            r = sp.results_page(sid, app, start_offset, 1, api_fmt, ep)
        except JobGone:
            if ep == order[-1] and endpoint is None:
                raise
            continue
        if r is not None and page_has_rows(r, fmt):
            endpoint = ep
            break
    if endpoint is None:
        expected = counts["results"] if (content.get("reportSearch") or counts["results"]) else counts["events"]
        if expected > start_offset:
            short = (f"short download: {start_offset:,} of {expected:,} results "
                     "(both results and events probes returned empty)")
            log(f"WARNING {sid}: {short}")
            if notes is not None:
                notes.append(short)
        elif start_offset == 0 and not sink:
            out.write_text("", encoding="utf-8")
        return start_offset

    total = counts[endpoint] or None
    offset = start_offset
    t0 = time.time()
    with (contextlib.nullcontext() if sink else
          open(out, "a" if start_offset else "w", encoding="utf-8", newline="")) as fh:
        while total is None or offset < total:
            n = page_size if total is None else min(page_size, total - offset)
            r = sp.results_page(sid, app, offset, n, api_fmt, endpoint)
            if sink:
                rows = [] if r is None else page_rows(r)
                r = None
                if rows:
                    sink(rows)
                got = len(rows)
                rows = None
            else:
                got = 0 if r is None else write_page(r, fh, fmt, first=(offset == 0))
                r = None
                fh.flush()
            if got == 0:
                break
            offset += got
            if not quiet or total is None or total > page_size:
                rate = (offset - start_offset) / max(time.time() - t0, 1e-6)
                log(f"    {offset:,}/{f'{total:,}' if total else '?'} records ({rate:,.0f}/s)")
    if total is not None and offset < total:
        short = f"short download: {offset:,} of {total:,} {endpoint} (Splunk returned an empty page early)"
        log(f"WARNING {sid}: {short}")
        if notes is not None:
            notes.append(short)
    return offset


# --------------------------------------------------------------------------- time windows
REL = re.compile(r"^-(\d+)([smhdw])(?:@([smhdw]))?$")
UNIT_S = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def snap(dt, unit):
    if unit == "s":
        return dt.replace(microsecond=0)
    if unit == "m":
        return dt.replace(second=0, microsecond=0)
    if unit == "h":
        return dt.replace(minute=0, second=0, microsecond=0)
    d = dt.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "w":
        d -= timedelta(days=(d.weekday() + 1) % 7)  # Splunk @w = Sunday
    return d


def parse_time(s, now=None):
    """Return epoch seconds (int) for an absolute or simple relative time spec (local time)."""
    now = now or datetime.now()
    s = str(s).strip()
    if s == "now":
        return int(now.timestamp())
    if re.fullmatch(r"\d{9,11}(\.\d+)?", s):
        return int(float(s))
    m = REL.match(s)
    if m:
        dt = now - timedelta(seconds=int(m.group(1)) * UNIT_S[m.group(2)])
        if m.group(3):
            dt = snap(dt, m.group(3))
        return int(dt.timestamp())
    for f in ("%Y-%m-%d", "%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return int(datetime.strptime(s, f).timestamp())
        except ValueError:
            pass
    sys.exit(f"Can't parse time '{s}'. Use YYYY-MM-DD[THH:MM[:SS]], epoch, now, or -7d / -12h@h.")


def parse_chunk(s):
    m = re.fullmatch(r"(\d+)([mhdw])", s.strip())
    if not m:
        sys.exit(f"Bad --chunk '{s}'. Examples: 30m, 6h, 1d, 1w")
    return int(m.group(1)) * UNIT_S[m.group(2)]


def ts(epoch):
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M")


# --------------------------------------------------------------------------- manifest
class Manifest:
    """Progress state of a `run`, saved atomically after every change."""

    def __init__(self, out_dir):
        self.dir = Path(out_dir)
        self.path = self.dir / "manifest.json"
        self.data = None

    def exists(self):
        return self.path.is_file()

    def load(self):
        tmp = self.path.with_suffix(".json.tmp")
        if tmp.is_file() and (not self.path.is_file() or tmp.stat().st_mtime > self.path.stat().st_mtime):
            try:  # a save that could not replace manifest.json (file locked) left newer progress here
                self.data = json.loads(tmp.read_text(encoding="utf-8"))
                return self.data
            except (ValueError, OSError):
                pass
        self.data = json.loads(self.path.read_text(encoding="utf-8"))
        return self.data

    def save(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        # Windows: antivirus / indexer / an open editor can hold manifest.json for a moment -> retry
        for i in range(40):
            try:
                os.replace(tmp, self.path)
                return
            except PermissionError:
                time.sleep(0.25 if i < 20 else 1)
        try:  # still locked: write in place rather than crash (tmp keeps a full copy)
            self.path.write_text(tmp.read_text(encoding="utf-8"), encoding="utf-8")
        except PermissionError as e:
            log(f"WARNING: could not update {self.path} ({e}); progress is in {tmp.name}, will retry next save")

    @property
    def windows(self):
        return self.data["windows"]


# window states: pending -> submitting -> running -> downloading -> done   (or failed after max attempts)
# `submitting` is saved before create with a marker on the window; the job carries it (see recover_submitting)
TERMINAL = ("done", "failed")


def mask_text(text, masks):
    """Replace secret strings (longest first) by <SECRET> before anything is written to disk."""
    for m in sorted((m for m in masks or [] if m), key=len, reverse=True):
        text = text.replace(m, "<SECRET>")
    return text


def query_hash(q):
    import hashlib
    return hashlib.sha256(q.strip().encode("utf-8")).hexdigest()


def _parse_epoch_strict(spec):
    """Parse an int/float epoch, ISO-8601 with explicit UTC/offset, or local Splunk time spec into int epoch."""
    if isinstance(spec, (int, float)):
        return int(spec)
    s = str(spec).strip()
    if re.fullmatch(r"\d{9,11}(\.\d+)?", s):
        return int(float(s))
    if re.search(r"(?:Z|[+-]\d{2}:?\d{2})$", s):
        try:
            return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
        except ValueError:
            pass
    return int(parse_time(s))


def _pending_parts(data, pb):
    """(planned windows present, ids planned but missing, holes in its interval none of them covers) of a pending
    extension. Coverage may advance only when nothing is missing, there is no hole and every window is done."""
    ns = set(pb.get("window_ns") or ())
    ws = [w for w in (data.get("windows") or ()) if w.get("n") in ns]
    missing = ns - {w.get("n") for w in ws}
    lo_end, hi_end = int(pb["earliest"]), int(pb["latest"])
    holes, cur = [], lo_end
    for lo, hi in sorted((int(w["earliest"]), int(w["latest"])) for w in ws):
        if hi <= lo_end or lo >= hi_end:        # outside the recorded interval: covers none of it
            continue
        lo, hi = max(lo, lo_end), min(hi, hi_end)
        if lo > cur:
            holes.append((cur, lo))
        cur = max(cur, hi)
    if cur < hi_end:
        holes.append((cur, hi_end))
    return ws, missing, holes


def pending_backfill_state(out_dir):
    """Read pending backward-extension state from `manifest.json` on disk (survives app restart).
    Returns dict {earliest, latest, remaining, total} if unfinished backfill windows remain, else None."""
    man = Manifest(out_dir)
    if not man.exists():
        return None
    try:
        data = man.load()
    except (OSError, ValueError):
        return None
    pb = data.get("pending_backfill")
    if not isinstance(pb, dict):
        return None
    ws, missing, holes = _pending_parts(data, pb)
    rem = sum(1 for w in ws if w.get("state") != "done") + max(len(missing), len(holes))
    if rem <= 0:
        return None
    return {"earliest": int(pb["earliest"]), "latest": int(pb["latest"]),
            "remaining": rem, "total": len(ws) + max(len(missing), len(holes)),
            "direction": pb.get("direction") or "earlier"}


def finalize_backfill(out_dir):
    """If a network run's pending backfill windows are all `done`, advance manifest['earliest'] and clear
    `pending_backfill`. Existing `latest` and `done` windows stay untouched. Returns True if finalized."""
    man = Manifest(out_dir)
    if not man.exists():
        return False
    try:
        data = man.load()
    except (OSError, ValueError):
        return False
    pb = data.get("pending_backfill")
    if not isinstance(pb, dict):
        return False
    ws, missing, holes = _pending_parts(data, pb)
    if not ws or missing or holes or any(w.get("state") != "done" for w in ws):
        return False
    if pb.get("direction") == "later":
        data["latest"] = max(int(data["latest"]), int(pb["latest"]))
    else:
        data["earliest"] = min(int(data["earliest"]), int(pb["earliest"]))
    data.pop("pending_backfill", None)
    man.save()
    return True


def _new_window(n, earliest, latest):
    """Normal pending window dict shape shared by `plan` and `extend_manifest_backwards`."""
    return {"n": int(n), "earliest": int(earliest), "latest": int(latest), "state": "pending",
            "sid": None, "attempts": 0, "records": 0, "file": None, "notes": []}


def _resume_pending(man, data, pb):
    """The pending extension's own windows, failed ones set back to pending so run_pull retries them cleanly; a part
    of its recorded interval no window covers any more (a window lost from the manifest) gets new windows. Windows
    already there are never rewritten."""
    changed = False
    raw = data["pending_backfill"]
    ws, missing, holes = _pending_parts(data, raw)
    if missing or holes:
        step = _chunk_seconds(data, None)
        later = raw.get("direction") == "later"
        all_ws = data.setdefault("windows", [])
        max_n = max((int(w.get("n", 0)) for w in all_ws), default=0)
        new = []
        for lo, hi in (holes if later else reversed(holes)):
            parts, t = [], lo
            while t < hi:
                parts.append((t, min(hi, t + step)))
                t = min(hi, t + step)
            for a, b in (parts if later else reversed(parts)):
                max_n += 1
                new.append(_new_window(max_n, a, b))
        all_ws.extend(new)
        raw["window_ns"] = sorted(w["n"] for w in ws) + [w["n"] for w in new]
        changed = True
    ns = set(raw.get("window_ns") or ())
    for w in data.get("windows") or ():
        if w.get("n") in ns:
            if not isinstance(w.get("notes"), list):
                w["notes"] = []
                changed = True
            if "file" not in w:
                w["file"] = None
                changed = True
            if w.get("state") == "failed":
                w["state"] = "pending"
                w["sid"] = None
                w["marker"] = None
                w["attempts"] = 0
                w.pop("error", None)
                changed = True
    if changed:
        man.save()
    rem = sum(1 for w in data.get("windows") or () if w.get("n") in ns and w.get("state") != "done")
    return {"resumed": True, "added": 0, "earliest": pb["earliest"], "latest": pb["latest"],
            "remaining": rem, "direction": pb["direction"]}


def _chunk_seconds(data, chunk):
    if chunk:
        return parse_chunk(chunk)
    if data.get("chunk"):
        return parse_chunk(data["chunk"])
    ws = data.get("windows") or []
    return max(60, int(ws[0]["latest"]) - int(ws[0]["earliest"])) if ws else UNIT_S["d"]


def extend_manifest_forward(out_dir, latest, chunk=None):
    """Extend a finished network export manifest towards one fixed end time ("Extend to now"), ONLY over half-open
    [cur_hi, latest): the windows already done, their `n` IDs and `earliest` stay. Any unfinished extension
    refuses: Finish (extend_manifest_backwards without a start) resumes it with its own recorded bounds.
    `latest` moves only when every new window is done (finalize_backfill)."""
    man = Manifest(out_dir)
    if not man.exists():
        raise FileNotFoundError(f"No manifest.json in {out_dir}")
    finalize_backfill(out_dir)
    data = man.load()
    cur_lo, cur_hi = int(data["earliest"]), int(data["latest"])
    pb = pending_backfill_state(out_dir)
    if pb is not None:              # a new action never quietly finishes another one: Finish does that
        what = "An extension of this run to a later end" if pb["direction"] == "later" else "An earlier backfill of this run"
        raise RuntimeError(f"{what} ({pb['earliest']} -> {pb['latest']}) is unfinished; use Finish to complete it "
                           f"before extending to now.")
    ws = data.setdefault("windows", [])
    if not ws or any(w.get("state") != "done" for w in ws):
        raise RuntimeError("This network run has unfinished windows; finish the original run before extending it.")
    want_hi = int(latest)
    if want_hi <= cur_hi:
        return {"resumed": False, "added": 0, "earliest": cur_lo, "latest": cur_hi, "already_covered": True}
    step = _chunk_seconds(data, chunk)
    max_n = max((int(w.get("n", 0)) for w in ws), default=0)
    added, lo = [], cur_hi
    while lo < want_hi:
        hi = min(want_hi, lo + step)
        max_n += 1
        w = _new_window(max_n, lo, hi)
        ws.append(w)
        added.append(w)
        lo = hi
    data["pending_backfill"] = {"earliest": cur_hi, "latest": want_hi, "window_ns": [w["n"] for w in added],
                                "direction": "later"}
    man.save()
    return {"resumed": False, "added": len(added), "earliest": cur_hi, "latest": want_hi, "direction": "later"}


def extend_manifest_backwards(out_dir, earliest=None, chunk=None):
    """Extend a finished network export manifest backwards ONLY over half-open [new_lo, cur_lo), preserving all
    existing `done` windows, their `n` IDs, and `latest`.
    - Refuses starting a new extension if any existing original window is not `done` (an unfinished original run
      gets its normal resume, not an extension).
    - If an earlier backfill is still pending:
      - with `earliest is None` or matching the pending `earliest`, resumes those exact pending windows (no duplicates);
      - with a different `earliest`, raises RuntimeError so no hole or overlap can occur.
    - Never moves `latest` forward."""
    man = Manifest(out_dir)
    if not man.exists():
        raise FileNotFoundError(f"No manifest.json in {out_dir}")
    finalize_backfill(out_dir)
    data = man.load()
    cur_lo, cur_hi = int(data["earliest"]), int(data["latest"])
    pb = pending_backfill_state(out_dir)
    want_spec = str(earliest).strip() if earliest is not None else ""
    want_lo = _parse_epoch_strict(want_spec) if want_spec else None

    if pb is not None:
        if want_lo is None or (want_lo == pb["earliest"] and pb["direction"] != "later"):
            return _resume_pending(man, data, pb)
        raise RuntimeError(f"An extension of this run ({pb['earliest']} -> {pb['latest']}) is still unfinished; "
                           f"finish it before extending further.")

    ws = data.get("windows") or []
    if not ws or any(w.get("state") != "done" for w in ws):
        raise RuntimeError("This network run has unfinished windows; finish the original run before extending it backwards.")

    if want_lo is None:
        raise ValueError("Provide an earlier start time to extend backwards.")
    if want_lo >= cur_lo:
        return {"resumed": False, "added": 0, "earliest": cur_lo, "latest": cur_hi, "already_covered": True}

    ws = data.setdefault("windows", [])
    chunk_s = parse_chunk(chunk) if chunk else None
    if not chunk_s:
        # Infer chunk size from existing manifest or default to 1d
        if data.get("chunk"):
            chunk_s = parse_chunk(data["chunk"])
        elif ws:
            chunk_s = max(60, int(ws[0]["latest"]) - int(ws[0]["earliest"]))
        else:
            chunk_s = UNIT_S["d"]
    max_n = max((int(w.get("n", 0)) for w in ws), default=0)
    # Newest-first slices covering exact half-open [want_lo, cur_lo), using plan()'s exact window dict shape
    added = []
    hi = cur_lo
    while hi > want_lo:
        lo = max(want_lo, hi - chunk_s)
        max_n += 1
        w = _new_window(max_n, lo, hi)
        ws.append(w)
        added.append(w)
        hi = lo
    data["pending_backfill"] = {
        "earliest": int(want_lo),
        "latest": int(cur_lo),
        "window_ns": [w["n"] for w in added],
    }
    man.save()
    return {"resumed": False, "added": len(added), "earliest": int(want_lo), "latest": int(cur_lo)}


def plan(args, sp):
    q = args.query
    if q.startswith("@"):
        q = Path(q[1:]).read_text(encoding="utf-8")
    explicit = getattr(args, "windows", None)   # [(epoch_start, epoch_end), ...] from a caller that knows where data is
    if explicit:
        earliest, latest = int(min(w[0] for w in explicit)), int(max(w[1] for w in explicit))
        ranges = sorted((int(a), int(b)) for a, b in explicit)
    else:
        earliest, latest = parse_time(args.earliest), parse_time(args.latest)
        ranges = [(earliest, latest)]
    if latest <= earliest:
        sys.exit("--latest must be after --earliest")
    # newest first (the default since Stage 4.3, W0): the latest window is submitted first, so the most recent
    # facts arrive first; --oldest-first plans the other way. --grow starts with one --chunk and doubles each
    # next window up to --max-chunk (few jobs for a long quiet past)
    newest = not getattr(args, "oldest_first", False)
    grow = getattr(args, "grow", False)
    max_step = parse_chunk(getattr(args, "max_chunk", None) or "1d")
    bounds = []
    for lo, hi in (reversed(ranges) if newest else ranges):
        step = parse_chunk(args.chunk) if args.chunk else hi - lo
        t = hi if newest else lo
        while (t > lo) if newest else (t < hi):
            a, b = (max(t - step, lo), t) if newest else (t, min(t + step, hi))
            bounds.append((a, b))
            t = a if newest else b
            if grow:
                step = max(step, min(step * 2, max_step))
    windows = [_new_window(i, a, b) for i, (a, b) in enumerate(bounds, 1)]
    fmt = args.format or "jsonl"
    return {
        "version": 1,
        "created": datetime.now().isoformat(timespec="seconds"),
        "query": mask_text(q, getattr(args, "mask", None)),
        "query_sha256": query_hash(q),
        "masked": bool(getattr(args, "mask", None)),
        "app": args.app or SETTINGS.get("splunk_app") or sp.default_app,
        "earliest": earliest, "latest": latest, "chunk": args.chunk,
        "format": fmt,
        "search_level": args.search_level or "fast",
        "windows": windows,
    }


def keep_awake(on):
    """Windows: keep the host awake while a run is active (closing the lid or a forced policy still wins)."""
    try:
        from voyager import keep_awake as _ka
        if on:
            if _ka.is_enabled():
                _ka.acquire(display=True)
        else:
            _ka.release()
    except Exception as e:
        log(f"(could not change sleep setting: {e})")


def run(args, sp, sink=None):
    keep_awake(True)
    try:
        return _run(args, sp, sink)
    finally:
        keep_awake(False)


def _run(args, sp, sink=None):
    """With a `sink` (voyager.pull.WindowSink) each window's rows go to it in this process and no file is
    written; the sink, not this manifest, records which windows are done."""
    man = Manifest(args.out_dir)
    if man.exists():
        man.load()
        if man.data.get("masked") and not args.query:
            sys.exit(f"{man.path} hides a secret in its query; resume it with the tool that started it "
                     f"(it supplies the query again).")
        if args.query and args.query != "@":
            q = Path(args.query[1:]).read_text(encoding="utf-8") if args.query.startswith("@") else args.query
            same = (query_hash(q) == man.data["query_sha256"]) if man.data.get("query_sha256") \
                else (q.strip() == man.data["query"].strip())
            if not same:
                sys.exit(f"{man.path} belongs to a different query. Use another --out-dir, or omit the "
                         f"query to resume the existing run.")
        log(f"Resuming run in {man.dir} ({len(man.windows)} windows)")
    else:
        if not args.query or not args.earliest or not args.latest:
            sys.exit(f"No manifest in {man.dir}. To start a run give the query, --earliest and --latest.")
        man.data = plan(args, sp)
        if len(man.windows) > 1 and "[" in man.data["query"]:
            sub_has_time = re.search(r"\[[^\]]*\bearliest\s*=", man.data["query"], re.S)
            if not sub_has_time:
                log("WARNING: the query has a subsearch [ ... ] without its own earliest=/latest=. With "
                    "--chunk, it runs over each window's time range only, not the whole period. If it "
                    "should cover the whole period, add earliest=/latest= inside the brackets.")
        man.save()
        log(f"Planned {len(man.windows)} window(s) of {args.chunk or 'whole range'} "
            f"from {ts(man.data['earliest'])} to {ts(man.data['latest'])} -> {man.dir}")

    d = man.data
    check_format(man)
    app, fmt = d["app"], d["format"]
    real_query = d["query"]
    if args.query and args.query != "@":
        real_query = Path(args.query[1:]).read_text(encoding="utf-8") if args.query.startswith("@") else args.query
    ext = "csv" if fmt == "csv" else "jsonl"
    # A window caught mid-download last time is simply downloaded again.
    for w in man.windows:
        if w["state"] == "downloading":
            w["state"] = "running"
    if sink:            # the sink committed these (a kill can come between its commit and this manifest)
        for w in man.windows:
            if w["state"] != "done" and sink.done(w["n"]):
                if w.get("sid") and not args.keep_jobs:
                    cancel_quietly(sp, w["sid"])
                w["state"], w["file"] = "done", None
    man.save()

    # each finished window is compressed into its own zip in the background, so loose files never pile up;
    # windows finished before (also by older versions, or before a restart) are compressed first
    packer = None
    if not getattr(args, "no_pack", False) and not sink:
        from voyager import exportfiles
        from concurrent.futures import ThreadPoolExecutor
        packer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pack")
        packer.submit(exportfiles.pack_done, man.dir, log)

    warned_trunc = set(n for w in man.windows for n in w.get("notes", []) if "subsearch" in n.lower())
    last_status = 0
    next_submit, refused_logged = 0, False
    # search-disk margin: Splunk rate-limits the account for hours once its jobs pass the disk quota, so with
    # --quota-mb new jobs wait while this run's jobs already use that much (read from the last poll)
    from voyager import progress, workslot
    quota_mb = getattr(args, "quota_mb", 0) or 0
    disk, told_quota, told_search_slot = {}, False, False
    prev_stage = None
    held_slots = {}
    sroot = workslot.infer_slot_dir(man.dir)

    def _enter_search_wait():
        nonlocal told_search_slot, prev_stage
        if not told_search_slot:
            sf = os.environ.get(progress.ENV)
            if sf and Path(sf).is_file():
                try:
                    prev_stage = json.loads(Path(sf).read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    prev_stage = None
            else:
                prev_stage = None
            log("Waiting for a Splunk search slot")
            progress.stage("Waiting for a Splunk search slot")
            told_search_slot = True

    def _leave_search_wait():
        nonlocal told_search_slot, prev_stage
        if not told_search_slot:
            return
        told_search_slot = False
        if isinstance(prev_stage, dict) and prev_stage.get("stage"):
            progress.stage(prev_stage["stage"], done=prev_stage.get("done"), total=prev_stage.get("total"))
        else:
            sf = os.environ.get(progress.ENV)
            if sf:
                try:
                    Path(sf).unlink(missing_ok=True)
                except OSError:
                    pass
        prev_stage = None

    def _release_slot(wn):
        ss = held_slots.pop(wn, None)
        if ss is not None:
            ss.release()

    try:
        while True:
            try:
                for w in man.windows:  # a download interrupted by auth/network errors is redone
                    if w["state"] == "downloading":
                        w["state"] = "running"
                active = [w for w in man.windows if w["state"] == "running"]
                active_ns = {w["n"] for w in active}
                for wn in [k for k in held_slots if k not in active_ns]:
                    _release_slot(wn)
                # Claim global slots for resumed running windows when free; never cancel them.
                global_limit = workslot.search_slot_limit(default=args.max_jobs or 2)
                for w in active:
                    if w["n"] not in held_slots:
                        ss = workslot.try_acquire_search_slot(sroot, limit=global_limit)
                        if ss is None:
                            break
                        held_slots[w["n"]] = ss
                unslotted_active = sum(1 for w in active if w["n"] not in held_slots)
                pending = [w for w in man.windows if w["state"] == "pending"]
                if not active and not pending and not any(w["state"] == "submitting" for w in man.windows):
                    break
                # 0) a window left `submitting` (crash or network error during create) may own a job we never saw
                recover_submitting(man, sp)

                # 1) submit new jobs up to per-process args.max_jobs and installation-wide global_limit
                slots = max(0, args.max_jobs - len(active))
                if quota_mb:            # one job at a time, and only while under the margin: its size is unknown
                    used = sum(disk.get(w["sid"], 0) for w in active) / 1e6
                    slots = min(slots, 1) if used < quota_mb else 0
                    if not slots and pending and not told_quota:
                        log(f"Holding new jobs: this run's jobs use {used:,.0f} MB of search disk (margin {quota_mb:,} MB)")
                        told_quota = True
                    elif slots:
                        told_quota = False
                if unslotted_active and pending and slots > 0 and time.time() >= next_submit:
                    _enter_search_wait()
                    to_submit = []
                else:
                    to_submit = pending[:slots] if time.time() >= next_submit else []
                for w in to_submit:
                    ss = workslot.try_acquire_search_slot(sroot, limit=global_limit)
                    if ss is None:
                        _enter_search_wait()
                        break
                    _leave_search_wait()
                    # recorded before create, so a job created just before a crash can be found and cancelled
                    w["attempts"] += 1
                    w["state"], w["marker"] = "submitting", uuid.uuid4().hex
                    man.save()
                    # A replay can lose admission while waiting for a slot, sign-in or a retry.
                    # Refusal is terminal, not a RuntimeError from the service to back off and retry.
                    if before_submit := getattr(sink, "before_submit", None):
                        try:
                            before_submit()
                        except BaseException:
                            ss.release()
                            raise
                    try:
                        w["sid"] = sp.create(app, real_query, w["earliest"], w["latest"], args.job_ttl,
                                             level=d.get("search_level", "fast"), marker=w["marker"])
                        refused_logged = False
                    except SystemExit:
                        ss.release()
                        # Splunk rejected the query (HTTP 400): no job for this window, and the run ends,
                        # so the jobs of the other windows would be orphaned
                        w["state"], w["marker"] = "pending", None
                        w["attempts"] -= 1
                        cancel_active(man, sp)
                        raise
                    except RuntimeError as e:
                        ss.release()
                        w["state"], w["marker"] = "pending", None   # Splunk answered with an error: no job exists
                        w["attempts"] -= 1
                        if not refused_logged:
                            log(f"Splunk refused to start window {w['n']} ({str(e)[:200]}). Probably your concurrent "
                                f"search quota: waiting for running jobs to finish, retrying every 30s.")
                            refused_logged = True
                        next_submit = time.time() + 30
                        break
                    except BaseException:
                        ss.release()
                        raise
                    held_slots[w["n"]] = ss
                    w["state"] = "running"
                    w["submitted"] = datetime.now().isoformat(timespec="seconds")
                    man.save()
                    log(f"Window {w['n']}/{len(man.windows)} [{ts(w['earliest'])} -> {ts(w['latest'])}] "
                        f"started, attempt {w['attempts']}, SID {w['sid']}")

                # 2) check running jobs
                for w in [w for w in man.windows if w["state"] == "running"]:
                    c = sp.job(w["sid"])
                    if c is None:
                        log(f"Window {w['n']}: job {w['sid']} expired on Splunk; restarting it")
                        restart(w, sp, args, "job expired before download")
                        _release_slot(w["n"])
                        man.save()
                        continue
                    disk[w["sid"]] = float(c.get("diskUsage") or 0)
                    sp.control(w["sid"], "setttl", ttl=str(args.job_ttl))  # keep alive across laptop sleep
                    if c.get("isFailed") or c.get("dispatchState") == "FAILED":
                        msg = "; ".join(t for _, t in job_messages(c))[:300]
                        log(f"Window {w['n']}: job FAILED: {msg}")
                        retry_or_fail(w, args, f"failed: {msg}")
                        _release_slot(w["n"])
                        man.save()
                        continue
                    if not c.get("isDone"):
                        continue
                    bad = incomplete_reasons(c)
                    if bad and not args.accept_incomplete:
                        log(f"Window {w['n']}: finished with indexer errors (data may be partial): {bad[0][:160]}")
                        sp.control(w["sid"], "cancel")
                        retry_or_fail(w, args, f"incomplete: {bad[0][:200]}")
                        _release_slot(w["n"])
                        man.save()
                        continue
                    trunc = truncation_warnings(c)
                    if trunc:
                        for t in trunc:
                            if t not in warned_trunc:
                                warned_trunc.add(t)
                                log(f"WARNING window {w['n']}: {t}  -> results of this window are incomplete; "
                                    f"use smaller --chunk or replace the subsearch with a lookup.")
                            w["notes"].append(t)
                        if not args.accept_incomplete:
                            if not args.keep_jobs:
                                sp.control(w["sid"], "cancel")
                            retry_or_fail(w, args, f"truncated: {trunc[0][:200]}")
                            _release_slot(w["n"])
                            man.save()
                            continue
                    # 3) download
                    w["state"] = "downloading"
                    w["file"] = None if sink else f"part-{w['n']:04d}.{ext}"
                    man.save()
                    log(f"Window {w['n']}: done ({int(c.get('resultCount', 0)):,} results), downloading...")
                    pre_notes = len(w["notes"])
                    if sink:
                        sink.begin(w)
                        try:
                            w["records"] = download_job(sp, w["sid"], app, c, sink.rows, fmt, args.page_size,
                                                        quiet=True, notes=w["notes"])
                            short_notes = [n for n in w["notes"][pre_notes:] if n.startswith("short download:")]
                            if short_notes and not args.accept_incomplete:
                                sink.abort(w)
                                if not args.keep_jobs:
                                    sp.control(w["sid"], "cancel")
                                retry_or_fail(w, args, short_notes[0][:200])
                                _release_slot(w["n"])
                                man.save()
                                continue
                            sink.commit(w, w["records"])
                        except (AuthError, JobGone, requests.exceptions.RequestException):
                            sink.abort(w)       # the window is fetched again from its start
                            raise
                        except Exception:
                            sink.abort(w)       # the analysis failed: free this run's jobs on Splunk, then stop
                            cancel_active(man, sp)
                            raise
                        except BaseException:
                            sink.abort(w)       # killed: resumable, the jobs keep their TTL
                            raise
                    else:
                        part_path = man.dir / w["file"]
                        w["records"] = download_job(sp, w["sid"], app, c, part_path, fmt, args.page_size,
                                                    quiet=True, notes=w["notes"])
                        short_notes = [n for n in w["notes"][pre_notes:] if n.startswith("short download:")]
                        if short_notes and not args.accept_incomplete:
                            part_path.unlink(missing_ok=True)
                            if not args.keep_jobs:
                                sp.control(w["sid"], "cancel")
                            retry_or_fail(w, args, short_notes[0][:200])
                            _release_slot(w["n"])
                            man.save()
                            continue
                    w["state"] = "done"
                    _release_slot(w["n"])
                    w["finished"] = datetime.now().isoformat(timespec="seconds")
                    if args.accept_incomplete and (trunc or short_notes or bad):
                        w["outcome"] = "accepted_partial"
                        if trunc:
                            w["truncated"] = True
                    elif short_notes:
                        w["outcome"] = "short"
                    elif trunc:
                        w["outcome"] = "truncated"
                        w["truncated"] = True
                    elif int(w.get("attempts") or 1) > 1:
                        w["outcome"] = "complete after retry"
                        w.pop("truncated", None)
                    else:
                        w["outcome"] = "complete"
                        w.pop("truncated", None)
                    man.save()
                    next_submit = 0  # a slot on Splunk is free again
                    log(f"Window {w['n']}: " + (f"analysed {w['records']:,} records" if sink
                                                else f"saved {w['records']:,} records to {w['file']}"))
                    if packer:
                        packer.submit(exportfiles.pack_part, man.dir / w["file"], log)
                    if not args.keep_jobs:
                        sp.control(w["sid"], "cancel")  # free disk quota on Splunk
                        disk.pop(w["sid"], None)

                if time.time() - last_status > 60:
                    summarize(man, sp)
                    last_status = time.time()
                time.sleep(args.poll)

            except AuthError as e:
                man.save()
                sp.reauth_wait(str(e))
            except JobGone as e:
                for w in man.windows:
                    if w["sid"] == str(e) and w["state"] in ("running", "downloading"):
                        log(f"Window {w['n']}: job vanished during download; restarting it")
                        restart(w, sp, args, "job vanished during download")
                        _release_slot(w["n"])
                man.save()
            except requests.exceptions.RequestException as e:
                man.save()
                log(f"Network problem ({type(e).__name__}); laptop asleep or VPN down? Retrying in 30s...")
                time.sleep(30)
    finally:
        _leave_search_wait()
        for wn in list(held_slots):
            _release_slot(wn)

    if packer:
        packer.shutdown(wait=True)      # finish compressing before reporting, merging or the next step reads them
    summarize(man, sp, final=True)
    failed = [w for w in man.windows if w["state"] == "failed"]
    if failed:
        log(f"{len(failed)} window(s) failed after {args.max_attempts} attempts. Fix the cause and rerun with "
            f"--retry-failed to try them again. Not merging yet.")
        sys.exit(2)
    if args.merge and not sink:
        merge(man, fmt)
    files = [w["file"] for w in sorted(man.windows, key=lambda w: w["earliest"]) if w["file"]]
    if files and not args.merge:
        z = (man.dir / (files[0] + ".zip")).exists()
        log(f"Results are in {man.dir} ({files[0]}{'.zip' if z else ''} = earliest window). "
            f"Add --merge for a single file.")


def restart(w, sp, args, why):
    """Resubmit a window whose job expired or vanished (sleep, TTL). Not the query's fault, so it doesn't
    use one of max_attempts; the job is cancelled in case Splunk still holds part of it. A window whose jobs
    keep expiring (a job TTL shorter than its download, say) does count after MAX_RESTARTS, so it can't loop."""
    cancel_quietly(sp, w["sid"])
    w["restarts"] = w.get("restarts", 0) + 1
    if w["restarts"] <= MAX_RESTARTS:
        w["notes"].append(why)
        w["state"], w["sid"] = "pending", None
        w["attempts"] = max(0, w["attempts"] - 1)
    else:
        retry_or_fail(w, args, f"{why} (more than {MAX_RESTARTS} times: counted as an attempt)")


def cancel_quietly(sp, sid):
    """Best-effort cancel: the job may already be gone, and cleanup must never stop the run."""
    if not sid:
        return
    try:
        sp.control(sid, "cancel")
    except Exception as e:
        log(f"(could not cancel job {sid}: {type(e).__name__})")


def cancel_active(man, sp):
    """Before a fatal exit: cancel the jobs this run started, which nobody would collect otherwise."""
    for w in man.windows:
        if w["state"] in ("running", "downloading") and w["sid"]:
            log(f"Window {w['n']}: cancelling job {w['sid']} before exiting")
            cancel_quietly(sp, w["sid"])
            w["state"], w["sid"] = "pending", None
            w["attempts"] = max(0, w["attempts"] - 1)
    man.save()


def recover_submitting(man, sp):
    """A `submitting` window crashed between create and saving its SID. Its job, if any, carries the
    window's marker: cancel it (adopting would need the same checks as a fresh job for no real gain)
    and submit the window again. The lost attempt was not the query's fault, so it is given back."""
    for w in [w for w in man.windows if w["state"] == "submitting"]:
        refused = []
        for sid in sp.find_jobs(w["marker"]) if w.get("marker") else []:
            log(f"Window {w['n']}: cancelling job {sid} left over from an interrupted submit")
            ok, text = sp.control(sid, "cancel")
            if not ok:
                refused.append((sid, text))
        if refused:
            # the marker is the only way to find that job again: keep it until the cancel goes through
            w["cancel_tries"] = w.get("cancel_tries", 0) + 1
            if w["cancel_tries"] < MAX_CANCEL_TRIES:
                log(f"Window {w['n']}: Splunk refused the cancel ({refused[0][1][:160]}); retrying")
                man.save()
                continue
            log(f"Window {w['n']}: Splunk refused to cancel job(s) {', '.join(s for s, _ in refused)} "
                f"{w['cancel_tries']} times; leaving them to expire after their TTL and going on")
        w.pop("cancel_tries", None)
        w["state"], w["marker"], w["sid"] = "pending", None, None
        w["attempts"] = max(0, w["attempts"] - 1)
        man.save()


def retry_or_fail(w, args, why):
    w["notes"].append(why)
    low = str(why or "").lower()
    if low.startswith("truncated:"):
        w["outcome"] = "truncated"
    elif low.startswith("short download:"):
        w["outcome"] = "short"
    elif low.startswith("incomplete:"):
        w["outcome"] = "incomplete"
    else:
        w["outcome"] = "failed"
    if w["attempts"] >= args.max_attempts:
        w["state"] = "failed"
        log(f"Window {w['n']}: giving up after {w['attempts']} attempts")
    else:
        w["state"] = "pending"
    w["sid"] = None


def summarize(man, sp, final=False):
    ws = man.windows
    by = {}
    for w in ws:
        by[w["state"]] = by.get(w["state"], 0) + 1
    recs = sum(w["records"] for w in ws if w["state"] == "done")
    parts = ", ".join(f"{k}={v}" for k, v in sorted(by.items()))
    log(f"{'FINISHED' if final else 'Progress'}: {parts} | {recs:,} records saved")
    if not final:
        for w in ws:
            if w["state"] == "running" and w["sid"]:
                try:
                    c = sp.job(w["sid"])
                    if c:
                        log(f"    window {w['n']}: {fmt_status(c)}")
                except (AuthError, requests.exceptions.RequestException):
                    raise
                except Exception:
                    pass


def output_format(fmt, out):
    """The format of a single download: JSONL (Stage 4.2, X7). A .csv output name is refused rather than filled
    with JSON lines."""
    if str(out).lower().endswith(".csv"):
        sys.exit(f"{out}: Voyager writes JSONL only (no CSV: Excel runs logged values such as =HYPERLINK(...) "
                 f"as formulas). Name the output .jsonl.")
    return fmt or "jsonl"


def check_format(man):
    """A run an older SplunkVoyager started in CSV: finished, its parts stay readable; unfinished, it cannot go on
    (Voyager writes no CSV) and is started again in a new folder."""
    if man.data.get("format", "jsonl") == "jsonl":
        return
    if any(w["state"] != "done" for w in man.windows):
        sys.exit(f"{man.path} is an unfinished CSV export of an older SplunkVoyager, which now writes JSONL only. "
                 f"Start it again in a new --out-dir; the finished CSV parts here stay readable.")


def merge(man, fmt):
    if fmt != "jsonl":
        log(f"{man.dir} holds CSV parts of an older SplunkVoyager: they are not merged (Voyager writes no CSV).")
        return
    out = man.dir / "merged.jsonl"
    total = 0
    with open(out, "w", encoding="utf-8", newline="") as fo:
        from voyager import exportfiles
        avail = {pt.name: pt for pt in exportfiles.parts(man.dir, "jsonl")}
        for w in sorted(man.windows, key=lambda w: w["earliest"]):
            pt = avail.get(w["file"] or "")
            if pt is None:
                continue
            with pt.open() as fi:
                for line in fi:
                    if line.strip():
                        fo.write(line if line.endswith("\n") else line + "\n")
                        total += 1
    man.data["merged"] = {"file": out.name, "records": total, "at": datetime.now().isoformat(timespec="seconds")}
    man.save()
    log(f"Merged {total:,} records into {out}")


# --------------------------------------------------------------------------- simple commands
def wait_done(sp, sid, poll, keepalive_ttl):
    log(f"Looking up job {sid} (big jobs can take a minute or more to answer)...")
    while True:
        t = time.time()
        c = sp.job(sid)
        if time.time() - t > 5:
            log(f"  (Splunk took {time.time() - t:.0f}s to answer the status request)")
        if c is None:
            sys.exit(f"Job {sid} not found (404): it expired or belongs to another user/app.")
        log("  " + fmt_status(c))
        if c.get("isFailed") or c.get("dispatchState") == "FAILED":
            describe_done(c)
            sys.exit("Job failed.")
        if c.get("isDone"):
            describe_done(c)
            return c
        sp.control(sid, "setttl", ttl=str(keepalive_ttl))
        time.sleep(poll)


def cmd_single(args, sp, sid, app, resume):
    out = Path(args.out)
    fmt = output_format(args.format, out)
    while True:
        try:
            c = wait_done(sp, sid, args.poll, args.job_ttl)
            start = count_records(out, fmt) if resume and out.exists() else 0
            if start:
                log(f"Resuming at record {start:,}")
            n = download_job(sp, sid, app, c, out, fmt, args.page_size, start_offset=start)
            if n == 0:
                log("No data could be retrieved from this job (it is empty or its results were lost).")
            else:
                log(f"Wrote {n:,} records to {out}")
            return
        except AuthError as e:
            sp.reauth_wait(str(e))
            resume = True
        except JobGone:
            sys.exit(f"Job {sid} expired during download. Rerun the search (use `run` for resumable exports).")
        except requests.exceptions.RequestException as e:
            log(f"Network problem ({type(e).__name__}); retrying in 30s...")
            time.sleep(30)
            resume = True


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default=DEFAULT_BASE, help="Splunk Web URL (default: Voyager settings / SPLUNK_BASE)")
    ap.add_argument("--locale", default=DEFAULT_LOCALE)
    ap.add_argument("--db", help="SplunkVoyager database (default: data\\splunkvoyager.db next to this script)")
    ap.add_argument("--cookies", help="cookie JSON from SplunkVoyager, or a text file with a raw Cookie header")
    ap.add_argument("--timeout", type=int, default=300, help="seconds to wait for any single Splunk reply")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (corporate MITM proxies)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("-f", "--format", choices=["jsonl"], default=None,
                       help="jsonl (the only format: Voyager writes no CSV, which Excel would run as formulas)")
        p.add_argument("--page-size", type=int, default=PAGE_SIZE)
        p.add_argument("--poll", type=int, default=15, help="seconds between status checks")
        p.add_argument("--job-ttl", type=int, default=3 * 86400,
                       help="lifetime (s) kept on Splunk jobs so they survive laptop sleep (default 3 days)")
        p.add_argument("--app", help="app context (default: from URL, else your default app)")
        p.add_argument("--search-level", choices=["fast", "smart", "verbose"], default=None,
                       help="Splunk search mode. fast (default) skips field discovery; use smart or "
                            "verbose when exporting raw events and you want all extracted fields")

    p = sub.add_parser("run", help="resumable export split into time windows (recommended)")
    p.add_argument("query", nargs="?", help="SPL, or @file.spl. Omit to resume the run in --out-dir")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--earliest")
    p.add_argument("--latest", default=None)
    p.add_argument("--chunk", help="window size, e.g. 30m, 6h, 1d (default: whole range as one window)")
    p.add_argument("--max-jobs", type=int, default=2, help="windows running at once on Splunk (default 2)")
    p.add_argument("--newest-first", action="store_true", help="(the default) plan and submit the latest window first")
    p.add_argument("--oldest-first", action="store_true", help="plan and submit the earliest window first")
    p.add_argument("--grow", action="store_true",
                   help="first window is --chunk long, each next one doubles up to --max-chunk")
    p.add_argument("--max-chunk", default="1d", help="largest window with --grow (default 1d)")
    p.add_argument("--quota-mb", type=int, default=0,
                   help="hold new jobs while this run's jobs use this much Splunk search disk (default 0 = off)")
    p.add_argument("--max-attempts", type=int, default=4)
    p.add_argument("--accept-incomplete", action="store_true",
                   help="keep windows that finished with indexer-peer errors instead of rerunning them")
    p.add_argument("--retry-failed", action="store_true", help="give failed windows another set of attempts")
    p.add_argument("--keep-jobs", action="store_true", help="don't delete finished jobs from Splunk")
    p.add_argument("--no-pack", action="store_true",
                   help="keep one part file per window instead of packing them into export.zip when the run completes")
    p.add_argument("--merge", action="store_true",
                   help="also write all windows into one merged file at the end (off by default)")
    common(p)

    p = sub.add_parser("sid", help="download results of an existing job")
    p.add_argument("sid", help="SID or full Splunk search URL containing ?sid=")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--resume", action="store_true", help="append to an existing partial output file")
    common(p)

    p = sub.add_parser("search", help="one job over the whole range (no windows, not resumable)")
    p.add_argument("query", help="SPL (or @file.spl)")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--earliest", default="-24h@h")
    p.add_argument("--latest", default="now")
    common(p)

    for name, hlp in (("status", "show job status"), ("touch", "extend a job's lifetime")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("sid")
        if name == "touch":
            p.add_argument("--ttl", type=int, default=86400)
    p = sub.add_parser("delete", aliases=["cancel"], help="delete one or more jobs (SIDs or search URLs)")
    p.add_argument("sids", nargs="+")
    p.add_argument("--verify-minutes", type=int, default=10,
                   help="how long to wait for a job to disappear after each method (default 10)")

    a = ap.parse_args()
    if not a.base:
        sys.exit("No Splunk URL: set it in Voyager's Settings page, SPLUNK_BASE, or --base https://splunk.example.com")
    if a.insecure:
        requests.packages.urllib3.disable_warnings()
    host = urlparse(a.base).hostname
    sp = Splunk(a.base, a.locale, lambda quiet: find_cookies(a.cookies, a.db, host, quiet),
                verify=not a.insecure, timeout=a.timeout)
    while True:
        try:
            user, _ = sp.whoami()
            break
        except AuthError as e:
            if a.cmd in ("status", "touch", "delete", "cancel"):
                sys.exit(f"Auth failed ({e}). Reload a Splunk page with SplunkVoyager running, or refresh "
                         f"SPLUNK_COOKIE.")
            sp.reauth_wait(str(e))
    log(f"Authenticated as {user}")

    if a.cmd in ("delete", "cancel"):
        failed = []
        for raw in a.sids:
            sid, _ = parse_sid(raw)
            log(f"Deleting job {sid}")
            if sp.delete_job(sid, a.verify_minutes):
                log(f"  -> {sid} is gone")
            else:
                failed.append(sid)
                log(f"  -> could not remove {sid}")
        if failed:
            log("Some jobs could not be removed. Splunk still deletes them when their lifetime runs out "
                "(see `status <SID>` for ttl); otherwise ask a Splunk admin to remove the dispatch "
                "directory: " + ", ".join(failed))
            sys.exit(1)
        return

    if a.cmd in ("status", "touch"):
        sid, _ = parse_sid(a.sid)
        if a.cmd == "status":
            c = sp.job(sid)
            if c:
                print(fmt_status(c))
                describe_done(c) if c.get("isDone") else None
            else:
                print(f"Job {sid} not found (expired?)")
        else:
            ok, msg = sp.control(sid, "setttl", ttl=str(a.ttl))
            print("TTL updated" if ok else f"Failed: {msg}")
        return

    try:
        if a.cmd == "run":
            if a.retry_failed:
                man = Manifest(a.out_dir)
                if man.exists():
                    man.load()
                    for w in man.windows:
                        if w["state"] == "failed":
                            w["state"], w["attempts"] = "pending", 0
                    man.save()
            run(a, sp)
        elif a.cmd == "sid":
            sid, url_app = parse_sid(a.sid)
            cmd_single(a, sp, sid, a.app or url_app or sp.default_app, a.resume)
        else:
            q = Path(a.query[1:]).read_text(encoding="utf-8") if a.query.startswith("@") else a.query
            app = a.app or sp.default_app
            sid = sp.create(app, q, parse_time(a.earliest), parse_time(a.latest), a.job_ttl,
                            level=a.search_level or "fast")
            log(f"Started job SID={sid}  (resume with: sid {sid} --app {app} -o {a.out} --resume)")
            cmd_single(a, sp, sid, app, False)
    except KeyboardInterrupt:
        log("Interrupted. Splunk jobs keep running; rerun the same command to continue.")
        sys.exit(130)


if __name__ == "__main__":
    main()
