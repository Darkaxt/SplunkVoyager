"""
G8 reference measurement: memory of the server and job processes for one transform over 200,000 events.

    python tools/measure_transform.py [--events 200000] [--scratch DIR]

A mock Splunk (tests/mock_splunk.py, in this process, so it isn't counted) holds the events, every one of them
mentioning the transform's value. The app runs as its own process (waitress) on a scratch data folder, never the
real data/. The script starts the "Search everywhere" transform through the API and samples, every 0.25 s, the
working set of the server and of every process of the job (jobrun.py and its steps). It prints one JSON line:
peak of the server, of the job processes and of both together while working, and the server's idle working set
5 s after the job ended. Target (docs/MATURATION.md G8): under 1 GiB working, under 200 MiB idle.
"""
import argparse
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
VALUE = "198.51.100.77"
MiB = 1024 * 1024


def serve(scratch, port, token_file):
    """Child mode: the app on a scratch data folder (never data/), its token written to token_file."""
    sys.path.insert(0, str(ROOT))
    os.chdir(ROOT)
    import logging
    import voyager_settings
    voyager_settings.SETTINGS_PATH = Path(scratch) / "settings.json"
    from app import create_app
    for h in list(logging.getLogger().handlers):    # app.config logs to data/logs at import: keep data/ untouched
        if isinstance(h, logging.FileHandler):
            logging.getLogger().removeHandler(h)
            h.close()
    from app.services import workbench as wb
    wb.core.INV_ROOT = Path(scratch) / "investigations"
    app = create_app(data_dir=str(scratch))
    Path(token_file).write_text(app.config["VOYAGER_TOKEN"], encoding="utf-8")
    from waitress import serve as wserve
    wserve(app, host="127.0.0.1", port=port, threads=4)


def fill(mock, n):
    """n events over the mock's 3 days, all mentioning VALUE, with enough distinct neighbours to load the graph."""
    rnd = random.Random(11)
    mock.EV.clear()
    for i in range(n):
        t = mock.T0 + rnd.randint(0, 3 * 86400 - 1)
        host = f"srv-{rnd.randint(1, 500):03d}.corp.example"
        dst = f"10.{rnd.randint(0, 40)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
        user = f"user{rnd.randint(1, 2000)}"
        raw = (f"{mock.iso(t)} action=allowed src={VALUE} dst={dst} dport={rnd.choice((22, 80, 443, 3389))} "
               f"user={user} url=https://app{rnd.randint(1, 300)}.example/p/{i % 97} msg=\"session {i}\"")
        mock.EV.append({"t": t, "index": "net", "sourcetype": "fw:traffic", "host": host, "raw": raw})


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(url, token, body=None):
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Voyager-Token": token, "Content-Type": "application/json"},
                                 method="GET" if body is None else "POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"{}")


def ws(p):
    try:
        return p.memory_info().rss            # the working set on Windows
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0


def split(server, mark):
    """(server processes, job processes). The server is the --serve process and its descendants running this
    file (a venv python.exe is a launcher with the real interpreter as its child); the job is every other
    descendant plus any process whose command line names the scratch folder (a step whose parent jobrun.py
    has exited is no longer the server's descendant). A process outside the server's tree that names this file
    (this measuring process with the mock's events, a launcher such as the pipeline gate) is neither."""
    found = {}
    try:
        for p in server.children(recursive=True):
            found[p.pid] = p
    except psutil.NoSuchProcess:
        pass
    for p in psutil.process_iter(["cmdline"]):
        cmd = " ".join(p.info["cmdline"] or ()).replace("\\", "/").lower()
        if p.pid not in found and p.pid != server.pid and mark in cmd and "measure_transform.py" not in cmd:
            found[p.pid] = p
    srv, job = [server], []
    for p in found.values():
        try:
            mine = "measure_transform.py" in " ".join(p.cmdline())
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        (srv if mine else job).append(p)
    return srv, job


def measure(n, scratch):
    sys.path.insert(0, str(ROOT / "tests"))
    import mock_splunk as mock
    fill(mock, n)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mock.H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "settings.json").write_text(json.dumps(
        {"instances": [{"name": "mock", "base": f"http://127.0.0.1:{srv.server_address[1]}"}]}), encoding="utf-8")
    port, token_file = free_port(), scratch / "token.txt"
    env = {k: v for k, v in os.environ.items() if k not in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP")}
    env.update({"SPLUNK_COOKIE": "splunkd_8000=test", "VOYAGER_URL": "http://127.0.0.1:9"})
    child = subprocess.Popen([sys.executable, "-B", __file__, "--serve", str(scratch), str(port), str(token_file)],
                             cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(240):
            if token_file.is_file():
                try:
                    call(f"http://127.0.0.1:{port}/api/transforms?kind=ip", token_file.read_text())
                    break
                except OSError:
                    pass
            time.sleep(0.25)
        else:
            raise SystemExit("the app server didn't start")
        token, base = token_file.read_text(), f"http://127.0.0.1:{port}"
        server = psutil.Process(child.pid)
        mark = str(scratch).replace("\\", "/").lower()
        start_ws = sum(ws(p) for p in split(server, mark)[0])
        slug = call(f"{base}/api/inv", token, {"name": "Measure", "earliest": str(mock.T0),
                                                         "latest": str(mock.T0 + 3 * 86400)})["slug"]
        t0 = time.time()
        jid = call(f"{base}/api/inv/{slug}/transform", token, {"kind": "ip", "key": VALUE, "transform": "anywhere"})["job"]
        peak = {"server": 0, "job": 0, "total": 0}
        status, k = "queued", 0
        while status in ("queued", "waiting", "running"):
            srv_p, job_p = split(server, mark)
            s_ws, j_ws = sum(ws(p) for p in srv_p), sum(ws(p) for p in job_p)
            peak = {"server": max(peak["server"], s_ws), "job": max(peak["job"], j_ws),
                    "total": max(peak["total"], s_ws + j_ws)}
            if time.time() - t0 > 1800:
                raise SystemExit("the transform took longer than 30 minutes")
            k += 1
            if k % 4 == 0:                                   # the job's state, once a second (as the page polls)
                job = [j for j in call(f"{base}/api/inv/{slug}", token)["jobs"] if j["id"] == jid]
                status = job[0]["status"] if job else "?"
            time.sleep(0.25)
        took = time.time() - t0
        g = call(f"{base}/api/inv/{slug}/graph?since=0", token)
        time.sleep(5)
        idle = sum(ws(p) for p in split(server, mark)[0])
        return {"events": n, "job_status": status, "seconds": round(took, 1),
                "entities": len(g.get("entities", [])), "relations": len(g.get("relations", [])),
                "clusters": len(g.get("clusters", [])),
                "server_start_mib": round(start_ws / MiB, 1), "server_peak_mib": round(peak["server"] / MiB, 1),
                "job_peak_mib": round(peak["job"] / MiB, 1), "total_peak_mib": round(peak["total"] / MiB, 1),
                "server_idle_mib": round(idle / MiB, 1),
                "target_ok": peak["total"] < 1024 * MiB and idle < 200 * MiB}
    finally:
        child.terminate()
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            child.kill()
        srv.shutdown()


def main(argv=None):
    if argv is None and len(sys.argv) > 1 and sys.argv[1] == "--serve":
        return serve(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--events", type=int, default=200_000)
    a.add_argument("--scratch", help="scratch folder (default: a new temporary one, removed at the end)")
    a = a.parse_args(argv)
    own = not a.scratch
    scratch = Path(a.scratch or tempfile.mkdtemp(prefix="voyager-measure-"))
    try:
        print(json.dumps(measure(a.events, scratch)), flush=True)
    finally:
        if own:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    main()
