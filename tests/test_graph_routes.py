"""G5: the graph API (change feed, clusters, node details, transforms) and the canvas page."""
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.graph import store  # noqa: E402
from voyager.graph.store import Fact  # noqa: E402

SPLUNK = "https://splunk.example.com"
HUB = ("ip", "198.51.100.23")
EVIL = "</script><script>alert(1)</script>.example"


def fact(src, dst, count=1, rel="seen-with", excerpt="raw"):
    return Fact(src=src, dst=dst, rel=rel, count=count, first=100.0, last=200.0, index="main", sourcetype="fw",
                parser="generic", parser_version="1", excerpt=excerpt)


class GraphRoutesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs = voyager_settings
        cls._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP", "VOYAGER_URL"):
            os.environ.pop(k, None)
        voyager_settings.save({"instances": [{"name": "prod", "base": SPLUNK}]})
        from app.models import database as _db
        from app.services import session as _sess
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        from app.services import workbench as wb
        cls.wb = wb
        cls._inv_root = wb.INV_ROOT
        wb.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        cls.inv = wb.create_investigation("Case one", "-7d", "now")["slug"]
        d = wb.INV_ROOT / cls.inv
        st = store.open_store(d / "graph.db")
        st.set_run_meta("r1.s0.ip.0", {"run": "r1", "step": 0, "transform": "anywhere", "kind": "ip",
                                       "values": [HUB[1]], "spl": 'index=* "198.51.100.23"'})
        facts = [fact(HUB, ("ip", f"10.0.0.{i}"), count=i + 1) for i in range(120)]
        facts += [fact(HUB, ("domain", EVIL), 5, excerpt="<img src=x onerror=alert(1)>"),
                  fact(HUB, ("account", "jdoe"), 3), fact(("account", "jdoe"), ("host", "ws-01"), 2)]
        st.ingest_window("r1.s0.ip.0", {"n": 1, "earliest": 0, "latest": 1000}, "h", facts, {"events": 1})
        st.close()

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.wb.INV_ROOT = cls._inv_root
        cls.tmp.cleanup()

    def c(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        return c

    def url(self, tail=""):
        return f"/api/inv/{self.inv}/graph{tail}"

    def test_needs_token(self):
        c = self.app.test_client()
        for method, path in (("get", self.url()), ("get", self.url("/node?kind=ip&key=x")),
                             ("get", self.url("/cluster/1-ip")), ("get", "/api/transforms?kind=ip"),
                             ("post", f"/api/inv/{self.inv}/transform")):
            r = getattr(c, method)(path, json={})
            self.assertEqual(r.status_code, 403, path)

    def test_since_and_304(self):
        c = self.c()
        r = c.get(self.url("?since=0"))
        self.assertEqual(r.status_code, 200)
        g = r.get_json()
        v = g["version"]
        self.assertEqual(r.headers["ETag"], f'"{v}"')
        r2 = c.get(self.url(f"?since={v}"), headers={"If-None-Match": f'"{v}"'})
        self.assertEqual(r2.status_code, 304)
        r3 = c.get(self.url(f"?since={v}"))
        self.assertEqual((r3.get_json()["entities"], r3.get_json()["relations"]), ([], []))
        # a node that links elsewhere stays visible even next to a cluster
        keys = {(e["kind"], e["key"]) for e in g["entities"]}
        self.assertTrue({HUB, ("account", "jdoe"), ("host", "ws-01"), ("domain", EVIL)} <= keys)
        self.assertFalse(any(k == "ip" and key.startswith("10.0.0.") for k, key in keys))

    def test_cluster_paging_covers_all(self):
        c = self.c()
        g = c.get(self.url("?since=0")).get_json()
        cl = [x for x in g["clusters"] if x["kind"] == "ip"]
        self.assertEqual(len(cl), 1)
        self.assertEqual((cl[0]["of"], cl[0]["size"]), (list(HUB), 120))
        self.assertFalse([r for r in g["relations"] if r["dst"][0] == "ip"])
        seen = []
        for off in range(0, 150, 50):
            page = c.get(self.url(f"/cluster/{cl[0]['cluster']}?offset={off}&limit=50")).get_json()
            seen += [m["key"] for m in page["members"]]
            self.assertEqual(page["size"], 120)
        self.assertEqual(sorted(seen), sorted(f"10.0.0.{i}" for i in range(120)))
        self.assertEqual(seen[0], "10.0.0.119")                     # most events first
        self.assertEqual(len(c.get(self.url(f"/cluster/{cl[0]['cluster']}?limit=5000")).get_json()["members"]), 120)
        self.assertEqual(c.get(self.url("/cluster/zzz")).status_code, 404)
        # node details page through the hub's relations too, with provenance
        n = c.get(self.url(f"/node?kind=ip&key={HUB[1]}&offset=0&limit=50")).get_json()
        self.assertEqual((n["node"]["degree"], len(n["relations"])), (122, 50))
        p = n["relations"][0]["provenance"][0]
        self.assertEqual((p["spl"], p["earliest"], p["latest"]), ('index=* "198.51.100.23"', 0, 1000))
        self.assertEqual(c.get(self.url("/node?kind=ip&key=192.0.2.1")).status_code, 404)

    def test_hostile_labels_escaped(self):
        c = self.c()
        for r in (c.get(self.url("?since=0")), c.get(self.url("/node?kind=domain&key=" + EVIL.replace("/", "%2F")))):
            self.assertEqual(r.mimetype, "application/json")
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
        n = r.get_json()
        self.assertEqual(n["node"]["key"], EVIL.lower())
        self.assertEqual(n["relations"][0]["provenance"][0]["excerpt"], "<img src=x onerror=alert(1)>")

    def test_transform_post_starts_job(self):
        c = self.c()
        kinds = c.get("/api/transforms?kind=host").get_json()
        self.assertEqual({t["name"] for t in kinds["transforms"]}, {"anywhere", "same-host"})
        self.assertNotIn("spl", kinds["transforms"][0])
        with unittest.mock.patch.object(self.wb, "_spawn", lambda jd: None):
            r = c.post(f"/api/inv/{self.inv}/transform", json={"kind": "ip", "key": HUB[1], "transform": "anywhere"})
            self.assertEqual(r.status_code, 200, r.get_json())
            jid = r.get_json()["job"]
            job = json.loads((self.wb.INV_ROOT / self.inv / "jobs" / jid / "job.json").read_text())
            self.assertEqual(job["steps"][0]["argv"][-2:], ["--", HUB[1]])
            r = c.post(f"/api/inv/{self.inv}/transform", json={"kind": "ip", "key": HUB[1], "machine": "two-hops"})
            self.assertEqual(r.status_code, 200, r.get_json())

    def test_graph_page_serves(self):
        import re
        c = self.c()
        slug = self.wb.create_investigation(EVIL, "-7d", "now")["slug"]
        r = c.get(f"/investigations/{slug}/graph")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertNotIn("<script>alert(1)", html)                  # the name is escaped in the title and the data
        m = re.search(r'<script type="application/json" id="gx-data">(.*?)</script>', html, re.S)
        data = json.loads(m.group(1))
        self.assertEqual((data["slug"], data["name"], data["instance"]["base"]), (slug, EVIL, SPLUNK))
        self.assertIn("ip", data["kinds"])
        self.assertIn("js/graph.js", html)
        self.assertEqual(c.get("/investigations/no-such-case/graph").status_code, 404)
        self.assertIn(f"/investigations/{slug}/graph", c.get(f"/investigations/{slug}").get_data(as_text=True))
        # the canvas polls fast only while a transform job of this case is queued or running
        self.assertEqual(c.get(f"/api/inv/{slug}/graph").headers["X-Graph-Running"], "0")
        with unittest.mock.patch.object(self.wb, "_spawn", lambda jd: None):
            c.post(f"/api/inv/{slug}/transform", json={"kind": "ip", "key": HUB[1], "transform": "anywhere"})
        r = c.get(f"/api/inv/{slug}/graph", headers={"If-None-Match": '"0"'})
        self.assertEqual((r.status_code, r.headers["X-Graph-Running"]), (304, "1"))

    def test_unknown_transform_400(self):
        c = self.c()
        with unittest.mock.patch.object(self.wb, "_spawn", lambda jd: None):
            for body in ({"kind": "ip", "key": HUB[1], "transform": "nope"}, {"kind": "ip", "key": "x", "transform": "anywhere"},
                         {"kind": "ip", "key": HUB[1]}, {"kind": "ip", "key": HUB[1], "machine": "nope"}):
                self.assertEqual(c.post(f"/api/inv/{self.inv}/transform", json=body).status_code, 400, body)
        self.assertEqual(c.get("/api/transforms?kind=planet").status_code, 400)
        self.assertEqual(c.get("/api/inv/no-such-case/graph").status_code, 404)


if __name__ == "__main__":
    unittest.main()
