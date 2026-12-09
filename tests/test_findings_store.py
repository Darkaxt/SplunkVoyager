"""Stage 7 (H3, H5): a run's findings are one record per line per list plus a summary written last; pages are read
by streaming; a Release 4 findings.json is still read and can be converted."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import blocklist, findings_store  # noqa: E402
from voyager.network import report  # noqa: E402

RELEASE4 = ROOT / "tests" / "fixtures" / "release4" / "findings.json"
WHICH = ("sources", "callbacks", "hidden-sources", "hidden-callbacks")


def big_findings(n=1200):
    """A findings dict as Release 4 wrote it: n sources (every tenth in 10.9.0.0/16), n // 2 callbacks."""
    src = [{"value": f"10.9.0.{i % 250}" if i % 10 == 0 else f"203.0.{i // 250}.{i % 250}", "requests": n - i,
            "categories": ["sqli"], "first": "2026-11-01T00:00:00", "last": "2026-11-02T00:00:00",
            "targets": ["shop.example"]} for i in range(n)]
    cb = [{"value": f"cb{i}.example.org", "kind": "host", "internal": False, "units": n - i, "categories": ["rce"],
           "display": f"cb{i}.example.org"} for i in range(n // 2)]
    return {"sources": src, "callbacks": cb,
            "targets": [{"site": "shop.example", "requests": 5, "paths": 2, "categories": ["sqli"]}],
            "categories": {"sqli": 3, "rce": 1},
            "credentials": [{"kind": "password", "site": "shop.example", "path": "/login", "param": "pw", "user": "jdoe",
                             "masked": "S•••!", "length": 5, "fingerprint": "abc", "requests": 1, "status": ["302"],
                             "sources": 1, "attack_sources": [], "first": None, "last": None, "same_secret": []},
                            {"kind": "password", "site": "files.example", "path": "/", "param": "p", "user": "x",
                             "masked": "W•••s", "length": 5, "fingerprint": "def", "requests": 1, "status": ["200"],
                             "sources": 1, "attack_sources": [], "first": None, "last": None, "same_secret": []}]}


def old_overview(f, bl, n):
    """What Release 4's findings_worker.page returned for a findings dict (the reference)."""
    f = blocklist.filter_findings(f, bl)
    hid, creds = f["hidden"], f.get("credentials") or []
    return {"categories": f.get("categories"),
            "sources": f["sources"][:n], "sources_total": len(f["sources"]),
            "callbacks": f["callbacks"][:n], "callbacks_total": len(f["callbacks"]),
            "hidden": {k: hid[k][:n] for k in ("sources", "callbacks")},
            "hidden_total": {k: len(hid[k]) for k in ("sources", "callbacks")},
            "credentials_total": len(creds),
            "credential_sites": list(dict.fromkeys(c.get("site") for c in creds))[:6]}


def old_list(f, bl, which):
    f = blocklist.filter_findings(f, bl)
    return f[which] if which in ("sources", "callbacks") else f["hidden"][which.split("-", 1)[1]]


def all_pages(nd, bl, which, limit=500):
    rows, off = [], 0
    while True:
        p = findings_store.page(nd, bl, which, off, limit)
        rows += p["rows"]
        off += limit
        if off >= p["total"]:
            return rows, p["total"]


BL = blocklist.Blocklist("10.9.0.0/16\n", single_label=True)


class FindingsStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.nd = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def analysis(self):
        units = []
        for i in range(30):
            cat = "not_attack" if i % 5 == 0 else ("sqli" if i % 2 else "rce")
            units.append({"unit_id": f"u{i}", "effective_category": cat, "analysis": {
                "category": cat, "artifacts": {"hosts": [f"cb{i % 7}.example.org", "10.0.0.1"],
                                               "urls": [f"http://cb{i % 3}.example.org/x"]}},
                "occurrences": [{"activity": {"request_count": i + 1, "source_ips": [f"203.0.113.{i % 9}"],
                                              "first_seen": f"2026-11-01T00:{i:02d}:00", "last_seen": f"2026-11-02T00:{i:02d}:00"},
                                 "target": {"site": f"s{i % 4}.example", "uri_path": f"/p{i % 3}"}}]})
        a = self.nd / "analysis.json"
        a.write_text(json.dumps({"meta": {"category_counts": {"sqli": 12, "rce": 12}}, "units": units}, indent=2),
                     encoding="utf-8")
        return a

    def test_iocs_writes_lists_and_summary_last(self):
        report.iocs(self.analysis(), self.nd / "findings")
        fd = self.nd / "findings"
        summary = json.loads((fd / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["version"], 1)
        for k in ("sources", "callbacks", "targets"):
            lines = findings_store.list_path(fd, summary, k).read_text(encoding="utf-8").splitlines()
            self.assertEqual(summary["counts"][k], len(lines), k)
            self.assertTrue(lines, k)
        self.assertEqual(summary["categories"], {"sqli": 12, "rce": 12})
        self.assertFalse((self.nd / "findings.json").exists())
        self.assertEqual(findings_store.location(self.nd)[0], "dir")
        # the lists are exactly what Release 4 put in findings.json, in the same order
        whole = findings_store.read_all(self.nd)
        src = [json.loads(x) for x in findings_store.list_path(fd, summary, "sources").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(whole["sources"], src)
        self.assertEqual(src[0]["requests"], max(s["requests"] for s in src))

    def test_page_streams_offset_limit_and_hidden_follow_the_blocklist(self):
        f = big_findings()
        findings_store.write(self.nd / "findings", f)
        before = {p.name: p.stat().st_mtime_ns for p in (self.nd / "findings").iterdir()}
        for which in WHICH:
            rows, total = all_pages(self.nd, BL, which)
            self.assertEqual(rows, old_list(f, BL, which), which)
            self.assertEqual(total, len(rows))
        self.assertTrue(all(r["rule"] == "10.9.0.0/16" for r in findings_store.page(self.nd, BL, "hidden-sources", 0, 500)["rows"]))
        self.assertEqual(findings_store.page(self.nd, BL, "hidden-sources", 0, 500)["total"], 120)
        none = blocklist.Blocklist("", single_label=True)
        self.assertEqual(findings_store.page(self.nd, none, "hidden-sources", 0, 500)["total"], 0)
        self.assertEqual(findings_store.page(self.nd, none, "sources", 0, 500)["total"], 1200)
        self.assertEqual(findings_store.overview(self.nd, BL, 50), {**old_overview(f, BL, 50), "layout": "dir"})
        self.assertEqual(before, {p.name: p.stat().st_mtime_ns for p in (self.nd / "findings").iterdir()})

    def test_release4_findings_json_reads_the_same(self):
        f = json.loads(RELEASE4.read_text(encoding="utf-8"))
        (self.nd / "findings.json").write_bytes(RELEASE4.read_bytes())
        self.assertEqual(findings_store.location(self.nd)[0], "legacy")
        self.assertEqual(findings_store.overview(self.nd, BL, 2), {**old_overview(f, BL, 2), "layout": "legacy"})
        for which in WHICH:
            self.assertEqual(all_pages(self.nd, BL, which, limit=2)[0], old_list(f, BL, which), which)

    def test_convert_keeps_the_view_and_a_backup(self):
        f = big_findings()
        (self.nd / "findings.json").write_text(json.dumps(f, indent=1), encoding="utf-8")
        view = findings_store.overview(self.nd, BL, 50)
        pages = {w: all_pages(self.nd, BL, w) for w in WHICH}
        findings_store.convert(self.nd)
        self.assertEqual(findings_store.location(self.nd)[0], "dir")
        self.assertTrue((self.nd / "findings.json.bak").is_file())
        self.assertFalse((self.nd / "findings.json").exists())
        self.assertEqual(findings_store.overview(self.nd, BL, 50), {**view, "layout": "dir"})
        self.assertEqual({w: all_pages(self.nd, BL, w) for w in WHICH}, pages)
        self.assertEqual(findings_store.read_all(self.nd), f)

    def test_credential_sites_are_all_kept(self):
        f = big_findings()
        f["credentials"] = [dict(f["credentials"][0], site=f"site{i}.example") for i in range(9)]
        findings_store.write(self.nd / "findings", f)
        s = json.loads((self.nd / "findings" / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(s["credential_sites"], [f"site{i}.example" for i in range(9)])
        self.assertEqual(s["counts"]["credentials"], 9)

    def test_missing_summary_means_not_ready(self):
        findings_store.write(self.nd / "findings", big_findings(20))
        os.remove(self.nd / "findings" / "summary.json")
        self.assertIsNone(findings_store.location(self.nd))
        (self.nd / "findings.json").write_bytes(RELEASE4.read_bytes())   # an older file beside it is still shown
        self.assertEqual(findings_store.location(self.nd)[0], "legacy")

    def test_rewrite_while_a_reader_holds_a_list_open(self):
        """I3: a page being read keeps its list open; a re-analysis rewriting the findings meanwhile must neither fail
        nor leave the run without findings (Windows refuses to replace or delete an open file)."""
        old, new = big_findings(300), big_findings(40)
        findings_store.write(self.nd / "findings", old)
        reading = findings_store._list_source(self.nd, "sources")
        first = next(reading)                                            # the old list is now open
        findings_store.write(self.nd / "findings", new)
        self.assertEqual([first] + list(reading), old["sources"])        # the reader finishes on what it started
        self.assertEqual(findings_store.read_all(self.nd), new)
        findings_store.write(self.nd / "findings", old)                  # nothing open now: older files are removed
        self.assertEqual(findings_store.read_all(self.nd), old)
        lists = sorted(p.name for p in (self.nd / "findings").iterdir() if p.name != "summary.json")
        self.assertEqual(len(lists), 4, lists)

    def test_reanalysis_argv_from_release4_writes_the_folder(self):
        (self.nd / "findings.json").write_bytes(RELEASE4.read_bytes())
        report.iocs(self.analysis(), self.nd / "findings.json")
        self.assertTrue((self.nd / "findings" / "summary.json").is_file())
        self.assertFalse((self.nd / "findings.json").exists())          # replaced, as the confirmation says
        self.assertEqual(findings_store.location(self.nd)[0], "dir")


if __name__ == "__main__":
    unittest.main()
