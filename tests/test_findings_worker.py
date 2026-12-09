"""Stage 8 (T1): the findings worker (what the web server runs in a separate process) on a Release 4 findings.json:
the overview, a page of each list (offset/limit, the hidden ones following the blocklist) and the conversion."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import blocklist, findings_worker  # noqa: E402

RELEASE4 = ROOT / "tests" / "fixtures" / "release4" / "findings.json"
BL = blocklist.Blocklist("10.9.0.0/16\n", single_label=True)


class FindingsWorkerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.nd = Path(self.tmp.name)
        shutil.copy(RELEASE4, self.nd / "findings.json")

    def test_overview_of_a_release4_file(self):
        o = findings_worker.overview(self.nd, BL, 2)
        self.assertEqual(o["layout"], "legacy")
        self.assertEqual(o["categories"], {"sqli": 3, "rce": 2, "xss": 1, "not_attack": 5})
        self.assertEqual([s["value"] for s in o["sources"]], ["203.0.113.7", "198.51.100.23"])     # first n kept
        self.assertEqual((o["sources_total"], o["callbacks_total"]), (3, 3))
        self.assertEqual([c["value"] for c in o["callbacks"]],
                         ["evil.example.org", "http://svc:W•••s@192.0.2.5/admin"])
        self.assertEqual(o["hidden_total"], {"sources": 1, "callbacks": 1})
        self.assertEqual([(h["value"], h["rule"]) for h in o["hidden"]["sources"]], [("10.9.4.4", "10.9.0.0/16")])
        self.assertEqual([(h["value"], h["rule"]) for h in o["hidden"]["callbacks"]], [("intranet", "single-label name")])
        self.assertEqual((o["credentials_total"], o["credential_sites"]), (1, ["shop.example"]))

    def test_page_offset_limit_and_hidden(self):
        p = findings_worker.page(self.nd, BL, "sources", 1, 2)
        self.assertEqual((p["total"], p["offset"]), (3, 1))
        self.assertEqual([r["value"] for r in p["rows"]], ["198.51.100.23", "192.0.2.200"])
        p = findings_worker.page(self.nd, BL, "callbacks", 2, 5)
        self.assertEqual([r["value"] for r in p["rows"]], ["10.0.0.1"])
        p = findings_worker.page(self.nd, BL, "hidden-sources", 0, 10)
        self.assertEqual([(r["value"], r["rule"]) for r in p["rows"]], [("10.9.4.4", "10.9.0.0/16")])
        self.assertEqual(findings_worker.page(self.nd, BL, "hidden-callbacks", 1, 10), {"rows": [], "total": 1, "offset": 1})
        none = blocklist.Blocklist("", single_label=False)                 # nothing hidden: every source shown
        self.assertEqual(findings_worker.page(self.nd, none, "sources", 0, 10)["total"], 4)
        self.assertEqual(findings_worker.page(self.nd, none, "hidden-sources", 0, 10)["total"], 0)
        with self.assertRaises(ValueError):
            findings_worker.page(self.nd, BL, "targets", 0, 10)

    def test_convert_keeps_the_view(self):
        view = findings_worker.overview(self.nd, BL, 2)
        pages = {w: findings_worker.page(self.nd, BL, w, 0, 10)
                 for w in ("sources", "callbacks", "hidden-sources", "hidden-callbacks")}
        self.assertEqual(findings_worker.convert(self.nd), {"sources": 4, "callbacks": 4, "targets": 1, "credentials": 1})
        self.assertFalse((self.nd / "findings.json").exists())
        self.assertEqual((self.nd / "findings.json.bak").read_bytes(), RELEASE4.read_bytes())
        self.assertTrue((self.nd / "findings" / "summary.json").is_file())
        self.assertEqual(findings_worker.overview(self.nd, BL, 2), {**view, "layout": "dir"})
        self.assertEqual({w: findings_worker.page(self.nd, BL, w, 0, 10) for w in pages}, pages)
        summary = json.loads((self.nd / "findings" / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["counts"]["sources"], 4)


if __name__ == "__main__":
    unittest.main()
