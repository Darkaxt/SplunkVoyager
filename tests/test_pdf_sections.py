"""The PDF report shows only what was found (owner, 2026-12-15): a section with nothing relevant in it is left out,
and one compact checks summary says what was checked: found (with its count and section), checked with nothing
relevant, partly checked or failed, not run or unknown. Missing logs are never an all-clear. Invented fixtures only."""
import html
import re
import sys
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.analyzers.incident import coverage, pdf_binary, pdf_report  # noqa: E402

T0 = 1760000000.0


def cov(status, module="m"):
    return coverage.make(module, eligible=4, scanned=4 if status != "incomplete" else 2, status=status)


def snap(status="verified_zero", modules=("splunk_export", "logons", "kerberos", "http", "windows"), episodes=(),
         **extra):
    s = {"keys": ["jdoe"], "period": [T0, T0 + 86400], "written": T0 + 90000, "episodes": list(episodes),
         "coverage": {m: cov(status, m) for m in modules},
         "answers": [{"key": "result", "label": "Result", "headline": "No detections were found in the period."}]}
    s.update(extra)
    return s


def episode(n, sev="high", state="chain", t=T0 + 3600):
    return {"id": n, "t": t, "t1": t + 60, "source": "web · access", "kind": "detection", "what": "SQL injection",
            "headline": "SQL injection", "summary": "a request carried SQL injection", "sev": sev, "state": state,
            "cats": ["detect"], "hosts": ["web-01"], "count": 1, "rule": "web.sqli",
            "events": [[t, "web-01", "GET /item.php?id=1%27 UNION SELECT 1--", "SQL injection request", {}]]}


def checks_of(page):
    """{check label: state word} from the checks summary."""
    box = page[page.index('id="sec-checks"'):]
    box = box[:box.index("</section>")]
    rows = re.findall(r'<td class="pdf-chk-name">([^<]+)</td>\s*<td[^>]*><span[^>]*>([A-Z ]+)</span>', box)
    return {html.unescape(k): v for k, v in rows}


def pdf_pages_text(data):
    """(page count, the text drawn) of a PDF the Python fallback wrote."""
    n = int(re.search(rb"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)", data).group(1))
    text = b"".join(zlib.decompress(m) for m in re.findall(rb"stream\n(.*?)\nendstream", data, re.S))
    return n, text


class PdfSectionsTest(unittest.TestCase):
    def test_an_empty_checked_case_is_one_page_of_checks(self):
        page = pdf_report.render_pdf_report("Case", snap(), creds=[])
        self.assertNotIn('class="pdf-empty"', page)                     # no "nothing recorded" filler anywhere
        for sec in ("sec-index", "sec-exec", "sec-forest", "sec-chain", "sec-creds", "sec-scope"):
            self.assertNotIn(f'id="{sec}"', page)
        states = checks_of(page)
        self.assertTrue(states)
        self.assertEqual(set(states.values()), {"CHECKED"})
        cover = page[page.index('id="sec-cover"'):page.index('class="pdf-cover-foot"')]
        self.assertIn('id="sec-checks"', cover)                         # on the first page, with the cover
        self.assertNotIn('class="pdf-kpi-grid"', page)                         # no tiles of zeros
        for txt in ("Report generated", "Report version", "Investigation period"):
            self.assertIn(txt, page)

    def test_missing_logs_are_never_an_all_clear(self):
        page = pdf_report.render_pdf_report("Case", snap(modules=("splunk_export",)), creds=[])
        states = checks_of(page)
        self.assertEqual(states["HTTP & network payloads"], "UNKNOWN")
        page = pdf_report.render_pdf_report("Case", snap(status="unobserved"), creds=[])
        self.assertEqual(set(checks_of(page).values()), {"NO LOGS"})
        page = pdf_report.render_pdf_report("Legacy", {"period": [T0, T0 + 60]}, creds=[])
        self.assertEqual(set(checks_of(page).values()), {"UNKNOWN"})

    def test_an_incomplete_pull_is_partial_and_a_finding_still_shows(self):
        s = snap(status="incomplete", episodes=[episode("E1")])
        page = pdf_report.render_pdf_report("Case", s, creds=[])
        states = checks_of(page)
        self.assertEqual(states["Attack chain & signal episodes"], "FOUND")
        self.assertEqual(states["HTTP & network payloads"], "PARTIAL")
        self.assertIn("partly checked", page[page.index('id="sec-checks"'):page.index('id="sec-chain"')])
        f = dict(snap(status="failed"))
        self.assertEqual(checks_of(pdf_report.render_pdf_report("Case", f, creds=[]))["Logons & account activity"],
                         "FAILED")

    def test_a_mixed_case_keeps_only_its_findings_in_the_contents(self):
        creds = [{"ref": "K1", "value": "Winter2026!", "verdict": "in clear", "cred_type": "Password",
                  "account": "jdoe", "hosts": ["web-01"], "shape": "word+digits"}]
        page = pdf_report.render_pdf_report("Case", snap(episodes=[episode("E1")]), creds=creds)
        for sec in ("sec-index", "sec-chain", "sec-creds"):
            self.assertIn(f'id="{sec}"', page)
        toc = page[page.index('id="sec-index"'):]
        toc = toc[:toc.index("</section>")]
        self.assertIn("#sec-chain", toc)
        self.assertIn("#sec-creds", toc)
        self.assertNotIn("#sec-http", toc)
        self.assertNotIn('id="sec-http"', page)
        states = checks_of(page)
        self.assertEqual(states["Credentials in logs"], "FOUND")
        self.assertEqual(states["Activity spikes & sudden sources"], "CHECKED")   # a detection is not a spike
        self.assertEqual(states["HTTP & network payloads"], "CHECKED")
        self.assertNotIn('class="pdf-empty"', page)

    def test_no_reference_points_nowhere(self):
        s = snap(episodes=[episode("E1", state="base", sev="low")],
                 actions=[{"label": "Review", "text": "look at it", "episodes": ["E1"]}])
        for opts in ({}, {"include_base": True}):
            page = pdf_report.render_pdf_report("Case", s, creds=[], options=opts)
            ids = set(re.findall(r'\bid="([^"]+)"', page))
            for ref in re.findall(r'href="#([^"]+)"', page):
                self.assertIn(ref, ids, f"{ref} with {opts}")

    def test_the_python_fallback_follows_the_same_checks(self):
        n, text = pdf_pages_text(pdf_binary.build_pure_python_pdf("Case", snap(), creds=[]))
        self.assertEqual(n, 1, "one page on an empty case")
        self.assertIn(b"CHECKED", text)
        self.assertNotIn(b"No signal episodes recorded", text)
        n, text = pdf_pages_text(pdf_binary.build_pure_python_pdf(
            "Case", snap(status="incomplete", episodes=[episode("E1")]), creds=[]))
        self.assertGreater(n, 1)
        for word in (b"FOUND", b"PARTIAL", b"Report version"):
            self.assertIn(word, text)


if __name__ == "__main__":
    unittest.main()
