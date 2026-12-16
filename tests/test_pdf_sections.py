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


MODULES = ("splunk_export", "detections", "temporal_evidence", "logons", "kerberos", "http", "windows")


def snap(status="verified_zero", modules=MODULES, episodes=(),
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

    def test_routine_activity_and_a_failed_analysis_are_no_finding_and_no_all_clear(self):
        """Routine logons and Kerberos statistics are no finding: no section, no contents entry. The attack chain
        is read by the temporal evidence analysis: when that failed, a complete export is no all-clear."""
        s = snap(logons={"summary": "Routine logons", "accounts": [{"account": "alice", "ok": 1}]},
                 kerberos_analysis={"stats": {"total_auth_events": 1}})
        s["coverage"]["temporal_evidence"] = cov("failed", "temporal_evidence")
        page = pdf_report.render_pdf_report("Case", s, creds=[])
        for sec in ("sec-logons", "sec-kerberos", "sec-index"):
            self.assertNotIn(f'id="{sec}"', page)
        states = checks_of(page)
        self.assertEqual(states["Attack chain & signal episodes"], "FAILED")
        self.assertEqual(states["Logons & account activity"], "CHECKED")
        self.assertEqual(states["Kerberos & Windows authentication"], "CHECKED")
        n, text = pdf_pages_text(pdf_binary.build_pure_python_pdf("Case", s, creds=[]))
        self.assertEqual(n, 1)
        self.assertIn(b"FAILED", text)
        s["coverage"].pop("temporal_evidence")          # collected, but no record that it was analysed
        page = pdf_report.render_pdf_report("Case", s, creds=[])
        self.assertEqual(checks_of(page)["Attack chain & signal episodes"], "UNKNOWN")

    def test_each_check_is_told_by_the_analysis_that_makes_it(self):
        """Spikes, credentials, events and indicators come from the detections; the chain also from the temporal
        evidence. A failed detection pass fails those checks even when the chain analysis ran."""
        s = snap()
        s["coverage"]["detections"] = cov("failed", "detections")
        states = checks_of(pdf_report.render_pdf_report("Case", s, creds=[]))
        for label in ("Attack chain & signal episodes", "Activity spikes & sudden sources", "Credentials in logs",
                      "Key interpreted events", "Signal indicators"):
            self.assertEqual(states[label], "FAILED", label)
        self.assertEqual(states["Logons & account activity"], "CHECKED")
        s["coverage"].pop("detections")
        states = checks_of(pdf_report.render_pdf_report("Case", s, creds=[]))
        self.assertEqual(states["Activity spikes & sudden sources"], "UNKNOWN")
        self.assertEqual(states["HTTP & network payloads"], "CHECKED")

    def test_a_negative_answer_is_not_told_next_to_findings(self):
        s = snap(episodes=[episode("E1")])
        s["answers"].append({"key": "commands", "label": "Commands", "sev": "high", "headline": "curl ran on web-01",
                             "episodes": ["E1"]})
        page = pdf_report.render_pdf_report("Case", s, creds=[])
        self.assertIn("curl ran on web-01", page)
        self.assertNotIn("No detections were found", page)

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

    def test_every_explainable_change_gets_its_chart(self):
        # issue #30: nine explainable changes were counted nine times but only eight charts were drawn
        changes = [dict(episode(f"E{i}", t=T0 + 3600 * i), kind="change", rule="timeline.spike",
                        what="volume spike", headline="volume spike") for i in range(1, 10)]
        page = pdf_report.render_pdf_report("Case", snap(episodes=changes), creds=[])
        self.assertEqual(len(re.findall(r'data-spike-ep="', page)), 9)
        self.assertIn("9 spike(s) / peaks", page)
        self.assertEqual(checks_of(page)["Activity spikes & sudden sources"], "FOUND")
        # with no change at all, every high or medium detection is charted, not the first six
        detections = [episode(f"E{i}", t=T0 + 3600 * i) for i in range(1, 8)]
        page = pdf_report.render_pdf_report("Case", snap(episodes=detections), creds=[])
        self.assertEqual(len(re.findall(r'data-spike-ep="', page)), 7)

    def test_no_row_is_dropped_by_a_count(self):
        # owner: no numeric caps; a row a reader needs to check a claim is never cut by a count
        eps = []
        for i in range(1, 6):
            ep = episode(f"E{i}", t=T0 + 3600 * i)
            ep["events"] = [[T0 + 3600 * i + j, "web-01", f"GET /e{i}/{j}", f"request e{i}-{j}", {}] for j in range(20)]
            eps.append(ep)
        change = dict(episode("E9", t=T0 + 40000), kind="change", rule="timeline.spike", events=[],
                      drivers=[{"value": f"drv{k}", "inn": 5} for k in range(7)])
        hours = [[T0 + 3600 * k, 1, 0, 0] for k in range(7)]
        s = snap(
            episodes=eps + [change],
            indicators=[{"typ": "ip", "values": [f"198.51.100.{k}"], "episodes": ["E1"], "first": T0} for k in range(65)],
            http_analysis={"items": [{"site": "www.example.com", "uri_path": f"/p{k}", "sev": "high",
                                      "stage": "exploitation", "count": 1} for k in range(55)]},
            assessment={"summary": {"has_findings": True},
                        "blast_radius": [{"asset": f"asset-{k}", "tier": "at_risk", "kind": "host",
                                          "touched": [f"t{k}-{m}" for m in range(7)]} for k in range(18)]},
            logons={"accounts": [{"account": "jdoe", "compromise_reasons": ["password guessing"], "ok": 1, "bad": 5,
                                  "actions": [{"source": "s", "action": f"act{k}", "count": 1} for k in range(13)],
                                  "targets": [{"label": f"tgt-{k}"} for k in range(13)],
                                  "hourly_summary": {"top_hours": hours}}]})
        page = pdf_report.render_pdf_report("Case", s, creds=[])
        self.assertEqual(page.count('class="pdf-ev-sum"'), 100)          # 5 episodes x 20 distinct events
        for want in ([f"198.51.100.{k}<" for k in range(65)] + [f"/p{k}<" for k in range(55)]
                     + [f"asset-{k}<" for k in range(18)] + [f"t17-{m}<" for m in range(7)]
                     + [f"drv{k} " for k in range(7)] + [f">act{k}<" for k in range(13)]
                     + [f"tgt-{k}<" for k in range(13)] + [pdf_report._utc_short(h[0]) for h in hours]):
            self.assertIn(want, page)
        self.assertNotIn(" more", page)                                  # nothing left out, so nothing said left out

    def test_a_kept_layout_limit_says_what_it_left_out(self):
        ents = [{"value": f"user{k}", "kind": "account", "key": True, "sev": "low"} for k in range(60)]
        series = {f"src-{k:02d}": [[T0 + 3600, 5]] for k in range(14)}
        page = pdf_report.render_pdf_report("Case", snap(episodes=[episode("E1")], entities=ents, series=series),
                                            creds=[])
        self.assertIn("12 entities", page)
        self.assertRegex(page, r"[0-9]+ more log sources? (are|is) not drawn")

    def _star(self, n_targets):
        """One key anchor, n keyed accounts of equal severity, one direct hop each; only the last is confirmed."""
        names = [f"user{k:02d}" for k in range(n_targets)]
        ents = [{"value": v, "kind": "account", "key": True, "sev": "medium"} for v in ["root0"] + names]
        paths = [{"status": "confirmed" if v == names[-1] else "plausible", "likelihood": "medium",
                  "status_text": "confirmed" if v == names[-1] else "plausible", "target": v, "target_id": "key:" + v,
                  "hop_count": 1, "hops": [{"from": "root0", "from_id": "key:root0", "to": v, "to_id": "key:" + v}]}
                 for v in names]
        s = snap(episodes=[episode("E1")], entities=ents,
                 assessment={"chains": {"anchor": {"id": "key:root0", "label": "root0"}, "paths": paths}})
        page = pdf_report.render_pdf_report("Case", s, creds=[])
        svg = page.split('id="pdf-vec-graph"', 1)[1].split("</svg>", 1)[0]
        overlay = svg.split('class="pdf-chain-overlay"', 1)[1]
        return names, page, svg, overlay

    def test_the_map_draws_the_strongest_chain_paths_whole_and_counts_the_rest(self):
        for n in (50, 47):
            names, page, svg, overlay = self._star(n)
            arrows = overlay.count("marker-end=")
            self.assertEqual(arrows, 8, n)
            self.assertIn(f">{names[-1]}<", svg, "the confirmed target is drawn")
            self.assertEqual(overlay.count("url(#arr-high)"), 1, "the confirmed path is the one high arrow")
            self.assertIn(f"{n - arrows} chain paths", page)

    def test_a_chain_hop_never_lands_on_another_entity_with_the_same_name(self):
        def render(rel_to_typ):
            s = snap(episodes=[episode("E1")],
                     entities=[{"value": "anchor", "kind": "account", "key": True, "sev": "high"}],
                     relations=[{"from_typ": "account", "from_val": "anchor", "to_typ": rel_to_typ,
                                 "to_val": "shared01", "sev": "high", "label": "logon"}],
                     assessment={"chains": {"anchor": {"id": "key:anchor", "label": "anchor"}, "paths": [{
                         "status": "confirmed", "likelihood": "high", "status_text": "confirmed", "hop_count": 1,
                         "target": "shared01", "target_id": "ent:account:shared01",
                         "hops": [{"from_id": "key:anchor", "from": "anchor", "from_typ": "account",
                                   "to_id": "ent:account:shared01", "to": "shared01", "to_typ": "account"}]}]}})
            page = pdf_report.render_pdf_report("Case", s, creds=[])
            svg = page.split('id="pdf-vec-graph"', 1)[1].split("</svg>", 1)[0]
            overlay = svg.split('class="pdf-chain-overlay"', 1)[1] if 'class="pdf-chain-overlay"' in svg else ""
            return page, overlay
        page, overlay = render("host")             # only the host shared01 is on the map
        self.assertEqual(overlay.count("marker-end="), 0, "no arrow to the host for a hop to the account")
        self.assertIn("1 chain paths", page)
        page, overlay = render("account")          # control: the account itself is on the map
        self.assertEqual(overlay.count("marker-end="), 1)
        self.assertNotIn("chain paths", page)

    def test_no_chain_path_is_drawn_when_its_anchor_is_not_on_the_map(self):
        s = snap(episodes=[episode("E1")],
                 entities=[{"value": "root0", "kind": "account", "key": True, "sev": "high"}],
                 relations=[{"from_typ": "account", "from_val": "root0", "to_typ": "account",
                             "to_val": "shared01", "sev": "high", "label": "logon"}],
                 assessment={"chains": {"anchor": {"id": "key:absent", "label": "absent"}, "paths": [{
                     "status": "confirmed", "likelihood": "high", "status_text": "confirmed", "hop_count": 1,
                     "target": "shared01", "target_id": "ent:account:shared01",
                     "hops": [{"from_id": "key:root0", "from": "root0", "from_typ": "account",
                               "to_id": "ent:account:shared01", "to": "shared01", "to_typ": "account"}]}]}})
        page = pdf_report.render_pdf_report("Case", s, creds=[])
        svg = page.split('id="pdf-vec-graph"', 1)[1].split("</svg>", 1)[0]
        self.assertEqual(svg.count("marker-end=") - svg.split('class="pdf-chain-overlay"', 1)[0].count("marker-end="),
                         0, "no overlay arrow without the anchor on the map")
        self.assertIn("1 chain paths", page)

    def test_the_python_fallback_drops_no_key_entity(self):
        keys = [f"user{k:02d}" for k in range(30)]
        _, text = pdf_pages_text(pdf_binary.build_pure_python_pdf("Case", snap(keys=keys), creds=[]))
        missing = [k for k in keys if k.encode() not in text]
        self.assertEqual(missing, [])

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
