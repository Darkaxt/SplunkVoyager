"""Tests for deterministic episode attribution, honest initial-access reporting,
streaming coverage without silent caps, and explicit coverage accounting across
reports, workspace, exports, and digest. Invented fixtures and RFC 5737 IPs only."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock


def _finding(fid, rule, source, t0, t1, sev="medium", title=None, value="", **kw):
    idx, _, st = source.partition(" · ")
    f = {
        "id": fid, "rule": rule, "cat": rule.split(".")[0], "sev": sev,
        "title": title or rule, "criterion": rule, "source": source,
        "idx": idx, "st": st, "t0": t0, "t1": t1, "count": 1, "hits": [],
        "value": value, "detail": "", "related": [], "detections": [],
    }
    f.update(kw)
    return f


def _step(f, phase, *, ents=(), hosts=(), hits=()):
    return {
        "f": f, "phase": phase, "hits": set(hits), "hosts": list(hosts),
        "ents": list(ents), "sigs": {}, "payloads": 0, "patterns": [],
        "events": [], "creds": [],
    }


def _change(fid, source, t0, t1, value):
    f = _finding(fid, "timeline.busy", source, t0, t1, sev="low", title="Busy window", value=value, first_seen=[])
    return _step(f, "follow")


class EpisodeAttributionTests(unittest.TestCase):
    def test_overlapping_windows_require_entity_match_and_stay_order_invariant(self):
        from voyager.analyzers.incident import episodes

        src = "win · sec"
        w_alice = _change("c_alice", src, 1000, 4600, "alice")
        w_bob = _change("c_bob", src, 1000, 4600, "bob")

        # Detection belonging to bob on shared DC dc01 — must NEVER attach to alice's window
        f_bob = _finding("d_bob", "win.explicit", src, 1500, 1500, sev="medium", title="Explicit credentials",
                         value="bob", accounts=["bob"])
        s_bob = _step(f_bob, "valid", ents=[("account", "bob"), ("host", "dc01.example")], hosts=["dc01.example"], hits={1})

        # Logon step for bob matching sourcetype 'sec' — must NOT attach to alice by sourcetype alone
        f_lg_bob = _finding("l_bob", "auth.valid", "logons · sec", 1600, 1600, sev="medium",
                            title="Logon after failure", cat="logon", st="sec", value="bob", accounts=["bob"])
        s_lg_bob = _step(f_lg_bob, "valid", ents=[("account", "bob"), ("host", "dc01.example")], hosts=["dc01.example"], hits={2})

        # Detection for carol (unrelated account) on dc01 — must stay a separate episode (never swallowed)
        f_carol = _finding("d_carol", "ps.encoded", src, 1700, 1700, sev="high", title="Encoded PowerShell",
                           value="carol", accounts=["carol"])
        s_carol = _step(f_carol, "execution", ents=[("account", "carol"), ("host", "dc01.example")], hosts=["dc01.example"], hits={3})

        # Ambiguous detection: two overlapping windows for alice on same source -> must stay separate
        w_alice_2 = _change("c_alice_2", src, 1200, 4800, "alice")
        f_alice_ambig = _finding("d_alice", "win.privileges", src, 1800, 1800, sev="medium",
                                 title="Special privileges", value="alice", accounts=["alice"])
        s_alice_ambig = _step(f_alice_ambig, "valid", ents=[("account", "alice")], hosts=["dc01.example"], hits={4})

        res = {
            "period": [0, 10000],
            "windows": {
                "c_alice": {"values": [{"typ": "host", "value": "dc01.example", "new": False, "driver": True}],
                            "drivers": [], "others": 0, "new": 0},
                "c_alice_2": {"values": [{"typ": "host", "value": "dc01.example", "new": False, "driver": True}],
                              "drivers": [], "others": 0, "new": 0},
                "c_bob": {"values": [{"typ": "host", "value": "dc01.example", "new": False, "driver": True}],
                          "drivers": [], "others": 0, "new": 0},
            },
            "kinds": {},
        }

        def run(context_order):
            # Deep-enough fresh step dicts per run
            steps = [dict(s, f=dict(s["f"])) for s in (s_bob, s_lg_bob, s_carol, s_alice_ambig)]
            ctx = [dict(c, f=dict(c["f"])) for c in context_order]
            model = {"keys": ["alice", "bob"], "steps": steps, "context": ctx, "wide": []}
            return episodes.build(res, model, {"alice", "bob"})

        ep_fwd = run([w_alice, w_alice_2, w_bob])
        ep_rev = run([w_bob, w_alice_2, w_alice])

        def inside_map(ep):
            return {
                e["obj"]["f"]["id"]: sorted(s["f"]["id"] for s in e["inside"])
                for e in ep["all"]
            }

        self.assertEqual(inside_map(ep_fwd), inside_map(ep_rev),
                         "Reversing overlapping windows changed attribution!")
        m = inside_map(ep_fwd)
        # bob's detection and logon go into c_bob, never c_alice
        self.assertIn("d_bob", m["c_bob"])
        self.assertIn("l_bob", m["c_bob"])
        self.assertEqual(m["c_alice"], [])
        self.assertEqual(m["c_alice_2"], [])
        # carol's high-sev detection stays separate and visible in unlinked (never baseline)
        self.assertIn("d_carol", m)
        carol_ep = next(e for e in ep_fwd["all"] if e["obj"]["f"]["id"] == "d_carol")
        self.assertNotEqual(carol_ep["state"], "base")
        # ambiguous alice detection stays its own separate episode
        self.assertIn("d_alice", m)


class HonestInitialAccessTests(unittest.TestCase):
    def _build_two_step_ep(self, first_rule, first_phase, first_title, second_rule="timeline.new",
                           second_phase="follow", second_src="app · audit"):
        from voyager.analyzers.incident import episodes
        f1 = _finding("f1", first_rule, "win · sec", 1000, 1060, sev="high", title=first_title)
        s1 = _step(f1, first_phase, ents=[("ip", "198.51.100.42")], hosts=["dc01.example"], hits={1})
        f2 = _finding("f2", second_rule, second_src, 1200, 1260, sev="high", title="Follow-up activity")
        s2 = _step(f2, second_phase, ents=[("ip", "198.51.100.42")], hosts=["app01.example"], hits={2})
        res = {"period": [0, 10000], "windows": {}, "kinds": {}}
        model = {"keys": ["alice"], "steps": [s1, s2], "context": [], "wide": []}
        return res, model, episodes.build(res, model, {"alice"})

    def test_how_it_started_separates_bursts_probing_persistence_from_probable_entry(self):
        from voyager.analyzers import incident
        from voyager.analyzers.incident import workspace

        # 1. Kerberos service-ticket burst alone must use the exact honest wording, never "probable entry"
        res_k, model_k, ep_k = self._build_two_step_ep(
            "kerb.kerberoast", incident.phase_of({"rule": "kerb.kerberoast", "cat": "kerb"}),
            "Distinct service tickets requested in a burst",
            second_rule="kerb.rc4_downgrade", second_phase="credentials", second_src="win · dc",
        )
        how_k = incident.how_it_started(ep_k)
        self.assertIn("The first linked activity was a burst of service-ticket requests; "
                      "the logs do not establish how access was obtained.", how_k)
        self.assertNotIn("probable entry", how_k.lower())
        model_k["episodes"] = ep_k
        ans_k = workspace._structured_answers(res_k, model_k, ep_k)
        start_card = next(a for a in ans_k if a["key"] == "how_it_started")
        self.assertFalse(any("probable entry" in str(m).lower() for m in start_card.get("metrics") or ()))

        # 2. Probing must never be called probable entry
        _, _, ep_probe = self._build_two_step_ep(
            "net.probing", "probing", "HTTP probing",
            second_rule="ids.alert", second_phase="network", second_src="net · ids",
        )
        self.assertNotIn("probable entry", incident.how_it_started(ep_probe).lower())

        # 3. Persistence must never be called probable entry
        _, _, ep_pers = self._build_two_step_ep(
            "win.task", "persistence", "Scheduled task created",
            second_rule="unix.sudo", second_phase="execution", second_src="os · audit",
        )
        self.assertNotIn("probable entry", incident.how_it_started(ep_pers).lower())

        # 4. Pre-auth burst must never be called probable entry
        _, _, ep_pre = self._build_two_step_ep(
            "kerb.preauth_burst", incident.phase_of({"rule": "kerb.preauth_burst", "cat": "kerb"}),
            "Kerberos password spray",
            second_rule="win.rc4", second_phase="credentials", second_src="win · dc",
        )
        self.assertNotIn("probable entry", incident.how_it_started(ep_pre).lower())

        # 5. Genuine entry mechanism (SQL injection) WITH independent follow-on execution -> probable entry
        _, _, ep_ok = self._build_two_step_ep(
            "web.sqli", "access", "SQL injection",
            second_rule="web.cmd", second_phase="execution", second_src="os · shell",
        )
        self.assertIn("the probable entry point", incident.how_it_started(ep_ok))

        # 6. Genuine entry mechanism followed ONLY by same-source non-independent drift -> success not established
        res_u = {"period": [0, 10000],
                 "windows": {"c1": {"values": [{"typ": "ip", "value": "198.51.100.42", "new": True, "driver": True}],
                                    "drivers": [], "others": 0, "new": 0}},
                 "kinds": {}}
        s_sqli = _step(_finding("f1", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection"),
                       "access", ents=[("ip", "198.51.100.42")], hosts=["web-01"], hits={1})
        c_same = _change("c1", "web · access", 2000, 2600, "alice")
        from voyager.analyzers.incident import episodes
        ep_unverified = episodes.build(res_u, {"keys": ["alice"], "steps": [s_sqli], "context": [c_same], "wide": []}, {"alice"})
        how_u = incident.how_it_started(ep_unverified)
        self.assertNotIn("the probable entry point", how_u.lower())
        self.assertIn("not established", how_u.lower())


class StreamingCoverageAndHonestReportingTests(unittest.TestCase):
    def test_kerberos_http_and_windows_report_coverage_without_silent_caps(self):
        from voyager.analyzers.incident import http_match, kerberos, win_match
        from tests.test_kerberos import event as kerb_event

        # Kerberos: default has no silent 250k cap; unobserved vs verified_zero vs incomplete
        ka_empty = kerberos.analyze_kerberos(raw_events=[])
        self.assertIn("coverage", ka_empty)
        self.assertEqual(ka_empty["coverage"]["status"], "unobserved")
        self.assertEqual((ka_empty["coverage"]["eligible"], ka_empty["coverage"]["scanned"]), (0, 0))

        ka_zero = kerberos.analyze_kerberos(raw_events=[
            kerb_event(4624, 100, TargetUserName="alice", AuthenticationPackageName="Kerberos", LogonType="3"),
        ])
        self.assertEqual(ka_zero["coverage"]["status"], "verified_zero")
        self.assertEqual(ka_zero["coverage"]["eligible"], 1)
        self.assertEqual(ka_zero["coverage"]["scanned"], 1)
        self.assertEqual(ka_zero["coverage"]["skipped"], 0)
        self.assertEqual(ka_zero["coverage"]["failed"], 0)

        ka_cap = kerberos.analyze_kerberos(raw_events=[
            kerb_event(4624, 100 + i, TargetUserName="alice", AuthenticationPackageName="Kerberos",
                       LogonType="3", RecordId=str(i))
            for i in range(5)
        ], max_events=2)
        self.assertEqual(ka_cap["coverage"]["status"], "incomplete")
        self.assertEqual(ka_cap["coverage"]["eligible"], 5)
        self.assertEqual(ka_cap["coverage"]["scanned"], 2)
        self.assertEqual(ka_cap["coverage"]["skipped"], 3)

        # Windows/PS: coverage counts eligible/scanned/skipped/failed without silent cap
        wa_empty = win_match.match_windows_logs(raw_events=[])
        self.assertIn("coverage", wa_empty)
        self.assertEqual(wa_empty["coverage"]["status"], "unobserved")

        with mock.patch("voyager.analyzers.incident.win_match.families.read", side_effect=RuntimeError("boom")):
            wa_fail = win_match.match_windows_logs(raw_events=[
                ("win · sec", 100.0, "ws01.example", "<Event><EventID>4688</EventID></Event>", "E1"),
            ])
        self.assertEqual(wa_fail["coverage"]["status"], "failed")
        self.assertEqual(wa_fail["coverage"]["failed"], 1)

        # HTTP: reports coverage even on empty ed, and no silent MAX_RAW_SCAN / MAX_GROUPS / LIMIT 400 cutoffs
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir()
        ha = http_match.match_http_logs(ed)
        self.assertIn("coverage", ha)
        self.assertEqual(ha["coverage"]["status"], "unobserved")

    def test_failed_kerberos_and_interrupted_splunk_windows_replace_not_seen_everywhere(self):
        from voyager import analyzers
        from voyager.analyzers.incident import pdf_report, workspace
        from voyager.sources import digest
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = Path(tmp) / "src"
        build_case(src)
        ed = Path(tmp) / "case"
        stream_copy(src, ed)

        # Inject an interrupted/failed Splunk export manifest in the investigation folder
        exp_dir = ed / "seeds" / "01_ip" / "raw" / "win__sec"
        exp_dir.mkdir(parents=True, exist_ok=True)
        (exp_dir / "manifest.json").write_text(json.dumps({
            "version": 1,
            "windows": [
                {"n": 1, "earliest": 100, "latest": 200, "state": "done", "records": 10},
                {"n": 2, "earliest": 200, "latest": 300, "state": "failed", "records": 0},
                {"n": 3, "earliest": 300, "latest": 400, "state": "running", "records": 0},
            ],
        }), encoding="utf-8")

        out = Path(tmp) / "out"
        out.mkdir()
        an = analyzers.discover(None)["incident"]
        # Force Kerberos analyzer failure to verify prepare() does NOT swallow it silently
        with mock.patch("voyager.analyzers.incident.kerberos.analyze_kerberos",
                        side_effect=RuntimeError("db read failure")):
            an.analyze(an.events(ed), out, {"entities_dir": str(ed)})

        md = (out / "incident_report.md").read_text(encoding="utf-8")
        html_txt = (out / "incident_report.html").read_text(encoding="utf-8")
        facts = json.loads((out / "incident_facts.json").read_text(encoding="utf-8"))
        snap = workspace.read(ed)

        # Report MUST NOT claim "Not seen" when Kerberos failed and Splunk windows were failed/interrupted
        self.assertNotIn("**Not seen**", md)
        self.assertIn("Not fully checked", md)
        self.assertIn("Not fully checked", html_txt)

        # Coverage must be present across facts export, workspace snapshot, and PDF export
        self.assertIn("coverage", facts)
        self.assertEqual(facts["coverage"]["kerberos"]["status"], "failed")
        self.assertEqual(facts["coverage"]["kerberos"]["failed"], 1)
        self.assertEqual(facts["coverage"]["splunk_export"]["status"], "failed")
        self.assertEqual(facts["coverage"]["splunk_export"]["eligible"], 3)
        self.assertEqual(facts["coverage"]["splunk_export"]["scanned"], 1)
        self.assertEqual(facts["coverage"]["splunk_export"]["skipped"], 1)
        self.assertEqual(facts["coverage"]["splunk_export"]["failed"], 1)

        self.assertIn("coverage", snap)
        self.assertEqual(snap["coverage"]["kerberos"]["status"], "failed")
        self.assertEqual(snap["coverage"]["splunk_export"]["status"], "failed")

        pdf_html = pdf_report.render_pdf_report("Test PDF", snap)
        self.assertIn("Not fully checked", pdf_html)
        self.assertNotIn("Not seen", pdf_html)

        # Digest also surfaces coverage limitations without saying "Not seen"
        with mock.patch("voyager.analyzers.incident.kerberos.analyze_kerberos",
                        side_effect=RuntimeError("db read failure")):
            dig = digest.build(ed, lambda k, v: f"{k[:2]}-{abs(hash(v)) % 10000:04d}", "inv-0001")
        self.assertIn("Not fully checked", dig)
        self.assertIn("Module Coverage", dig)
        self.assertNotIn("**Not seen**", dig)

        # Contrast: when all sources are pulled and all modules complete cleanly, verified-zero uses "Not seen"
        from voyager.analyzers import incident
        from voyager.analyzers.incident import coverage
        res_clean = {
            "period": [0, 3600],
            "series": {"web · access": [(0, 10)]},
            "pulled": ["web · access"],
            "coverage": {
                "splunk_export": coverage.make("splunk_export", eligible=2, scanned=2, found=2, status="complete"),
                "kerberos": coverage.make("kerberos", eligible=10, scanned=10, found=0),
                "http": coverage.make("http", eligible=10, scanned=10, found=1),
                "windows": coverage.make("windows", eligible=5, scanned=5, found=0),
                "logons": coverage.make("logons", eligible=4, scanned=4, found=0),
            },
            "windows": {}, "kinds": {},
        }
        s_clean = _step(_finding("s1", "web.sqli", "web · access", 100, 100, sev="high", title="SQL injection"),
                        "access", ents=[("ip", "198.51.100.1")], hosts=["web-01"], hits={1})
        ans_clean = dict(incident.summary(res_clean, {"steps": [s_clean], "context": [], "keys": [], "wide": []}))
        self.assertIn("Not seen", ans_clean)
        self.assertNotIn("Not fully checked", ans_clean)

    def test_streaming_kerberos_and_windows_memory_stays_bounded(self):
        import gc
        import tracemalloc
        from voyager.analyzers.incident import kerberos, win_match

        def _gen_auth(n):
            for i in range(n):
                t = 1700000000.0 + i * 2.0
                acct = f"user{i % 20}"
                ip = f"192.0.2.{(i % 20) + 1}"
                if i % 4 == 0:
                    raw = (f"<Event><EventID>4768</EventID><Computer>dc01.example</Computer>"
                           f"<Data Name='TargetUserName'>{acct}</Data><Data Name='IpAddress'>{ip}</Data>"
                           f"<Data Name='TicketEncryptionType'>0x12</Data><Data Name='Status'>0x0</Data>"
                           f"<Data Name='RecordId'>{i}</Data></Event>")
                elif i % 4 == 1:
                    raw = (f"<Event><EventID>4769</EventID><Computer>dc01.example</Computer>"
                           f"<Data Name='TargetUserName'>{acct}</Data><Data Name='IpAddress'>{ip}</Data>"
                           f"<Data Name='ServiceName'>HTTP/app{i % 2}.example</Data>"
                           f"<Data Name='TicketEncryptionType'>0x12</Data><Data Name='Status'>0x0</Data>"
                           f"<Data Name='RecordId'>{i}</Data></Event>")
                else:
                    raw = (f"<Event><EventID>4624</EventID><Computer>srv01.example</Computer>"
                           f"<Data Name='TargetUserName'>{acct}</Data><Data Name='IpAddress'>{ip}</Data>"
                           f"<Data Name='AuthenticationPackageName'>Kerberos</Data><Data Name='LogonType'>3</Data>"
                           f"<Data Name='RecordId'>{i}</Data></Event>")
                yield ("win · sec", t, "dc01.example", raw, "")

        def _measure_kerb(n):
            gc.collect()
            tracemalloc.start()
            try:
                res = kerberos.analyze_kerberos(raw_events=_gen_auth(n))
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(res["coverage"]["scanned"], n)
            return peak

        p_small = _measure_kerb(12000)
        p_large = _measure_kerb(36000)
        self.assertLess(p_large, 8 * 1024 * 1024,
                        f"analyze_kerberos peak memory too high at 36k events: {p_large / 2**20:.1f} MiB")
        self.assertLess(p_large / max(p_small, 1), 1.5,
                        f"analyze_kerberos memory grew with volume: 12k={p_small / 2**20:.2f} MiB, 36k={p_large / 2**20:.2f} MiB")

        # Windows streaming must not retain raw strings for non-process 4624 events
        def _gen_win(n):
            for i in range(n):
                raw = (f"<Event><EventID>4624</EventID><Computer>srv01.example</Computer>"
                       f"<Data Name='TargetUserName'>user{i % 10}</Data>"
                       f"<Data Name='TargetLogonId'>0x{1000 + (i % 50):x}</Data>"
                       f"<Data Name='IpAddress'>192.0.2.5</Data><Data Name='LogonType'>3</Data>"
                       f"<Data Name='Pad'>{'x' * 400}_{i}</Data></Event>")
                yield ("win · sec", 1700000000.0 + i, "srv01.example", raw, "")

        gc.collect()
        tracemalloc.start()
        try:
            wa = win_match.match_windows_logs(raw_events=_gen_win(10000))
            _, peak_win = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(wa["coverage"]["scanned"], 10000)
        self.assertLess(peak_win, 12 * 1024 * 1024,
                        f"match_windows_logs retained too much memory at 10k 4624s: {peak_win / 2**20:.1f} MiB")


if __name__ == "__main__":
    unittest.main()
