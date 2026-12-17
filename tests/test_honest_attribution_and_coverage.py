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
                           second_phase="follow", second_src="app · audit", second_host="app01.example",
                           second_patterns=None):
        from voyager.analyzers.incident import episodes
        f1 = _finding("f1", first_rule, "win · sec", 1000, 1060, sev="high", title=first_title,
                      accounts=["alice"])  # the declared key entity takes part (#158)
        s1 = _step(f1, first_phase, ents=[("ip", "198.51.100.42")], hosts=["dc01.example"], hits={1})
        f2 = _finding("f2", second_rule, second_src, 1200, 1260, sev="high", title="Follow-up activity")
        s2 = _step(f2, second_phase, ents=[("ip", "198.51.100.42")], hosts=[second_host], hits={2})
        if second_patterns is not None:
            s2["patterns"] = second_patterns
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

        # 5. Genuine entry mechanism (SQL injection) WITH observed follow-on process execution on same host -> probable entry
        _, _, ep_ok = self._build_two_step_ep(
            "web.sqli", "access", "SQL injection",
            second_rule="web.cmd", second_phase="execution", second_src="os · shell",
            second_host="dc01.example",
            second_patterns=[{"where": "run as a process", "count": 1, "pattern": "id", "items": [("id", 1, 1200)]}],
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
                {"n": 1, "earliest": 100, "latest": 200, "state": "done", "outcome": "complete", "records": 10},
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

    def test_splunk_export_window_outcome_and_legacy_unknown_coverage(self):
        """(1) Persist per-window final outcome (complete / short / truncated / accepted_partial /
        complete after retry) and treat legacy windows without an outcome field as unknown (never complete)."""
        import types
        from voyager import splunk_export as se
        from voyager.analyzers.incident import coverage

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        root = Path(tmp)

        def _make_args(out_dir, accept_incomplete=False, max_attempts=3):
            return types.SimpleNamespace(
                query="index=main", earliest="1700000000", latest="1700003600", chunk="1h",
                out_dir=str(out_dir), format="jsonl", app="search", search_level="fast",
                max_jobs=1, job_ttl=600, page_size=100, poll=0.01, max_attempts=max_attempts,
                accept_incomplete=accept_incomplete, keep_jobs=True, no_pack=True, quota_mb=0,
                oldest_first=False, grow=False, max_chunk="1d", windows=[(1700000000, 1700003600)],
                mask=None, merge=False,
            )

        class _FakeSp:
            default_app = "search"

            def __init__(self, script):
                self.script = list(script)
                self.n = 0

            def create(self, *a, **k):
                self.n += 1
                return f"sid.{self.n}"

            def job(self, sid):
                idx = int(sid.split(".")[1]) - 1
                return self.script[idx]["job"]

            def control(self, *a, **k):
                return None

            def results_page(self, sid, app, offset, count, fmt, endpoint):
                idx = int(sid.split(".")[1]) - 1
                rows = self.script[idx]["rows"]
                chunk = rows[offset:offset + count]
                return types.SimpleNamespace(json=lambda c=chunk: {"results": c})

        # (a) Accepted partial (--accept-incomplete with short download / truncation warning)
        ed_acc = root / "case_acc" / "entities"
        out_acc = ed_acc / "seeds" / "01_a" / "raw" / "web__access"
        sp_acc = _FakeSp([{
            "job": {"isDone": True, "resultCount": 10, "eventCount": 10,
                    "messages": [{"type": "WARN", "text": "Subsearch produced 50000 results, truncating to maxout."}]},
            "rows": [{"_raw": f"line {i}"} for i in range(4)],
        }])
        se._run(_make_args(out_acc, accept_incomplete=True), sp_acc)
        man_acc = json.loads((out_acc / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(man_acc["windows"][0]["state"], "done")
        self.assertEqual(man_acc["windows"][0].get("outcome"), "accepted_partial")
        cov_acc = coverage.splunk_export_coverage(ed_acc)
        self.assertEqual(cov_acc["status"], "incomplete")
        self.assertEqual(cov_acc["scanned"], 0)
        self.assertEqual(cov_acc["skipped"], 1)

        # (b) Retry after short download -> succeeds on attempt 2 -> "complete after retry" -> complete
        ed_ret = root / "case_ret" / "entities"
        out_ret = ed_ret / "seeds" / "01_a" / "raw" / "web__access"
        sp_ret = _FakeSp([
            {"job": {"isDone": True, "resultCount": 5, "eventCount": 5, "messages": []},
             "rows": [{"_raw": "short 1"}, {"_raw": "short 2"}]},
            {"job": {"isDone": True, "resultCount": 3, "eventCount": 3, "messages": []},
             "rows": [{"_raw": f"ok {i}"} for i in range(3)]},
        ])
        se._run(_make_args(out_ret, accept_incomplete=False, max_attempts=3), sp_ret)
        man_ret = json.loads((out_ret / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(man_ret["windows"][0]["state"], "done")
        self.assertEqual(man_ret["windows"][0]["attempts"], 2)
        self.assertEqual(man_ret["windows"][0].get("outcome"), "complete after retry")
        cov_ret = coverage.splunk_export_coverage(ed_ret)
        self.assertEqual(cov_ret["status"], "complete")
        self.assertEqual(cov_ret["scanned"], 1)
        self.assertEqual(cov_ret["skipped"], 0)

        # (c) Done-but-short manifest (legacy notes or explicit outcome="short") -> incomplete
        ed_short = root / "case_short" / "entities"
        m_short = ed_short / "seeds" / "01_a" / "raw" / "win__sec"
        m_short.mkdir(parents=True)
        (m_short / "manifest.json").write_text(json.dumps({
            "version": 1,
            "windows": [
                {"n": 1, "state": "done", "records": 4, "outcome": "short",
                 "notes": ["short download: 4 of 10 results"]},
                {"n": 2, "state": "done", "records": 4,
                 "notes": ["short download: 4 of 10 results (Splunk returned an empty page early)"]},
            ],
        }), encoding="utf-8")
        cov_short = coverage.splunk_export_coverage(ed_short)
        self.assertEqual(cov_short["status"], "incomplete")
        self.assertEqual(cov_short["scanned"], 0)
        self.assertEqual(cov_short["skipped"], 2)

        # (d) Legacy window with state=="done" and NO outcome field -> unknown (Not fully checked, never complete)
        ed_leg = root / "case_leg" / "entities"
        m_leg = ed_leg / "seeds" / "01_a" / "raw" / "win__sec"
        m_leg.mkdir(parents=True)
        (m_leg / "manifest.json").write_text(json.dumps({
            "version": 1,
            "windows": [{"n": 1, "state": "done", "records": 50, "notes": []}],
        }), encoding="utf-8")
        cov_leg = coverage.splunk_export_coverage(ed_leg)
        self.assertEqual(cov_leg["status"], "incomplete")
        self.assertEqual(cov_leg["scanned"], 0)
        self.assertEqual(cov_leg["skipped"], 1)
        self.assertIn("unknown", cov_leg["reason"].lower())

        # (e) End-to-end rendered report on a legacy stored case (done window with NO outcome field)
        # MUST reach "Not fully checked" in md, html, and PDF (never "**Not seen**").
        from voyager import analyzers
        from voyager.analyzers.incident import pdf_report, workspace
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        src_case = root / "src_case"
        build_case(src_case)
        # Keep only the pulled sources in stage1 so export-window status is the sole coverage signal.
        st1_p = src_case / "seeds" / "01_ip" / "stage1" / "part-0001.jsonl"
        st1_kept = [ln for ln in st1_p.read_text(encoding="utf-8").splitlines()
                    if json.loads(ln).get("index") in ("web", "ids")]
        st1_p.write_text("\n".join(st1_kept) + "\n", encoding="utf-8")
        ed_case = root / "stored_case" / "entities"
        stream_copy(src_case, ed_case)
        man_path = ed_case / "seeds" / "01_ip" / "raw" / "win__sec" / "manifest.json"
        man_path.parent.mkdir(parents=True, exist_ok=True)
        man_path.write_text(json.dumps({
            "version": 1,
            "windows": [{"n": 1, "earliest": 100, "latest": 200, "state": "done", "records": 50, "notes": []}],
        }), encoding="utf-8")

        out_leg = root / "out_leg"
        out_leg.mkdir()
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed_case), out_leg, {"entities_dir": str(ed_case)})
        md_leg = (out_leg / "incident_report.md").read_text(encoding="utf-8")
        html_leg = (out_leg / "incident_report.html").read_text(encoding="utf-8")
        facts_leg = json.loads((out_leg / "incident_facts.json").read_text(encoding="utf-8"))
        pdf_leg = pdf_report.render_pdf_report("Legacy Stored Case", workspace.read(ed_case))

        self.assertEqual(facts_leg["coverage"]["splunk_export"]["status"], "incomplete")
        self.assertIn("unknown", facts_leg["coverage"]["splunk_export"]["reason"].lower())
        self.assertIn("Not fully checked", md_leg)
        self.assertNotIn("**Not seen**", md_leg)
        self.assertIn("Not fully checked", html_leg)
        self.assertIn("Not fully checked", pdf_leg)
        self.assertNotIn("Not seen", pdf_leg)

        # (f) Verified successful retry ("complete after retry") on the SAME stored case — EVEN WITH
        # earlier-attempt short-download & truncation notes still preserved in notes — MUST clear the
        # earlier limitation so coverage is complete and the rendered report says "Not seen" (checked).
        man_path.write_text(json.dumps({
            "version": 1,
            "windows": [{
                "n": 1, "earliest": 100, "latest": 200, "state": "done", "attempts": 2,
                "records": 50, "outcome": "complete after retry",
                "notes": [
                    "short download: 2 of 5 results",
                    "Subsearch produced 50000 results, truncating to maxout.",
                ],
            }],
        }), encoding="utf-8")

        out_retry = root / "out_retry"
        out_retry.mkdir()
        an.analyze(an.events(ed_case), out_retry, {"entities_dir": str(ed_case)})
        md_retry = (out_retry / "incident_report.md").read_text(encoding="utf-8")
        html_retry = (out_retry / "incident_report.html").read_text(encoding="utf-8")
        facts_retry = json.loads((out_retry / "incident_facts.json").read_text(encoding="utf-8"))
        pdf_retry = pdf_report.render_pdf_report("Retried Stored Case", workspace.read(ed_case))

        self.assertEqual(facts_retry["coverage"]["splunk_export"]["status"], "complete")
        self.assertEqual(facts_retry["coverage"]["splunk_export"]["scanned"], 1)
        self.assertEqual(facts_retry["coverage"]["splunk_export"]["skipped"], 0)
        self.assertEqual(facts_retry["coverage"]["splunk_export"]["failed"], 0)
        self.assertNotIn("Not fully checked", md_retry)
        self.assertIn("**Not seen**", md_retry)
        self.assertNotIn("Not fully checked", html_retry)
        self.assertNotIn("Not fully checked", pdf_retry)

    def test_strict_attribution_context_separation_unknown_time_and_no_http_slice_cap(self):
        """(2) Entity-less same-source windows go to context (never attributed inside), unknown timestamps
        are never compatible in HTTP matching, all 13 valid HTTP links are kept (no [:12] cap), and
        reversed episode order produces identical attribution."""
        from voyager.analyzers.incident import episodes, http_match

        # (a) Entity-less change window on same source must NOT absorb an unrelated detection
        w_unscoped = _change("c_empty", "app · log", 1000, 4600, "")
        f_det = _finding("d_unrel", "web.sqli", "app · log", 1500, 1500, sev="high",
                         title="SQL injection", value="mallory")
        s_det = _step(f_det, "access", ents=[("ip", "198.51.100.99")], hosts=["web09.example"], hits={1})
        ep_res = episodes.build(
            {"period": [0, 10000], "windows": {}, "kinds": {}},
            {"keys": ["alice"], "steps": [s_det], "context": [w_unscoped], "wide": []},
            {"alice"},
        )
        ch_ep = next(e for e in ep_res["all"] if e["obj"]["f"]["id"] == "c_empty")
        self.assertEqual(ch_ep["inside"], [], "entity-less change window must not attribute unrelated detection!")
        self.assertIn("d_unrel", [s["f"]["id"] for s in ch_ep.get("context") or ()])
        self.assertTrue(any(e["obj"]["f"]["id"] == "d_unrel" for e in ep_res["all"]),
                        "unrelated detection must remain its own separate episode")

        # (b, c, d) HTTP matching: same-source-only -> context_episodes, unknown time -> never linked,
        # 13 valid entity+time links -> ALL 13 kept, reversed order -> identical result!
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir()

        fake_item = {
            "stage": "exploitation", "sev": "high", "category": "sqli", "category_label": "SQL Injection",
            "site": "app.example.test", "sites": ["app.example.test"], "uri_path": "/login",
            "param": "user", "decoded": "' OR 1=1--", "source_ips": ["198.51.100.77"],
            "statuses": ["200"], "requests": 5, "log_sources": ["web · access"], "log_source": "web · access",
            "t0": 2000.0, "t1": 2060.0, "summary": "SQLi on app.example.test/login",
        }
        fake_item_unknown_t = dict(fake_item, site="unk.example.test", sites=["unk.example.test"],
                                   source_ips=["198.51.100.88"], t0=None, t1=None)

        ep_unrelated_same_src = {
            "id": "E_SAME_SRC", "source": "web · access", "t": 2010.0, "t1": 2020.0,
            "hosts": ["unrelated.example.test"], "ents": [{"typ": "ip", "value": "192.0.2.200"}],
        }
        ep_unknown_t = {
            "id": "E_UNK_TIME", "source": "web · access", "t": None, "t1": None,
            "hosts": ["app.example.test"], "ents": [{"typ": "ip", "value": "198.51.100.77"}],
        }
        ep_valid_13 = [
            {"id": f"E{i:02d}", "source": "other · log", "t": 2000.0 + i * 10.0, "t1": 2005.0 + i * 10.0,
             "hosts": ["app.example.test"], "ents": [{"typ": "ip", "value": "198.51.100.77"}]}
            for i in range(1, 14)
        ]
        ep_for_unk_item = {
            "id": "E_FOR_UNK_ITEM", "source": "other · log", "t": 2000.0, "t1": 2005.0,
            "hosts": ["unk.example.test"], "ents": [{"typ": "ip", "value": "198.51.100.88"}],
        }
        all_eps = [ep_unrelated_same_src, ep_unknown_t, ep_for_unk_item] + ep_valid_13

        def _run_http(eps_in):
            items_copy = [dict(fake_item), dict(fake_item_unknown_t)]
            with mock.patch.object(http_match, "_analyze_http_logs", return_value=(items_copy, 2, {"eligible": 2, "scanned": 2, "skipped": 0, "failed": 0, "skipped_module": False, "reasons": []})), \
                    mock.patch.object(http_match, "_read_network_runs", return_value=([], {"eligible": 0, "scanned": 0, "skipped": 0, "failed": 0, "reasons": []})):
                return http_match.match_http_logs(ed, eps_in)

        ha_fwd = _run_http(all_eps)
        ha_rev = _run_http(list(reversed(all_eps)))
        it_fwd = next(x for x in ha_fwd["items"] if x["site"] == "app.example.test")
        it_rev = next(x for x in ha_rev["items"] if x["site"] == "app.example.test")
        it_unk = next(x for x in ha_fwd["items"] if x["site"] == "unk.example.test")

        self.assertNotIn("E_SAME_SRC", it_fwd["episodes"], "unrelated same-source episode must not be attributed!")
        self.assertIn("E_SAME_SRC", it_fwd.get("context_episodes") or (),
                      "same-source-only candidate should be kept in context_episodes")
        self.assertNotIn("E_UNK_TIME", it_fwd["episodes"], "unknown-timestamp episode must not be attributed!")
        self.assertEqual(it_unk["episodes"], [], "HTTP item with unknown timestamp must not attribute episodes!")
        self.assertEqual(len(it_fwd["episodes"]), 13, f"all 13 valid links must be kept (got {len(it_fwd['episodes'])})")
        self.assertEqual(it_fwd["episodes"], it_rev["episodes"], "reversed episode order changed HTTP attribution!")

    def test_entry_verification_requires_strictly_later_positive_outcome_and_triggers_report_regen(self):
        """(3) Entry verification requires a strictly later positive compatible outcome (never two failed
        attempts, never bare cross-source drift, never equal timestamp), and REPORT_VERSION bump triggers
        stored-case report regeneration."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import episodes
        from app.services import workbench as wb

        def _build(steps, context=()):
            res = {"period": [0, 10000],
                   "windows": {c["f"]["id"]: {"values": [{"typ": "account", "value": "alice", "new": True, "driver": True}],
                                              "drivers": [], "others": 0, "new": 0}
                               for c in context},
                   "kinds": {}}
            return episodes.build(res, {"keys": ["bob"], "steps": steps, "context": list(context), "wide": []}, {"bob"})

        # (a) Two failed attempts and no execution -> suspected only
        s1 = _step(_finding("f1", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                            accounts=["alice", "bob"]), "access", ents=[("account", "alice")], hosts=["web01.example"], hits={1})
        s2_fail = _step(_finding("f2", "auth.failed", "win · sec", 1200, 1200, sev="medium",
                                 title="Failed logons", cat="logon", ok=0, bad=5, outcome="failure", accounts=["alice"]),
                        "guessing", ents=[("account", "alice")], hosts=["dc01.example"], hits={2})
        ep_fail = _build([s1, s2_fail])
        self.assertFalse(incident.entry_assessment(ep_fail)["verified"])
        self.assertIn("suspected", incident.how_it_started(ep_fail).lower())
        self.assertNotIn("probable entry", incident.how_it_started(ep_fail).lower())

        # (b) Cross-source drift alone -> suspected only
        s1b = _step(_finding("f1b", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                             accounts=["alice", "bob"]), "access", ents=[("account", "alice")], hosts=["web01.example"], hits={1})
        c_cross = _change("c_cross", "win · sec", 1200, 1800, "bob")
        ep_drift = _build([s1b], context=[c_cross])
        self.assertFalse(incident.entry_assessment(ep_drift)["verified"])
        self.assertIn("suspected", incident.how_it_started(ep_drift).lower())

        # (c) Equal-timestamp follow-up execution -> suspected only (must be strictly later)
        s1c = _step(_finding("f1c", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                             accounts=["alice", "bob"]), "access", ents=[("account", "alice")], hosts=["web01.example"], hits={1})
        s2_eq = _step(_finding("f2c", "web.cmd", "os · shell", 1000, 1000, sev="high", title="Shell execution",
                               accounts=["alice"]), "execution", ents=[("account", "alice")], hosts=["web01.example"], hits={2})
        ep_eq = _build([s1c, s2_eq])
        self.assertFalse(incident.entry_assessment(ep_eq)["verified"])
        self.assertIn("suspected", incident.how_it_started(ep_eq).lower())

        # (d) Strictly later successful logon of the same account -> verified!
        s1d = _step(_finding("f1d", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                             accounts=["alice", "bob"]), "access", ents=[("account", "alice")], hosts=["web01.example"], hits={1})
        s2_ok = _step(_finding("f2d", "auth.valid", "win · sec", 1200, 1200, sev="medium",
                               title="Successful logon after failure", cat="logon", ok=1, bad=0,
                               outcome="success", accounts=["alice"]),
                      "valid", ents=[("account", "alice")], hosts=["srv01.example"], hits={2})
        ep_ok = _build([s1d, s2_ok])
        self.assertTrue(incident.entry_assessment(ep_ok)["verified"])
        self.assertIn("probable entry", incident.how_it_started(ep_ok).lower())

        # (e) REPORT_VERSION bumped past 51 AND triggers regeneration on stored 18.71 report
        self.assertGreaterEqual(incident.REPORT_VERSION, 52)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "stored-case"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"stored-case","name":"Stored"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"alice"}]}', encoding="utf-8")
        (ed / "mapper.db").write_bytes(b"")
        (ed / "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="51"><title>Old</title>', encoding="utf-8"
        )
        self.assertFalse(wb._report_is_valid_current(inv, incident.REPORT_VERSION),
                         "stored v51 report must NOT be treated as current after REPORT_VERSION bump!")
        with mock.patch.object(wb.core, "inv_dir", return_value=inv), \
                mock.patch.object(wb.jobs, "_spawn") as m_spawn:
            jid = wb.refresh_report("stored-case")
        self.assertTrue(jid, "refresh_report must queue regeneration for stored v51 case")
        m_spawn.assert_called_once()
        jmeta = json.loads((inv / "jobs" / jid / "job.json").read_text(encoding="utf-8")).get("meta") or {}
        self.assertEqual(jmeta.get("report"), incident.REPORT_VERSION)

    def test_entry_verification_requires_direct_entity_match_and_start_episode_follow_on(self):
        """(18.81) Entry verification requires a direct concrete entity match with the mechanism (never
        transitive union-find group membership alone), inspects strictly later steps inside the start
        episode itself, and bumps REPORT_VERSION to 53 so stored v52 reports regenerate."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import episodes
        from app.services import workbench as wb

        def _build(steps, context=(), win_ents=None):
            win_ents = win_ents or {}
            res = {"period": [0, 10000],
                   "windows": {cid: {"values": vals, "drivers": [], "others": 0, "new": 0}
                               for cid, vals in win_ents.items()},
                   "kinds": {}}
            return episodes.build(res, {"keys": ["seedval"], "steps": steps, "context": list(context), "wide": []},
                                  {"seedval"})

        # (a) Transitive chain in one group:
        # E1 (mechanism on acct_a / host1.example) -> E2 (shares host1.example + IP 198.51.100.41)
        # -> E3 (shares IP 198.51.100.41 only; execution on host9.example by acct_b).
        # E3 shares NO concrete entity with E1 -> MUST stay suspected!
        e1_mech = _step(_finding("t1", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                                 accounts=["acct_a", "seedval"]),  # the declared key entity takes part (#158)
                        "access", ents=[("account", "acct_a"), ("host", "host1.example")],
                        hosts=["host1.example"], hits={1})
        e2_bridge = _step(_finding("t2", "ids.alert", "net · ids", 1100, 1100, sev="medium", title="IDS alert"),
                          "network", ents=[("host", "host1.example"), ("ip", "198.51.100.41")],
                          hosts=["host1.example"], hits={2})
        e3_trans_exec = _step(_finding("t3", "web.cmd", "os · shell", 1200, 1200, sev="high", title="Shell execution",
                                       accounts=["acct_b"]),
                              "execution", ents=[("account", "acct_b"), ("ip", "198.51.100.41"),
                                                 ("host", "host9.example")],
                              hosts=["host9.example"], hits={3})
        ep_trans = _build([e1_mech, e2_bridge, e3_trans_exec])
        # Verify E1, E2, E3 are indeed in the same transitive group!
        self.assertEqual(len(ep_trans["groups"][0]), 3, "test precondition: E1-E2-E3 must form one transitive group")
        self.assertFalse(incident.entry_assessment(ep_trans)["verified"],
                         "transitive execution on another host by another account must NOT verify entry!")
        self.assertIn("suspected", incident.how_it_started(ep_trans).lower())
        self.assertNotIn("probable entry", incident.how_it_started(ep_trans).lower())

        # (b) Later successful logon of a DIFFERENT account in the same group (linked via shared host) -> suspected!
        b1_mech = _step(_finding("b1", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                                 accounts=["acct_a", "seedval"]),
                        "access", ents=[("account", "acct_a"), ("host", "host1.example")],
                        hosts=["host1.example"], hits={1})
        b2_other_acct = _step(_finding("b2", "auth.valid", "win · sec", 1200, 1200, sev="medium",
                                       title="Successful logon", cat="logon", ok=1, bad=0,
                                       outcome="success", accounts=["acct_b"]),
                              "valid", ents=[("account", "acct_b"), ("host", "host1.example")],
                              hosts=["host1.example"], hits={2})
        ep_diff_acct = _build([b1_mech, b2_other_acct])
        self.assertEqual(len(ep_diff_acct["groups"][0]), 2, "test precondition: both episodes in same group")
        self.assertFalse(incident.entry_assessment(ep_diff_acct)["verified"],
                         "successful logon of a different account must NOT verify entry!")
        self.assertIn("suspected", incident.how_it_started(ep_diff_acct).lower())
        self.assertNotIn("probable entry", incident.how_it_started(ep_diff_acct).lower())

        # (c) Later successful logon of the SAME account -> verified!
        c1_mech = _step(_finding("c1", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                                 accounts=["acct_a", "seedval"]),
                        "access", ents=[("account", "acct_a")], hosts=["host1.example"], hits={1})
        c2_same_acct = _step(_finding("c2", "auth.valid", "win · sec", 1200, 1200, sev="medium",
                                      title="Successful logon", cat="logon", ok=1, bad=0,
                                      outcome="success", accounts=["acct_a"]),
                             "valid", ents=[("account", "acct_a")], hosts=["srv01.example"], hits={2})
        ep_same_acct = _build([c1_mech, c2_same_acct])
        self.assertTrue(incident.entry_assessment(ep_same_acct)["verified"])
        self.assertIn("probable entry", incident.how_it_started(ep_same_acct).lower())

        # (d) Later observed execution by the same account on the mechanism's host -> verified!
        d1_mech = _step(_finding("d1", "web.sqli", "web · access", 1000, 1000, sev="high", title="SQL injection",
                                 accounts=["acct_a", "seedval"]),
                        "access", ents=[("account", "acct_a"), ("host", "host1.example")],
                        hosts=["host1.example"], hits={1})
        d2_same_exec = _step(_finding("d2", "web.cmd", "os · shell", 1200, 1200, sev="high", title="Shell execution",
                                      accounts=["acct_a"]),
                             "execution", ents=[("account", "acct_a"), ("host", "host1.example")],
                             hosts=["host1.example"], hits={2})
        d2_same_exec["patterns"] = [{"where": "run as a process", "count": 1,
                                     "pattern": "id", "items": [("id", 1, 1200)]}]
        ep_same_exec = _build([d1_mech, d2_same_exec])
        self.assertTrue(incident.entry_assessment(ep_same_exec)["verified"])
        self.assertIn("probable entry", incident.how_it_started(ep_same_exec).lower())

        # (e) Same-account success INSIDE the start episode strictly after the mechanism -> verified!
        w_start = _change("w_start", "win · sec", 900, 2000, "seedval")
        e_in_mech = _step(_finding("e_in1", "auth.external_ip", "win · sec", 1000, 1000, sev="high",
                                   title="External access attempt", accounts=["acct_a"]),
                          "access", ents=[("account", "acct_a")], hosts=["dc01.example"], hits={1})
        e_in_ok = _step(_finding("e_in2", "auth.valid", "win · sec", 1300, 1300, sev="medium",
                                 title="Successful logon", cat="logon", ok=1, bad=0,
                                 outcome="success", accounts=["acct_a"]),
                        "valid", ents=[("account", "acct_a")], hosts=["dc01.example"], hits={2})
        e_later = _step(_finding("e_later", "ids.alert", "net · ids", 1500, 1500, sev="low", title="Notice"),
                        "network", ents=[("account", "acct_a")], hosts=["dc01.example"], hits={3})
        ep_inside = _build(
            [e_in_mech, e_in_ok, e_later],
            context=[w_start],
            win_ents={"w_start": [{"typ": "account", "value": "acct_a", "new": True, "driver": True}]},
        )
        # Precondition: both mechanism and same-account success folded into start episode's inside list
        start_inside_ids = [st["f"]["id"] for st in ep_inside["start"]["inside"]]
        self.assertIn("e_in1", start_inside_ids)
        self.assertIn("e_in2", start_inside_ids)
        self.assertTrue(incident.entry_assessment(ep_inside)["verified"],
                        "same-account positive follow-on strictly after mechanism inside start episode must verify!")
        self.assertIn("probable entry", incident.how_it_started(ep_inside).lower())

        # Also check REPORT_VERSION == 53 regenerates stored v52 report!
        self.assertGreaterEqual(incident.REPORT_VERSION, 53)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "stored-v52"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"stored-v52","name":"Stored v52"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"acct_a"}]}', encoding="utf-8")
        (ed / "mapper.db").write_bytes(b"")
        (ed / "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="52"><title>Old v52</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv, incident.REPORT_VERSION),
                         "stored v52 report must NOT be treated as current after REPORT_VERSION=53 bump!")
        with mock.patch.object(wb.core, "inv_dir", return_value=inv), \
                mock.patch.object(wb.jobs, "_spawn") as m_spawn:
            jid = wb.refresh_report("stored-v52")
        self.assertTrue(jid, "refresh_report must queue regeneration for stored v52 case")
        m_spawn.assert_called_once()
        jmeta = json.loads((inv / "jobs" / jid / "job.json").read_text(encoding="utf-8")).get("meta") or {}
        self.assertEqual(jmeta.get("report"), incident.REPORT_VERSION)

    def test_entry_verification_requires_observed_effect_not_sent_request_or_2xx(self):
        """(18.82) Entry verification requires an OBSERVED success or effect (process that actually ran,
        same-account successful logon, or explicit success outcome recording an effect). Request-only
        web.cmd (sent), log-only web.cmd, bare phase labels, and HTTP 2xx without an observed effect
        never verify probable entry. REPORT_VERSION bumped to 54 so stored v53 reports regenerate."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import episodes
        from app.services import workbench as wb

        def _build(steps):
            return episodes.build(
                {"period": [0, 10000], "windows": {}, "kinds": {}},
                {"keys": ["seedval"], "steps": steps, "context": [], "wide": []},
                {"seedval"},
            )

        def _mech():
            return _step(
                _finding("m1", "web.sqli", "web · access", 1000, 1000, sev="high",
                         title="SQL injection", accounts=["acct_a", "seedval"]),  # the declared key entity takes part (#158)
                "access", ents=[("account", "acct_a"), ("host", "web01.example"), ("ip", "198.51.100.45")],
                hosts=["web01.example"], hits={1},
            )

        # (a) Later request-only web.cmd (sent in a request, not shown to have run) on host H -> suspected!
        s_sent = _step(
            _finding("f_sent", "web.cmd", "web · access", 1200, 1200, sev="high",
                     title="Command injection", accounts=["acct_a"]),
            "execution", ents=[("account", "acct_a"), ("host", "web01.example")],
            hosts=["web01.example"], hits={2},
        )
        s_sent["patterns"] = [{"where": "in parameter q of /cgi-bin/x.cgi", "count": 1,
                               "pattern": "a;id", "items": [("a;id", 1, 1200)]}]
        ep_sent = _build([_mech(), s_sent])
        self.assertFalse(incident.entry_assessment(ep_sent)["verified"],
                         "request-only web.cmd (sent) must NOT verify entry!")
        self.assertIn("suspected", incident.how_it_started(ep_sent).lower())
        self.assertNotIn("probable entry", incident.how_it_started(ep_sent).lower())

        # Also: bare web.cmd with no patterns (bare phase label) and log-only web.cmd -> suspected!
        s_bare = _step(
            _finding("f_bare", "web.cmd", "os · log", 1200, 1200, sev="high",
                     title="Command injection", accounts=["acct_a"]),
            "execution", ents=[("account", "acct_a"), ("host", "web01.example")],
            hosts=["web01.example"], hits={2},
        )
        self.assertFalse(incident.entry_assessment(_build([_mech(), s_bare]))["verified"],
                         "bare web.cmd phase without observed process execution must NOT verify entry!")
        s_log = dict(s_bare, patterns=[{"where": "in log", "count": 1, "pattern": "id", "items": [("id", 1, 1200)]}])
        self.assertFalse(incident.entry_assessment(_build([_mech(), s_log]))["verified"],
                         "log-only web.cmd must NOT verify entry!")

        # (b) Later HTTP 2xx on host H with no application effect -> suspected!
        s_200 = _step(
            _finding("f_200", "net.access", "app · proxy", 1200, 1200, sev="medium",
                     title="HTTP request", status=200),
            "access", ents=[("host", "web01.example"), ("ip", "198.51.100.45")],
            hosts=["web01.example"], hits={2},
        )
        ep_200 = _build([_mech(), s_200])
        self.assertFalse(incident.entry_assessment(ep_200)["verified"],
                         "HTTP 200 without an observed application effect must NOT verify entry!")
        self.assertIn("suspected", incident.how_it_started(ep_200).lower())
        self.assertNotIn("probable entry", incident.how_it_started(ep_200).lower())

        # (c) Positive control: genuine later host process-creation record on H (same account/host/session) -> verified!
        s_proc = _step(
            _finding("f_proc", "win.process", "win · sec", 1200, 1200, sev="high",
                     title="Process execution", event_id="4688", accounts=["acct_a"]),
            "execution", ents=[("account", "acct_a"), ("host", "web01.example")],
            hosts=["web01.example"], hits={2},
        )
        ep_proc = _build([_mech(), s_proc])
        self.assertTrue(incident.entry_assessment(ep_proc)["verified"],
                        "genuine later host process record on H must verify entry!")
        self.assertIn("probable entry", incident.how_it_started(ep_proc).lower())

        # (c2) Negative control: bare legacy unix.sudo (approval only, not proven execution) -> NOT verified!
        s_sudo = _step(
            _finding("f_sudo", "unix.sudo", "os · audit", 1200, 1200, sev="high",
                     title="Sudo command requested", accounts=["acct_a"]),
            "execution", ents=[("account", "acct_a"), ("host", "web01.example")],
            hosts=["web01.example"], hits={2},
        )
        ep_sudo = _build([_mech(), s_sudo])
        self.assertFalse(incident.entry_assessment(ep_sudo)["verified"],
                         "bare unix.sudo approval without observed process execution must NOT verify entry!")
        self.assertIn("suspected", incident.how_it_started(ep_sudo).lower())
        self.assertNotIn("probable entry", incident.how_it_started(ep_sudo).lower())

        # (d) web.cmd whose evidence is ALL "run as a process" on H -> verified!
        s_ran = _step(
            _finding("f_ran", "web.cmd", "os · shell", 1200, 1200, sev="high",
                     title="Shell command", accounts=["acct_a"]),
            "execution", ents=[("account", "acct_a"), ("host", "web01.example")],
            hosts=["web01.example"], hits={2},
        )
        s_ran["patterns"] = [{"where": "run as a process", "count": 1,
                              "pattern": "whoami", "items": [("whoami", 1, 1200)]}]
        ep_ran = _build([_mech(), s_ran])
        self.assertTrue(incident.entry_assessment(ep_ran)["verified"],
                        'web.cmd with evidence "run as a process" on H must verify entry!')
        self.assertIn("probable entry", incident.how_it_started(ep_ran).lower())

        # (e) REPORT_VERSION bumped to 54 and regenerates stored v53 report
        self.assertGreaterEqual(incident.REPORT_VERSION, 54)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "stored-v53"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"stored-v53","name":"Stored v53"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"acct_a"}]}', encoding="utf-8")
        (ed / "mapper.db").write_bytes(b"")
        (ed / "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="53"><title>Old v53</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv, incident.REPORT_VERSION),
                         "stored v53 report must NOT be treated as current after REPORT_VERSION=54 bump!")
        with mock.patch.object(wb.core, "inv_dir", return_value=inv), \
                mock.patch.object(wb.jobs, "_spawn") as m_spawn:
            jid = wb.refresh_report("stored-v53")
        self.assertTrue(jid, "refresh_report must queue regeneration for stored v53 case")
        m_spawn.assert_called_once()
        jmeta = json.loads((inv / "jobs" / jid / "job.json").read_text(encoding="utf-8")).get("meta") or {}
        self.assertEqual(jmeta.get("report"), incident.REPORT_VERSION)


if __name__ == "__main__":
    unittest.main()
