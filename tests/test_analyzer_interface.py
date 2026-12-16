"""4i: the common analyzer interface. Legacy plugins keep their events and API, typed ones get one reading per event
(decoded at most once) and keep only their observations, joins-only ones get no events, evidence is scoped by its
origin and survives while cited, and a module that fails never reads as a clean negative. Invented data and the prep
fixtures of docs/modules (identity, dns, secrets)."""
import base64
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from voyager import analyzers, mapper_store
from voyager.analyzers.base import Analyzer
from voyager.families import base as fbase

FIX = Path(__file__).parent / "fixtures"
T0 = 1_772_694_000.0
WIN = '{"winlog":{"event_id":4624,"computer_name":"dc.example.net","event_data":{"TargetUserName":"alice",' \
      '"TargetDomainName":"EXAMPLE","LogonType":"3","IpAddress":"192.0.2.10"}}}'


def b64(raw):
    return "base64:" + base64.b64encode(raw.encode()).decode("ascii")


def url(raw):
    return quote(raw, safe="")


class Legacy(Analyzer):
    name = "legacy_t"
    patterns = (r"TargetUserName.{0,4}alice",)

    def analyze(self, events, out_dir, options):
        return ""


class Typed(Analyzer):
    """Keeps every reading it consumes as an observation, citing it."""
    name = "typed_t"
    consumes = {"windows": None, "app": None, "network": None, "http": None, "unix": None, "directory": None}
    keeps = ("seen",)
    fail_at = None

    def __init__(self, name=None, fail_at=None):
        if name:
            self.name = name
        self.fail_at, self.n = fail_at, 0

    def observe(self, con, run, r):
        self.n += 1
        if self.fail_at is not None and self.n >= self.fail_at:
            raise RuntimeError("invented failure")
        self.keep(con, run, r, "seen", {"family": r["family"], "event_type": r["event_type"], "fields": r["fields"],
                                        "src": r["src"]}, keys={"principal": r["fields"].get("target_account")},
                  cite=True)
        return True

    def findings(self, entities_dir):
        return [{"rule": "typed.seen", "title": "Typed event seen", "severity": "low", "t0": o["t"], "t1": o["t"]}
                for o in self.observations(entities_dir)][:1]

    def analyze(self, events, out_dir, options):
        return ""


class Joins(Analyzer):
    name = "joins_t"
    joins = ("session",)

    def facts(self, entities_dir):
        return [{"kind": "account", "id": "alice", "attributes": {}}], []

    def analyze(self, events, out_dir, options):
        return ""


def _ev(raw, t=T0, host="collector01.example", st="corp:sec"):
    return {"_time": t, "host": host, "sourcetype": st, "index": "main", "_raw": raw}


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)

    def install(self, *plugins):
        p = mock.patch.object(analyzers, "installed", return_value={a.name: a for a in plugins})
        p.start()
        self.addCleanup(p.stop)

    def pull(self, folder, events, st="corp:sec"):
        d = self.ed / "seeds" / "01_k" / "raw" / folder
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": st})
        w = {"n": 1, "earliest": int(T0 - 3600), "latest": int(T0 + 3600)}
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()
        return f"seeds/01_k/raw/{folder}"

    def q(self, sql, *args):
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            return con.execute(sql, args).fetchall()
        except sqlite3.OperationalError:
            return None
        finally:
            con.close()


class ModesTest(_Case):
    def test_a_legacy_plugin_is_unchanged_and_its_patterns_see_the_decoded_views(self):
        lg = Legacy()
        self.install(lg)
        self.pull("a", [_ev(WIN), _ev(b64(WIN), t=T0 + 1), _ev(url(WIN), t=T0 + 2), _ev("nothing here", t=T0 + 3)])
        kept = [e["_raw"] for e in lg.events(self.ed)]
        self.assertEqual(kept, [WIN, b64(WIN), url(WIN)])          # whole events, as they came
        self.assertIsNone(self.q("SELECT count(*) FROM an_obs"))   # no module tables for a legacy plugin

    def test_a_typed_plugin_keeps_no_raw_copy_and_joins_only_gets_no_events(self):
        ty, jo = Typed(), Joins()
        self.install(ty, jo)
        self.pull("a", [_ev(WIN), _ev("nothing a family reads", t=T0 + 1)])
        self.assertIsNone(self.q("SELECT count(*) FROM an_event"))
        self.assertEqual(self.q("SELECT analyzer, kind, view FROM an_obs"), [("typed_t", "seen", "plain")])
        self.assertEqual(self.q("SELECT analyzer, family, view, n FROM an_cov ORDER BY view"),
                         [("typed_t", "windows", "plain", 1), ("typed_t", "", "seen", 1)])   # #49: only its own
        self.assertEqual(analyzers.modules(), [jo, ty])

    def test_a_wrong_declaration_is_listed_as_broken(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        head = "from voyager.analyzers.base import Analyzer\n"
        plugins = {
            "unknown_family": "class A(Analyzer):\n    name = 'u1'\n    consumes = {'nosuch': None}\n"
                              "    def observe(self, con, run, r):\n        return False\n",
            "no_observe": "class A(Analyzer):\n    name = 'u2'\n    consumes = {'windows': None}\n",
            "both": "class A(Analyzer):\n    name = 'u3'\n    consumes = {'windows': None}\n    joins = ('session',)\n"
                    "    def observe(self, con, run, r):\n        return False\n",
            "bad_types": "class A(Analyzer):\n    name = 'u4'\n    consumes = {'windows': '4624'}\n"
                         "    def observe(self, con, run, r):\n        return False\n",
            "fine": "class A(Analyzer):\n    name = 'u5'\n    consumes = {'windows': {'4624'}}\n    keeps = ('x',)\n"
                    "    def observe(self, con, run, r):\n        return False\n",
        }
        for key, body in plugins.items():
            (folder / f"{key}.py").write_text(head + body + "ANALYZER = A()\n", encoding="utf-8")
        found = analyzers.discover(folder)
        for key, why in (("unknown_family", "unknown families: nosuch"), ("no_observe", "must define observe"),
                         ("both", "not both"), ("bad_types", "set of event type names")):
            self.assertTrue(found[key].broken, key)
            self.assertIn(why, found[key].error)
        self.assertFalse(found["u5"].broken)


class ReadingTest(_Case):
    def test_two_typed_analyzers_decode_each_event_once(self):
        a, b = Typed("typed_a"), Typed("typed_b")
        self.install(a, b)
        events = [_ev(b64(WIN.replace("alice", f"user{i}")), t=T0 + i) for i in range(3)]
        fbase._decoded_records.cache_clear()
        self.pull("a", events)
        self.assertEqual(fbase._decoded_records.cache_info().misses, 3)
        self.assertEqual(a.n, 3)
        self.assertEqual(b.n, 3)
        self.assertEqual({o["view"] for o in a.observations(self.ed)}, {"decoded:1"})

    def test_the_prep_fixtures_give_equal_observations_plain_base64_and_url(self):
        ty = Typed()
        self.install(ty)
        cases = []
        for mod, plain_file in (("identity", "events.json"), ("dns", "records.json"), ("secrets", "events.json")):
            plain = json.loads((FIX / mod / plain_file).read_text(encoding="utf-8"))
            encoded = json.loads((FIX / mod / "encoded.json").read_text(encoding="utf-8"))
            for name, forms in encoded.items():
                raw = plain[name] if isinstance(plain[name], str) else json.dumps(plain[name], separators=(",", ":"))
                cases.append((f"{mod}:{name}", raw, forms["base64"], forms["url"]))
        runs = {}
        for i, form in enumerate(("plain", "base64", "url")):
            evs = [_ev(c[1 + i], t=T0 + n) for n, c in enumerate(cases)]
            runs[form] = self.pull(form, evs)
        got = {}
        for o in ty.observations(self.ed):
            got.setdefault(o["run"], {})[o["t"]] = (o["body"], o["keys"])
        plain = got[runs["plain"]]
        self.assertGreaterEqual(len(plain), 30)                      # the fixtures the families read today
        for form in ("base64", "url"):
            self.assertEqual(got[runs[form]], plain, form)            # semantic fields, not raw-derived refs


class EvidenceTest(_Case):
    def test_evidence_is_scoped_by_origin_and_kept_while_cited(self):
        a, b = Typed("typed_a"), Typed("typed_b")
        self.install(a, b)
        run1 = self.pull("one", [_ev(WIN, host="h1.example"), _ev(WIN, host="h2.example")])
        run2 = self.pull("two", [_ev(WIN, host="h1.example")])
        self.assertEqual(self.q("SELECT host FROM an_evidence ORDER BY host"), [("h1.example",), ("h2.example",)])
        self.assertEqual(self.q("SELECT count(*) FROM an_obs"), [(6,)])
        hosts = sorted(self.q("SELECT host FROM an_evidence e JOIN an_obs o ON o.eid = e.eid WHERE o.analyzer = "
                              "'typed_a' AND o.run = ?", run1))
        self.assertEqual(hosts, [("h1.example",), ("h2.example",)])
        self.assertEqual(len(list(a.observations(self.ed))), 2)       # one event two pulls kept is read once
        mapper_store.drop(self.ed, run2)
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(2,)])   # still cited by run1
        con = sqlite3.connect(self.ed / "mapper.db")
        with con:
            b.drop(con, run1)                                         # one module forgets: the other still cites
        con.close()
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(2,)])
        mapper_store.drop(self.ed, run1)
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(0,)])
        self.assertEqual(self.q("SELECT count(*) FROM an_obs"), [(0,)])


class FailureTest(_Case):
    def test_a_failed_module_drops_its_rows_says_failed_and_spares_shared_evidence(self):
        good, bad = Typed("typed_a"), Typed("typed_b", fail_at=2)
        self.install(good, bad)
        run = self.pull("a", [_ev(WIN, t=T0), _ev(WIN, t=T0 + 1), _ev(WIN, t=T0 + 2)])
        self.assertEqual(good.n, 3)
        self.assertEqual(bad.n, 2)                                   # out of the dispatch after its failure
        self.assertEqual(self.q("SELECT analyzer, count(*) FROM an_obs GROUP BY analyzer"), [("typed_a", 3)])
        self.assertEqual(self.q("SELECT run, view FROM an_cov WHERE analyzer = 'typed_b'"), [(run, "failed")])
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(3,)])
        cov = bad.coverage(self.ed)
        self.assertEqual((cov["status"], cov["failed"]), ("failed", 1))
        self.assertEqual(good.coverage(self.ed, found=1)["status"], "complete")

    def test_pulls_made_before_a_module_existed_are_not_measured(self):
        self.install(Legacy())
        self.pull("old", [_ev(WIN)])
        ty = Typed()
        self.install(ty)
        self.pull("new", [_ev(WIN, t=T0 + 5)])
        cov = ty.coverage(self.ed, found=1)
        self.assertEqual((cov["status"], cov["skipped"]), ("incomplete", 1))
        self.assertIn("not measured in 1 window(s) of 1 pull(s)", cov["reason"])


class PrepareHookTest(_Case):
    def test_modules_reach_the_report_inputs_and_nothing_changes_without_them(self):
        from voyager.analyzers.incident import collect
        res = {"findings": [{"rule": "x"}], "coverage": {"logons": {"status": "complete"}}}
        self.install(Legacy())
        before = json.dumps(res, sort_keys=True)
        collect._modules(self.ed, res)
        self.assertEqual(json.dumps(res, sort_keys=True), before)
        ty, jo = Typed(), Joins()
        self.install(ty, jo)
        self.pull("a", [_ev(WIN)])
        collect._modules(self.ed, res)
        self.assertEqual([f["rule"] for f in res["findings"]], ["x", "typed.seen"])
        self.assertEqual(res["coverage"]["typed_t"]["status"], "complete")
        self.assertNotIn("joins_t", res["coverage"])
        self.assertIn(([{"kind": "account", "id": "alice", "attributes": {}}], []), res["module_facts"])


# ---------------------------------------------------------------------- Auditor blockers (#36-#41)
class _Bad(Typed):
    """A module whose findings break the step contract (no title, unknown severity)."""
    name = "typed_bad"

    def findings(self, entities_dir):
        return [{"rule": "bad.row", "t0": T0, "severity": "catastrophic"}]


class _Good(Typed):
    """A module with one finding in the documented shape and one fact."""
    name = "typed_good"

    def findings(self, entities_dir):
        return [{"rule": "typed.logon", "title": "Typed logon seen", "severity": "medium", "t0": o["t"],
                 "t1": o["t"], "idx": "main", "st": "corp:sec", "accounts": ["alice"], "hosts": ["dc.example.net"],
                 "detail": "one typed logon", "time_kind": "point"} for o in self.observations(entities_dir)][:1]

    def facts(self, entities_dir):
        return [{"kind": "account", "id": "alice", "attributes": {}}], []


def _window(sink, n, events):
    w = {"n": n, "earliest": int(T0 - 3600 * n), "latest": int(T0 - 3600 * (n - 1))}
    sink.begin(w)
    sink.rows(events)
    sink.commit(w, len(events))


class AbsentDropTest(_Case):                                         # 36
    def test_a_pull_dropped_while_its_module_is_absent_leaves_nothing_of_it(self):
        ty = Typed()
        self.install(ty)
        keep = self.pull("keep", [_ev(WIN, host="h1.example")])
        gone = self.pull("gone", [_ev(WIN, host="h1.example"), _ev(WIN, t=T0 + 9)])
        self.install()                                               # uninstalled: no plugin instance to ask
        mapper_store.drop(self.ed, gone)
        self.assertEqual(self.q("SELECT count(*) FROM an_obs WHERE run = ?", gone), [(0,)])
        self.assertEqual(self.q("SELECT count(*) FROM an_cov WHERE run = ?", gone), [(0,)])
        self.assertEqual(self.q("SELECT count(*) FROM an_win WHERE run = ?", gone), [(0,)])
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(1,)])     # still cited by the kept pull
        self.install(ty)                                             # back: it reads only the kept pull
        self.assertEqual({o["run"] for o in ty.observations(self.ed)}, {keep})
        mapper_store.drop(self.ed, keep)
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(0,)])


class UnreadCoverageTest(_Case):                                     # 37
    def test_a_family_error_is_coverage_of_its_own_never_a_verified_zero(self):
        from voyager.families import windows
        ty = Typed()
        self.install(ty)
        with mock.patch.object(windows.Windows, "parse", side_effect=ValueError("invented parser bug")):
            self.pull("a", [_ev(WIN)])
        cov = ty.coverage(self.ed)
        self.assertNotIn(cov["status"], ("verified_zero", "complete"))
        self.assertLess(cov["scanned"], cov["eligible"])
        self.assertIn("could not be read", cov["reason"])

    def test_an_oversized_encoded_record_is_unread_not_zero(self):
        ty = Typed()
        self.install(ty)
        big = "base64:" + base64.b64encode((WIN + " " + "x" * 70_000).encode()).decode("ascii")
        self.pull("a", [_ev(big)])
        cov = ty.coverage(self.ed)
        self.assertEqual(cov["status"], "incomplete")
        self.assertIn("too large", cov["reason"])

    def test_not_measured_is_decided_per_window_and_an_empty_pull_is_measured(self):
        d = self.ed / "seeds" / "01_k" / "raw" / "a"
        d.mkdir(parents=True)
        self.install(Legacy())
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": "corp:sec"})
        try:
            _window(sink, 1, [_ev(WIN, t=T0 - 1800)])                # before the module existed
        finally:
            sink.close()
        ty = Typed()
        self.install(ty)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": "corp:sec"})
        try:
            _window(sink, 2, [_ev(WIN, t=T0 - 5400)])
        finally:
            sink.close()
        cov = ty.coverage(self.ed, found=1)
        self.assertEqual((cov["status"], cov["skipped"]), ("incomplete", 1))
        self.assertIn("not measured in 1 window", cov["reason"])
        fresh = Typed("typed_fresh")
        self.install(fresh)
        self.pull("empty", [])
        cov = fresh.coverage(self.ed)
        self.assertEqual(cov["skipped"], 2)                          # the two older windows, not the empty pull
        self.assertIn("not measured in 2 window", cov["reason"])


class AbortRetryTest(_Case):                                         # 38
    def test_a_failure_rolled_back_with_its_window_is_still_recorded_after_the_retry(self):
        good, bad = Typed("typed_a"), Typed("typed_b", fail_at=2)
        self.install(good, bad)
        d = self.ed / "seeds" / "01_k" / "raw" / "a"
        d.mkdir(parents=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": "corp:sec"})
        try:
            _window(sink, 1, [_ev(WIN, t=T0 - 1800)])
            w = {"n": 2, "earliest": int(T0 - 7200), "latest": int(T0 - 3600)}
            sink.begin(w)
            sink.rows([_ev(WIN, t=T0 - 5400)])                       # typed_b fails here
            sink.abort(w)                                            # a short download: the window again
            sink.begin(w)
            sink.rows([_ev(WIN, t=T0 - 5400)])
            sink.commit(w, 1)
        finally:
            sink.close()
        run = "seeds/01_k/raw/a"
        self.assertEqual(self.q("SELECT analyzer, count(*) FROM an_obs GROUP BY analyzer"), [("typed_a", 2)])
        self.assertEqual(self.q("SELECT view FROM an_cov WHERE analyzer = 'typed_b'"), [("failed",)])
        self.assertEqual(bad.coverage(self.ed)["status"], "failed")
        self.assertEqual(good.coverage(self.ed, found=1)["status"], "complete")
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(2,)])
        self.assertEqual(self.q("SELECT count(*) FROM pull_window WHERE run = ?", run), [(2,)])


class StepContractTest(_Case):                                       # 39
    def _report(self):
        from voyager.analyzers import facts as fx
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        facts = fx.validate(json.loads((out / "incident_facts.json").read_text(encoding="utf-8")))
        return (out / "incident_report.md").read_text(encoding="utf-8"), facts

    def test_a_module_finding_reaches_the_rendered_report_and_the_facts(self):
        good = _Good()
        self.install(good)
        self.pull("a", [_ev(WIN)])
        from voyager.analyzers.incident import collect
        res = collect.prepare(self.ed)[0]
        step = next(f for f in res["findings"] if f["rule"] == "typed.logon")
        self.assertEqual((step["sev"], step["cat"], step["source"]), ("medium", "typed_good", "main · corp:sec"))
        self.assertTrue(step["id"].startswith("m"))
        md, facts = self._report()
        self.assertIn("Typed logon seen", md)
        self.assertIn(("account", "alice"), {(e["kind"], e["id"]) for e in facts["entities"]})

    def test_a_bad_module_result_is_failed_coverage_beside_a_working_one(self):
        good, bad = _Good(), _Bad()
        self.install(good, bad)
        self.pull("a", [_ev(WIN)])
        from voyager.analyzers.incident import collect
        res = collect.prepare(self.ed)[0]
        self.assertEqual([f["rule"] for f in res["findings"] if f["cat"].startswith("typed")], ["typed.logon"])
        cov = res["coverage"]["typed_bad"]
        self.assertEqual(cov["status"], "failed")
        self.assertNotIn("catastrophic", cov["reason"])              # no raw plugin text in the report
        md, _ = self._report()
        self.assertIn("Typed logon seen", md)


class DeclarationTest(unittest.TestCase):                            # 40
    def test_every_malformed_declaration_is_an_isolated_broken_plugin(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        head = "from voyager.analyzers.base import Analyzer\n"
        obs = "    def observe(self, con, run, r):\n        return False\n"
        plugins = {
            "int_types": "class A(Analyzer):\n    name = 'v1'\n    consumes = {'windows': 4624}\n" + obs,
            "none_keeps": "class A(Analyzer):\n    name = 'v2'\n    consumes = {'windows': None}\n    keeps = None\n"
                          + obs,
            "none_observe": "class A(Analyzer):\n    name = 'v3'\n    consumes = {'windows': None}\n"
                            "    observe = None\n",
            "int_joins": "class A(Analyzer):\n    name = 'v4'\n    joins = 7\n",
            "ok": "class A(Analyzer):\n    name = 'v5'\n    consumes = {'windows': None}\n    keeps = ('x',)\n" + obs,
        }
        for key, body in plugins.items():
            (folder / f"{key}.py").write_text(head + body + "ANALYZER = A()\n", encoding="utf-8")
        found = analyzers.discover(folder)
        for key in ("int_types", "none_keeps", "none_observe", "int_joins"):
            self.assertTrue(found[key].broken, key)
        self.assertFalse(found["v5"].broken)


class ViewLabelTest(unittest.TestCase):                              # 41
    def test_records_a_family_decodes_itself_are_labelled_decoded(self):
        import importlib
        from voyager import families
        fwd = importlib.import_module("test_family_forwarded")
        cases = [("windows", fwd._WIN), ("app", fwd._DNS[0][0] + fwd._DNS[0][1]),
                 ("app", "level=error component=resolver message=refused user=corp-observer")]
        for fam, raw in cases:
            f, _, _, view, _ = families.read_view({"_raw": raw})
            self.assertEqual((f.name, view), (fam, "plain"), raw[:30])
            for enc in (b64, url):
                fbase._decoded_records.cache_clear()
                f, _, _, view, status = families.read_view({"_raw": enc(raw)})
                self.assertEqual((f and f.name, status), (fam, "read"), (enc.__name__, raw[:30]))
                self.assertTrue(view.startswith("decoded"), (enc.__name__, raw[:30], view))
                self.assertLessEqual(fbase._decoded_records.cache_info().misses, 1)


# ---------------------------------------------------------------------- Auditor round 2 (#37-#40, #46)
class _Keys(Typed):
    """Keeps one event twice: same kind and body, object key-a (not cited) and key-b (cited); `extra` keeps key-a
    once more in the pull."""
    name = "typed_keys"
    extra = False

    def observe(self, con, run, r):
        for obj, cite in [("key-a", False), ("key-b", True)] + ([("key-a", False)] if self.extra else []):
            self.keep(con, run, r, "seen", {"action": "grant"}, keys={"object": obj}, cite=cite)
        return True


class ObservationKeysTest(_Case):                                    # 46
    def _keys(self, a):
        return sorted((o["keys"]["object"], o["cites"], o["run"]) for o in a.observations(self.ed))

    def test_observations_keep_each_scoped_key_and_its_citation(self):
        a = _Keys()
        self.install(a)
        one = self.pull("one", [_ev(WIN)])
        two = self.pull("two", [_ev(WIN)])
        self.assertEqual(self.q("SELECT count(*) FROM an_obs"), [(4,)])
        self.assertEqual(self._keys(a), [("key-a", False, one), ("key-b", True, one)])
        a.extra = True                                               # a pull that kept key-a twice
        three = self.pull("three", [_ev(WIN)])
        self.assertEqual(self._keys(a), [("key-a", False, one), ("key-a", False, one), ("key-b", True, one)])
        mapper_store.drop(self.ed, three)
        self.assertEqual(self._keys(a), [("key-a", False, one), ("key-b", True, one)])
        mapper_store.drop(self.ed, one)
        self.assertEqual(self._keys(a), [("key-a", False, two), ("key-b", True, two)])


class StoreErrorCoverageTest(_Case):                                 # 37
    def test_an_older_store_with_run_parsers_only_is_not_measured(self):
        self.install(Legacy())
        self.pull("a", [_ev(WIN)])
        con = sqlite3.connect(self.ed / "mapper.db")
        con.execute("DROP TABLE window_parsers")                     # a store from before window_parsers
        con.commit()
        con.close()
        ty = Typed()
        self.install(ty)
        cov = ty.coverage(self.ed)
        self.assertEqual((cov["status"], cov["skipped"]), ("incomplete", 1))
        self.assertIn("not measured", cov["reason"])

    def test_an_incompatible_module_table_is_failed_coverage_never_a_zero(self):
        ty = Typed()
        self.install(ty)
        self.pull("a", [_ev(WIN)])
        con = sqlite3.connect(self.ed / "mapper.db")
        con.execute("ALTER TABLE an_obs RENAME COLUMN body TO missing_body")
        con.execute("ALTER TABLE an_evidence RENAME COLUMN raw TO missing_raw")
        con.commit()
        con.close()
        with self.assertRaises(sqlite3.OperationalError):
            list(ty.observations(self.ed))
        with self.assertRaises(sqlite3.OperationalError):
            ty.evidence(self.ed, b"x" * 12)
        from voyager.analyzers.incident import collect
        res = collect.prepare(self.ed)[0]
        self.assertEqual(res["coverage"]["typed_t"]["status"], "failed")


class ResumeFailedTest(_Case):                                       # 38
    def test_a_reopened_pull_honours_its_failure_and_a_new_pull_works(self):
        d = self.ed / "seeds" / "01_k" / "raw" / "a"
        d.mkdir(parents=True)
        meta = {"index": "main", "sourcetype": "corp:sec"}
        self.install(_Good(fail_at=1))
        sink = mapper_store.RawSink(self.ed, d, meta)
        try:
            _window(sink, 1, [_ev(WIN, t=T0 - 1800)])                # fails in window 1, commits
        finally:
            sink.close()
        good = _Good()
        self.install(good)
        sink = mapper_store.RawSink(self.ed, d, meta)                # the same pull, resumed
        try:
            _window(sink, 2, [_ev(WIN, t=T0 - 5400)])
        finally:
            sink.close()
        self.assertEqual(list(good.observations(self.ed)), [])
        self.assertEqual(good.findings(self.ed), [])
        self.assertEqual(good.coverage(self.ed)["status"], "failed")
        self.pull("b", [_ev(WIN, t=T0 + 5)])                         # a new pull still works
        self.assertEqual({o["run"] for o in good.observations(self.ed)}, {"seeds/01_k/raw/b"})


class _Shaped(_Good):
    """A module whose finding or coverage is set per test; `typed_good` stays beside it."""
    name = "typed_shaped"
    finding = None
    cov = None

    def findings(self, entities_dir):
        return [dict(self.finding)] if self.finding is not None else []

    def coverage(self, entities_dir, found=0):
        return self.cov if self.cov is not None else super().coverage(entities_dir, found)


class StepValueTest(_Case):                                         # 39
    _report = StepContractTest._report

    def _run(self, finding=None, cov=None):
        sh = _Shaped()
        sh.finding, sh.cov = finding, cov
        self.install(_Good(), sh)
        self.pull("a", [_ev(WIN)])
        from voyager.analyzers.incident import collect
        res = collect.prepare(self.ed)[0]
        md, _ = self._report()                                       # the real report: never stopped
        self.assertIn("Typed logon seen", md)                        # the sibling is unaffected
        return res["coverage"]["typed_shaped"], md

    def _finding(self, **kw):
        f = {"rule": "shaped.row", "title": "Shaped row seen", "severity": "high", "t0": T0}
        f.update(kw)
        return {k: v for k, v in f.items() if v is not ...}

    def test_an_unusable_time_is_failed_coverage(self):
        for t0 in (float("inf"), float("nan"), 1e20, -5.0, ...):
            with self.subTest(t0=t0):
                cov, md = self._run(self._finding(t0=t0))
                self.assertEqual(cov["status"], "failed")
                self.assertNotIn("Shaped row seen", md)

    def test_an_explicit_null_time_renders(self):
        cov, md = self._run(self._finding(t0=None))
        self.assertNotEqual(cov["status"], "failed")

    def test_a_malformed_coverage_record_is_failed_coverage(self):
        bad = ({"status": "complete", "eligible": "bogus", "scanned": "bogus"},
               {"status": "nonsense", "eligible": 1, "scanned": 1},
               {"status": "complete", "eligible": -1, "scanned": 0},
               {"status": "complete", "eligible": 1, "scanned": 1, "reason": 7})
        for c in bad:
            with self.subTest(cov=c):
                cov, _ = self._run(cov=c)
                self.assertEqual(cov["status"], "failed")


class TimeSeamTest(_Case):                                           # SV Temporal rulings D2, D3c
    _report, _run, _finding = StepValueTest._report, StepValueTest._run, StepValueTest._finding

    def test_an_unrecognised_time_kind_keeps_the_finding_with_the_derived_kind(self):         # D2
        from voyager.analyzers.incident import collect
        for tk, t0, derived in (("sometimes", T0, "point"), (7, T0, "point"), ("sometimes", None, "unknown")):
            with self.subTest(time_kind=tk, t0=t0):
                f = self._finding(t0=t0, time_kind=tk)
                self.assertEqual(collect.module_step(_Shaped(), f)["time_kind"], derived)
                self.setUp()
                cov, md = self._run(f)
                self.assertNotEqual(cov["status"], "failed")
                self.assertIn("Shaped row seen", md)

    def test_an_absent_t1_stays_absent_and_renders(self):                                     # D3c
        from voyager.analyzers.incident import collect
        self.assertIsNone(collect.module_step(_Shaped(), self._finding())["t1"])
        self.assertEqual(collect.module_step(_Shaped(), self._finding(t1=T0 + 60))["t1"], T0 + 60)
        cov, md = self._run(self._finding())
        self.assertNotEqual(cov["status"], "failed")
        self.assertIn("Shaped row seen", md)


class NameTest(unittest.TestCase):                                   # 40
    def test_a_bad_or_reserved_name_is_an_isolated_broken_plugin(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        head = "from voyager.analyzers.base import Analyzer\n"
        body = "    consumes = {'windows': None}\n    keeps = ('x',)\n" \
               "    def observe(self, con, run, r):\n        return False\n"
        plugins = {"list_name": "['bad']", "int_name": "42", "blank_name": "'  '", "logons": "'logons'",
                   "kerberos": "'kerberos'", "ok": "'v_ok'"}
        for key, name in plugins.items():
            (folder / f"{key}.py").write_text(f"{head}class A(Analyzer):\n    name = {name}\n{body}ANALYZER = A()\n",
                                              encoding="utf-8")
        found = analyzers.discover(folder)
        self.assertTrue(all(isinstance(k, str) for k in found))
        for key in ("list_name", "int_name", "blank_name"):
            self.assertTrue(found[key].broken, key)
        for key in ("logons", "kerberos"):                           # built-in coverage rows: not a plugin's
            self.assertTrue(found[key].broken, key)
            self.assertIn("reserved", found[key].error)
        self.assertFalse(found["v_ok"].broken)
        sorted(found.items())                                        # modules() sorts the registry


if __name__ == "__main__":
    unittest.main()
