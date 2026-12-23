"""What the report holds in memory, and how often it reads the store, grow with the events, not with their pairs."""
from __future__ import annotations

import json
import random
import statistics
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager.analyzers.incident.temporal import links as t_links, model as t_model, principals  # noqa: E402

HOST = "srv-01.corp.example.com"


def busy_server(n):
    """`n` clients break in on one server and `n` accounts then work there, all from one start."""
    nodes = {"anc": {"typ": "ip", "label": "203.0.113.7"}, "h": {"typ": "host", "label": HOST}}
    obs = [{"obs_id": "ANC", "kind": "anchor", "subject_typ": "ip", "subject_val": "203.0.113.7", "target_typ": "ip",
            "target_val": "203.0.113.7", "t0": 1000.0, "t1": 1000.0, "outcome": "effect", "source": "web"}]
    meta = {"ANC": {"from_nid": "anc", "to_nid": "anc"}}

    def add(oid, kind, typ, val, nid, t):
        nodes.setdefault(nid, {"typ": typ, "label": val, **({"principal": val} if typ == "account" else {})})
        obs.append({"obs_id": oid, "kind": kind, "subject_typ": typ, "subject_val": val, "target_typ": "host",
                    "target_val": HOST, "t0": t, "t1": t, "outcome": "effect", "source": "win"})
        meta[oid] = {"from_nid": nid, "to_nid": "h"}
    for i in range(n):
        add(f"X{i}", "exploit", "ip", "203.0.113.7" if not i else f"2001:db8::{i:x}", "anc" if not i else f"c{i}", 1100.0 + 7 * i)
        add(f"L{i}", "logon", "account", f"user{i}", f"a{i}", 1103.0 + 11 * i)
    return obs, meta, nodes


def written(links):
    """The same links, each one written out."""
    return [dict(lk, link_id=t_links.link_id(lk)) for lk in links]


class HubTest(unittest.TestCase):
    def test_a_busy_servers_links_are_held_once_and_decide_the_same(self):
        held = {}
        for n in (40, 80):
            obs, meta, nodes = busy_server(n)
            links = t_links.causal_links(obs, meta, nodes, principals.PrincipalResolver(), {}, "anc", "ANC")
            held[n] = len(links.rows)
            comp = {HOST: 1100.0}
            lazy = t_model.build_temporal_model("ANC", obs, links=links, compromised_hosts=comp)
            plain = t_model.build_temporal_model("ANC", obs, links=written(links), compromised_hosts=comp)

            def told(m):
                return {k: (h["status"], h["hop_count"], [(x["from_obs"], x["to_obs"], x["t0"]) for x in h["hops"]][-1:])
                        for k, h in m["inference"]["hypotheses"].items()}
            self.assertEqual(told(lazy), told(plain))
            self.assertIn("plausible", {h["status"] for h in lazy["inference"]["hypotheses"].values()}
                          | {"plausible" if h["status"] == "confirmed" else "" for h in lazy["inference"]["hypotheses"].values()})
            self.assertGreater(len(links), n * n // 4)       # what they stand for is still the pairs
        self.assertLess(held[80], 3 * held[40])

    def test_an_origins_observations_share_one_group(self):
        from voyager.analyzers.incident.behaviour import effects
        peers = effects._build_same_origin_peers({"o": {"obs_ids": [f"O{i}" for i in range(5000)]}, "p": {"obs_ids": ["x"]}})
        self.assertEqual((len(peers), len({id(g) for g in peers.values()})), (5000, 1))


class ChainsTest(unittest.TestCase):
    def graph(self, r):
        nodes, obs, meta = {"anc": {"typ": "ip", "label": "203.0.113.7"}}, [], {}

        def node(t, v):
            nodes.setdefault(t + v, {"typ": t, "label": v, **({"principal": v} if t == "account" else {})})
            return t + v
        hosts, accts = [f"h{i}.example.com" for i in range(r.choice((1, 3, 8)))], [f"u{i}" for i in range(r.choice((2, 6, 20)))]
        kinds = ["execution", "exploit", "logon", "cred_exposed", "cred_access", "compromise_logon"] + ["revocation"] * (r.random() < .4)
        for i in range(r.randrange(10, 90)):
            k, t, h, a = r.choice(kinds), float(r.randrange(20000)), r.choice(hosts), r.choice(accts)
            sub, tgt = ((("ip", f"198.51.100.{r.randrange(5)}"), ("host", h)) if k == "exploit" else
                        (("host", h), ("account", a)) if k == "cred_exposed" else (("account", a), ("host", h)))
            o = {"obs_id": f"O{i}", "kind": k, "subject_typ": sub[0], "subject_val": sub[1], "target_typ": tgt[0],
                 "target_val": tgt[1], "t0": t, "t1": t, "outcome": r.choice(("effect", "effect", "effect", "failed")),
                 "source": r.choice("wx"), "host": h}
            if k == "revocation":
                o["revocation_kind"] = r.choice(("password_reset", "account_lockout", "account_deleted"))
            if k in ("logon", "execution") and r.random() < .4:
                ts = sorted({t, *(float(r.randrange(20000)) for _ in range(4))})
                o.update(time_kind="recurring", t0=ts[0], t1=ts[-1], occurrences=[(x, x, 1) for x in ts])
            obs.append(o)
            meta[o["obs_id"]] = {"from_nid": node(*sub), "to_nid": node(*tgt)}
        return obs, meta, nodes

    def test_another_record_of_an_event_leads_to_nothing_before_it(self):
        """Two records of one event, days apart: from the first, the second is reached when it was written, not before."""
        from voyager.analyzers.incident import temporal
        def ran(oid, t, host, acct):
            return {"obs_id": oid, "kind": "execution", "subject_typ": "account", "subject_val": acct, "target_typ": "host",
                    "target_val": host, "t0": t, "t1": t, "outcome": "effect", "source": "win", "host": host}
        obs = [ran("A", 1000.0, "h1.example.com", "a"), ran("B", 9000.0, "h2.example.com", "b"),
               ran("BETWEEN", 5000.0, "h2.example.com", "b"), ran("AFTER", 9500.0, "h2.example.com", "b")]
        ctx = temporal.build_hop_context(obs)
        links = [{"from_obs": "B", "to_obs": x, "edge_kind": "enables", "scope_kind": "credential", "shared_entity": "account:b"}
                 for x in ("BETWEEN", "AFTER")]
        adj = temporal.build_gated_adj(links, ctx["obs_by_id"], ctx, exclude_anchor=True)
        got = temporal.reachable_from([("A", 1000.0)], adj, ctx, same_origin_peers={"A": ("A", "B"), "B": ("A", "B")})
        self.assertEqual(got, {"A": 1000.0, "B": 9000.0, "AFTER": 9500.0})

    def test_a_logon_seen_before_and_after_its_host_fell_still_leads_on(self):
        """The first search stops at the logon, as the host was not compromised yet; the second goes on from it."""
        from unittest import mock
        from voyager.analyzers.incident import temporal
        from voyager.analyzers.incident.behaviour import effects

        def ev(oid, kind, t, acct, host, **kw):
            return {"obs_id": oid, "kind": kind, "subject_typ": "account", "subject_val": acct, "target_typ": "host",
                    "target_val": host, "t0": t, "t1": t, "outcome": "effect", "source": "win", "host": host, **kw}
        obs = [ev("R", "execution", 50.0, "a", "x.example.com"), ev("E", "execution", 400.0, "a", "y.example.com"),
               ev("V", "execution", 600.0, "b", "h.example.com"),
               ev("U", "logon", 100.0, "a", "h.example.com", time_kind="recurring", occurrences=[(100.0, 100.0, 1), (500.0, 500.0, 1)])]
        ctx = temporal.build_hop_context(obs, compromised_hosts={"h.example.com": 300.0})
        link = {"edge_kind": "enables"}
        links = [dict(link, from_obs=x, to_obs="U", scope_kind="credential", shared_entity="account:a") for x in "RE"] + [
            dict(link, from_obs="U", to_obs="V", scope_kind="host", shared_entity="host:h.example.com")]
        adj = temporal.build_gated_adj(links, ctx["obs_by_id"], ctx, exclude_anchor=True)
        by = {x: {"origin_id": x, "obs_ids": [x], "obs_start_t": {x: t}, "t0": t} for x, t in (("R", 50.0), ("E", 400.0), ("V", 600.0))}

        def chains():
            return [[x["origin_id"] for x in v] for v in effects.effect_chains(by, ctx["obs_by_id"], adj, ctx).values()]
        full = temporal.reachable_from
        with mock.patch.object(temporal, "reachable_from", side_effect=lambda *a, covered=None, **k: full(*a, **k)):
            want = chains()
        self.assertEqual(want, [["R"], ["E", "V"]])
        self.assertEqual(chains(), want)

    def test_searches_that_share_what_they_covered_give_the_chains_of_full_ones(self):
        from unittest import mock
        from voyager.analyzers.incident import temporal
        from voyager.analyzers.incident.behaviour import effects
        r, full, joined = random.Random(11), temporal.reachable_from, 0
        for _ in range(150):
            obs, meta, nodes = self.graph(r)
            links = t_links.causal_links(obs, meta, nodes, principals.PrincipalResolver(), {}, "anc", "ANC")
            ctx = temporal.build_hop_context(obs)
            adj = temporal.build_gated_adj(links, ctx["obs_by_id"], ctx, exclude_anchor=True)
            eff = [o for o in obs if o["kind"] in ("execution", "exploit", "cred_access", "compromise_logon") and o["outcome"] == "effect"]
            r.shuffle(eff)
            by = {}
            while eff:                                   # one event, or a few records of the same one
                ts = {o["obs_id"]: o["t0"] for o in (eff.pop() for _ in range(min(len(eff), r.choice((1, 1, 1, 3)))))}
                by[next(iter(ts))] = {"origin_id": next(iter(ts)), "obs_ids": list(ts), "obs_start_t": ts, "t0": min(ts.values())}

            def chains():
                return {k: [x["origin_id"] for x in v] for k, v in effects.effect_chains(by, ctx["obs_by_id"], adj, ctx).items()}
            got = chains()
            with mock.patch.object(temporal, "reachable_from", side_effect=lambda *a, covered=None, **k: full(*a, **k)):
                self.assertEqual(got, chains())
            joined += sum(len(v) > 1 for v in got.values())
        self.assertGreater(joined, 100)


class KeyWordsTest(unittest.TestCase):
    def test_a_text_is_searched_without_asking_the_address_parser_for_every_word(self):
        from unittest import mock
        from voyager.analyzers.incident import episodes
        km = episodes.KeyEntities(["CORP\\alice", "192.0.2.7", "2001:db8::7", "app-01.example.com"])
        words = " ".join(f"field{i}=value{i % 50} level=info count={i}" for i in range(3000))
        with mock.patch.object(episodes.ipaddress, "ip_address", wraps=episodes.ipaddress.ip_address) as asked:
            self.assertEqual(km.text(words), set())
            self.assertLess(asked.call_count, 10)
        for text, want in (("from [2001:DB8:0::7]:443 to x", {"2001:db8::7"}), ("user=corp\\ALICE.", {"CORP\\alice"}),
                           ("192.0.2.7:53 app-01.example.com.", {"192.0.2.7", "app-01.example.com"}), ("OTHER\\alice", set()),
                           ("192.0.2.70 xapp-01.example.com", set())):
            for _ in range(2):                               # asked again, the kept answer is the same
                self.assertEqual(km.text(text), want, text)


class WindowDriversTest(unittest.TestCase):
    def test_a_sources_activity_is_read_once_for_all_its_windows(self):
        """With 1,190 windows a read for each took the report about an hour; the counts are those of a plain count."""
        import sqlite3
        import tempfile
        from voyager import mapper_store
        from voyager.analyzers.incident import window
        r, t = random.Random(4), 1_760_000_400 // 3600 * 3600
        with tempfile.TemporaryDirectory() as tmp:
            con = sqlite3.connect(Path(tmp) / "mapper.db")
            con.executescript(mapper_store.SCHEMA)
            con.execute("CREATE TABLE anom_run (run TEXT PRIMARY KEY, idx TEXT, st TEXT)")
            seen = {}                                        # (value) -> {bin: events}, one event under two tags once
            for run in ("seeds/a/raw/i__s", "seeds/b/raw/i__s"):
                con.execute("INSERT INTO anom_run VALUES (?, 'i', 's')", (run,))
                for e in range(12):
                    v, once = f"Srv-{e}.example.com", {}
                    for tag in r.choice((("",), ("0", "1"))):
                        con.execute("INSERT INTO ent (run, tag, typ, low, val, n) VALUES (?,?,'host',?,?,1)", (run, tag, v.lower(), v))
                        for b in {t + 60 * r.randrange(300) for _ in range(r.randrange(1, 15))}:
                            n = r.randrange(1, 30)
                            con.execute("INSERT INTO ent_bin VALUES (?,?,'host',?,?,?)", (run, tag, v.lower(), b, n))
                            once[b] = max(once.get(b, 0), n)
                    for b, n in once.items():
                        bins = seen.setdefault(v, {})
                        bins[b] = bins.get(b, 0) + n
            con.commit()
            con.close()
            wins = [(f"d{i}", "i", "s", a, a + r.choice((59, 600, 3599, 9000)))
                    for i, a in enumerate(t + r.randrange(18000) for _ in range(40))]
            asked, real = [], sqlite3.connect

            def connect(*a, **k):
                c = real(*a, **k)
                c.set_trace_callback(asked.append)
                return c
            from unittest import mock
            with mock.patch.object(window.sqlite3, "connect", side_effect=connect):
                got = window.contents(tmp, wins, {"srv-0.example.com"})
        self.assertEqual(sum("FROM ent_bin" in q for q in asked), 1)
        for key, _, _, t0, t1 in wins:
            want = {}
            for v, bins in seen.items():
                inn = sum(n for b, n in bins.items() if t0 <= b <= t1)
                if inn and v != "Srv-0.example.com":
                    out = {b: n for b, n in bins.items() if not t0 <= b <= t1}
                    want[v] = (inn, sum(out.values()), len({b // 3600 for b in out}), min(bins) >= t0)
            self.assertEqual({v["value"]: (v["inn"], v["out"], v["out_hours"], v["new"]) for v in got[key]["values"]}, want)


class UnreadLogonsTest(unittest.TestCase):
    def test_a_hop_whose_logons_cannot_be_read_is_never_told_as_happened_before(self):
        """An observation reached another way first is still asked for: "not finished" must not become "before"."""
        def model(resolver):
            obs = [{"obs_id": "ANC", "kind": "anchor", "t0": 0.0, "outcome": "effect", "subject_typ": "account", "subject_val": "a",
                    "target_typ": "account", "target_val": "a", "source": "w"}]
            for oid, t in (("A", 100.0), ("B", 200.0)):
                obs.append({"obs_id": oid, "kind": "execution", "t0": t, "t1": t, "outcome": "effect", "subject_typ": "account",
                            "subject_val": "a", "target_typ": "host", "target_val": "h.example.com", "source": "w"})
            obs.append(dict(obs[-1], obs_id="L", kind="logon", time_kind="recurring", t0=90.0, t1=150.0,
                            occurrences=[(90.0, 150.0, 5)]))
            links = [{"from_obs": u, "to_obs": v, "edge_kind": "enables", "scope_kind": "credential", "shared_entity": "account:a"}
                     for u, v in (("ANC", "A"), ("ANC", "L"), ("ANC", "B"), ("A", "L"))]
            return t_model.build_temporal_model("ANC", obs, links=links, witness_resolver=resolver)["inference"]["search_incomplete"]

        class Resolver:
            errors = []

            def __init__(self, complete):
                self.complete = complete

            def __call__(self, obs, o0, o1):
                return {"times": [120.0]} if self.complete else {"incomplete": True}
        self.assertTrue(model(Resolver(False)))
        self.assertFalse(model(Resolver(True)))


class SpreadTest(unittest.TestCase):
    def test_the_running_median_and_deviation_are_the_plain_ones(self):
        from voyager.analyzers.incident.behaviour.bins import _Spread
        r = random.Random(3)
        for _ in range(60):
            s, top = _Spread(), r.choice((2, 5, 1000))
            for _ in range(r.randrange(1, 40)):
                s.add(f"n{r.randrange(20)}", r.randrange(1, top + 1))
                med = statistics.median(s.of.values())
                self.assertEqual(s.median_mad(), (med, statistics.median(abs(v - med) for v in s.of.values())))


class EventRowsTest(unittest.TestCase):
    def test_rows_come_back_once_each_in_time_order_edited_and_masked(self):
        from voyager.analyzers.incident.workspace.event_rows import EventStore, as_json
        store = EventStore()
        rows = [[5, "h", "late", "", {}], [None, "h", "untimed", "", {}], [1, "h", "pw=Orchard77", "ran", {"command": "x Orchard77"}],
                [5, "h", "late", "", {}]]
        ev, other = store.add(iter(rows)), store.add([[2, "", "other", "", {}]])
        self.assertEqual([len(ev), [r[2] for r in ev], [r[2] for r in other]],
                         [3, ["pw=Orchard77", "late", "untimed"], ["other"]])
        for r in ev.editable():
            if r[4]:
                r[4]["command"] = "x ***"
        self.assertEqual(ev[0][4], {"command": "x ***"})
        out = json.dumps({"events": ev.masked(lambda s: s.replace("Orchard77", "[K1]"))}, default=as_json)
        self.assertNotIn("Orchard77", out)
        self.assertIn("pw=[K1]", out)
        self.assertIn("Orchard77", ev[0][2])          # masked for who asks, the row itself is kept
        from voyager import cred_seeds
        for walk in (cred_seeds.mask_data, cred_seeds.mask_data_in_place):
            self.assertNotIn("Orchard77", json.dumps(walk({"events": ev}, lambda s: s.replace("Orchard77", "[K1]")), default=as_json))
        for r in ev.editable():                       # a reader that stops at the row it changed
            r[3] = "changed"
            break
        self.assertEqual(ev[0][3], "changed")


class LeakCheckTest(unittest.TestCase):
    def test_looking_only_where_a_value_can_start_finds_the_same(self):
        from voyager.sources import anonymise as a
        r = random.Random(5)
        words = ["srv", "app", "jdoe", "ab", "x1", "corp", "10", "192", "example", "ñoño", "pass", "a_b", "0"]
        marks = [".", "-", "\\", "/", ":", " ", "=", "@", ",", "|", "`", "<int:3>", "<word>", '"', "{"]

        def text(n):
            return "".join(r.choice(words) + r.choice(marks) for _ in range(n))
        found = 0
        for _ in range(400):
            v = a.ValueSet()
            self.addCleanup(v.close)
            v.update([text(r.randrange(1, 4)).strip() for _ in range(6)] + [r.choice(words)])
            names, body = a._checked_names({text(2).strip() for _ in range(3)}), text(r.randrange(1, 25))
            got = a._found(body, v, names)
            self.assertEqual(got, a._found(body, v, set(names)), body)
            found += bool(got)
        self.assertGreater(found, 50)

    def test_a_long_line_does_not_look_up_every_run_of_its_words(self):
        from unittest import mock
        from voyager.sources import anonymise as a
        v = a.ValueSet()
        self.addCleanup(v.close)
        v.update(f"jdoe{i:04d}" for i in range(500))
        line = "/".join(f"p{i}" for i in range(4000)) + "/jdoe0042"
        asked = []
        real = a.ValueSet.hits
        with mock.patch.object(a.ValueSet, "hits", autospec=True,
                               side_effect=lambda v, items: real(v, [asked.append(x) or x for x in items])):
            self.assertEqual(a._found(line, v, a._checked_names(())), ["value"])
        self.assertLess(len(asked), 4000)


class ReadOnceTest(unittest.TestCase):
    def test_matched_events_are_read_in_batches_in_the_order_they_are_used(self):
        """Interleaved in the file, walked by time: a connection for each event is what made a big case take hours."""
        import sqlite3
        import tempfile
        from unittest import mock
        from voyager.analyzers.anomalies import detect
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "mapper.db"
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE anom_hit (id INTEGER PRIMARY KEY, raw TEXT)")
            con.executemany("INSERT INTO anom_hit VALUES (?,?)", ((i, f"event {i}") for i in range(3000)))
            con.commit()
            con.close()
            order = list(range(3000))
            random.Random(1).shuffle(order)
            rd = detect._RawHitReader(db)
            rd.follow(order)
            with mock.patch.object(detect.sqlite3, "connect", wraps=sqlite3.connect) as opened:
                self.assertEqual([rd.get(i) for i in order], [f"event {i}" for i in order])
            self.assertLessEqual(opened.call_count, 3000 // 128 + 1)

    def test_the_cross_check_counts_an_event_naming_both_addresses_once(self):
        from voyager.analyzers.anomalies import detect
        hits = [{"t": t, "raw": raw, "host": ""} for t, raw in (
            (100, "alert"), (110, "198.51.100.1 to 203.0.113.5 id=1' or 1=1"), (120, "198.51.100.1 again"),
            (130, "198.51.100.10 is another address"), (9000, "198.51.100.1 far later"))]
        ids = {"cat": "ids", "rule": "ids.alert", "idx": "i", "st": "s", "addresses": ["198.51.100.1", "203.0.113.5"],
               "hits": [0], "title": "IDS alert"}
        web = {"cat": "web", "rule": "web.sqli", "idx": "w", "st": "x", "title": "SQL injection", "hits": [1, 2, 3, 4]}
        detect._cross_check(Path("/nowhere"), [ids, web], hits)
        self.assertEqual([(d["rule"], d["title"], d["count"]) for d in ids["detections"]], [("web.sqli", "SQL injection", 2)])


class KindsOfEventsTest(unittest.TestCase):
    """A record that carries a new random value each time is one kind of event, not one kind per event: a report of
    445,000 such events listed each of them in full, 356 MB of text."""

    def record(self, i, user="alice", eid=4769):
        import base64
        import hashlib
        blob = base64.b64encode(hashlib.sha256(f"{i}".encode()).digest()).decode()
        return (f"Name=Example-Auditing Guid={{54849625-5478-4994-a5ba-3e3b0328c30d}} EventID={eid} Level=0 "
                f"Computer=dc-01.example.com TargetUserName='{user}@EXAMPLE.COM' ServiceName='svc-app{i % 3}$' "
                f"IpAddress=::ffff:192.0.2.{i % 200} ReplyHash='{blob}'")

    def test_the_template_masks_an_opaque_value_and_keeps_words(self):
        from voyager import kinds
        self.assertEqual(len({kinds.template(self.record(i * 3), ["alice"]) for i in range(40)}), 1)
        for text in ("GET /App/Version/Items/Detail/OrderHistory", "AES256-CTS-HMAC-SHA1-96 on T1-APP-SERVER02",
                     "java.lang.IllegalStateException: connectionPoolExhausted", "svc-backup-weekly-full-2026"):
            self.assertNotIn("<id>", kinds.template(text, []), text)

    def test_a_success_and_a_failure_of_one_event_id_are_two_kinds(self):
        from voyager import kinds
        def rec(word, user="alice", extra=""):
            return kinds.same(kinds.template(f"EventID=4776 Keywords='Audit {word}' TargetUserName='{user}' {extra}", ["alice"]))
        self.assertNotEqual(rec("Success"), rec("Failure"))
        self.assertEqual(rec("Success", extra="Port=1"), rec("Success", extra="Port=2 Note=x"))

    def test_events_of_one_id_that_did_different_things_are_different_kinds(self):
        from voyager import kinds

        def same(text):
            return kinds.same(kinds.template(text, ["alice"]))
        run = "EventID=4688 SubjectUserName='alice' NewProcessName='C:\\Windows\\System32\\{}' CommandLine='{}'"
        logon = "<EventID>4624</EventID><Data Name='TargetUserName'>alice</Data><Data Name='LogonType'>{}</Data>"
        check = "<EventID>4776</EventID><Data Name='TargetUserName'>alice</Data><Data Name='Status'>{}</Data>"
        for a, b in ((run.format("notepad.exe", "notepad.exe a.txt"), run.format("cmd.exe", "cmd.exe /c x")),
                     (logon.format(3), logon.format(10)), (check.format("0x0"), check.format("0xc000006a")),
                     ("event_id=1 action=read user=alice", "event_id=1 action=delete user=alice"),
                     (run.format("powershell.exe", "powershell.exe -File job.ps1"),
                      run.format("powershell.exe", "powershell.exe -w hidden -enc SQBFAFgAIAAoAG4AZQB3AC0AbwBiAGoAZQBjAHQAKQA=")),
                     ("<EventID>1</EventID><Data Name='CommandLine'>tar -c a</Data><Data Name='User'>alice</Data>",
                      "<EventID>1</EventID><Data Name='CommandLine'>tar -x a</Data><Data Name='User'>alice</Data>")):
            self.assertNotEqual(same(a), same(b), a)
        self.assertEqual(same(run.format("sync.exe", "sync.exe -n 12 -t 0f3a9c51d2e4")), same(run.format("sync.exe", "sync.exe -n 7 -t 77aa01b2c3d4")))
        self.assertEqual(same("event_id=1 action=read path=/srv/blocked/a user=alice"),
                         same("event_id=1 action=read path=/srv/open/a user=alice"))

    def test_what_is_new_at_every_run_makes_no_new_kind(self):
        from voyager import kinds
        r = random.Random(2)
        some = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"

        def word(n, chars=some):
            return "".join(r.choice(chars) for _ in range(n))
        makes = {
            "sites": lambda: f"id event_id=5 user=alice site={word(9, some[24:48])}.com status=200",
            "script urls": lambda: f"event_id=5 user=alice url=https://example.org/a/{word(9)}.js status=200",
            "temporary file": lambda: "EventID=4688 SubjectUserName='alice' NewProcessName='C:\\Tools\\sync.exe' "
                                      f"CommandLine='sync.exe D:\\Work\\Temp\\tmp{word(4, '0123456789ABCDEF')}.tmp'",
            "policy test": lambda: "EventID=4688 SubjectUserName='alice' NewProcessName='C:\\Windows\\Temp\\"
                                   f"{word(8)}.{word(3)}.ps1' CommandLine='powershell.exe'",
            "one-off argument": lambda: f"EventID=4688 SubjectUserName='alice' CommandLine='sync.exe --run {word(12)}'"}
        for what, make in makes.items():
            self.assertLess(len({kinds.same(kinds.template(make(), ["alice"])) for _ in range(200)}), 60, what)
        for a, b in (("python3.exe", "mimic2.exe"), ("sha256sum.exe", "md5sum.exe"), ("updater.exe", "dumper.exe"),
                     ("setup64.exe", "procdump64a.exe")):
            for folder in ("C:\\x", "C:\\Windows\\Temp"):
                self.assertNotEqual(*(kinds.same(kinds.template(
                    f"EventID=4688 User='alice' NewProcessName='{folder}\\{p}' CommandLine='{folder}\\{p}'", ["alice"])) for p in (a, b)))

    def test_a_kind_is_read_in_a_moment_however_long_its_line(self):
        import time
        from voyager import kinds
        for text in ("ab.cd:" * 30000, "a=b&" * 30000, "Ab1" * 60000, "a:" * 60000 + "<key>", "status=" * 20000, "x-" * 60000 + ".exe",
                     "/tmp/" + "a<n>" * 30000, "http://" * 20000, "ab.py" * 30000, "CommandLine='" * 10000, "CommandLine=" + "a " * 60000):
            t0 = time.perf_counter()
            kinds.same("EventID=1 " + text)
            self.assertLess(time.perf_counter() - t0, 1.0, text[:12])

    def test_a_rule_whose_titles_name_what_it_found_is_told_once(self):
        from voyager.analyzers.incident import relevance
        def step(rule, title, module=None):
            return {"f": {"rule": rule, "title": title, **({"module": module} if module else {})}}
        many = [step("firewall.blocked_burst", f"Blocked traffic from 192.0.2.{i} (1{i}x)", "firewall") for i in range(40)]
        self.assertEqual(relevance.titles([*many, step("web.sqli", "SQL injection"), step("web.sqli", "SQL injection")]),
                         ["firewall: blocked burst (40 detections)", "SQL injection"])
        self.assertEqual(relevance.titles(many[:1]), ["Blocked traffic from 192.0.2.0 (10x)"])

    def test_stored_kinds_of_one_event_are_told_once(self):
        """Kinds stored before the mask are read as what they are: nothing has to be pulled again."""
        import tempfile
        from relevance_case import T0, _ingest_raw, _ingest_stage1, _run_pipeline
        from unittest import mock
        from voyager import kinds
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "case" / "entities"
            ed.mkdir(parents=True)
            (ed.parent / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}), encoding="utf-8")
            case = {"seeds": [{"slug": "00_x", "value": "alice"}]}
            (ed / "case.json").write_text(json.dumps(case), encoding="utf-8")
            day = 86400
            rows = [{"_time": str(T0 + 3 * day + 20 * i), "index": "sec", "sourcetype": "corp:win", "host": "dc-01.example.com",
                     "_raw": self.record(i, eid=4769 if i % 10 else 4768)} for i in range(300)]
            base = [{"_time": str(T0 + 3600 * i), "index": "web", "sourcetype": "corp:web", "host": "web-01",
                     "_raw": f"user=alice action=view page={i}"} for i in range(96)]
            with mock.patch.object(kinds, "_opaque", lambda s: s):          # as an earlier version kept them
                _ingest_raw(ed, "seeds/00_x/raw/sec__win", "sec", "corp:win", rows, case, T0, T0 + 5 * day)
                _ingest_raw(ed, "seeds/00_x/raw/web__web", "web", "corp:web", base, case, T0, T0 + 5 * day)
            _ingest_stage1(ed, "00_x", rows + base, T0, T0 + 5 * day)
            res, _, _, ep, snap, md = _run_pipeline(ed)
        change = next(e for e in ep["all"] if e["kind"] == "change" and "corp:win" in e["source"])
        self.assertEqual(sorted(k["n"] for k in change["kinds"]), [30, 270])
        self.assertEqual(sorted(k["forms"] for k in change["kinds"]), [30, 270])
        self.assertLess(len(md), 60_000)
        self.assertIn("270 events", md)
        self.assertNotIn("a sequence not seen before", md)


if __name__ == "__main__":
    unittest.main()


def test_an_event_seen_several_times_is_landed_on_at_its_next_known_time():
    from voyager.analyzers.incident.temporal import traversal as tr
    obs = [{"obs_id": "a", "time_kind": "recurring", "t0": 100.0, "t1": 9000.0,
            "occurrences": [(100.0, 100.0, 1), (500.0, 900.0, 5), (9000.0, 9000.0, 1)]},
           {"obs_id": "b", "time_kind": "unknown"}]
    ctx = {"obs_by_id": {o["obs_id"]: o for o in obs}}
    assert [tr.next_time(ctx, "a", t) for t in (0.0, 101.0, 600.0, 901.0, 9001.0)] == [
        100.0, 500.0, 600.0, 9000.0, float("inf")]          # inside a counted span only the store knows the times
    assert tr.next_time(ctx, "b", 7.0) == 7.0
    assert not tr.gone(ctx, "a", 9001.0) and tr.gone(ctx, "a", 1e6) and not tr.gone(ctx, "b", 1e6)
