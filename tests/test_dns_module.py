"""Module 2, DNS & Network Flows (docs/modules/dns.md): the built-in typed module reads the resolver and flow records
the pull already reads (the network family), keeps the answers and flows its join reads (proof by the pull's own
record, no raw copy) and reaches the real report through collect.prepare and Incident.analyze. Records are invented,
shaped as the pinned upstream samples (ECS dns.answers, Zeek dns/conn JSON, a firewall key=value line)."""
import base64
import json
import re
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from voyager import analyzers, common, mapper_store
from voyager.analyzers import base as abase

T0 = common.to_epoch("2026-03-05T07:01:00Z")
C, C2 = "192.0.2.17", "192.0.2.18"
RES = "192.0.2.53"
ADDR = "198.51.100.27"
CHAIN = (("files.example.com", "CNAME", "edge.example.net", 45), ("edge.example.net", "A", ADDR, 30))
FORMS = ("plain", "base64", "url")


def _dump(d, indent=None):
    return json.dumps(d, indent=indent, ensure_ascii=False) if indent else json.dumps(d, ensure_ascii=False,
                                                                                       separators=(",", ":"))


def dns(dt, name="files.example.com", answers=CHAIN, client=C, rcode="NOERROR", qtype="A", indent=None):
    """An ECS-shaped resolver record (elastic/integrations zeek dns pipeline output: dns.question, dns.response_code,
    grouped dns.answers with name, type, data and ttl); a ttl of None is left out."""
    d = {"source": {"ip": client}, "destination": {"ip": RES, "port": 53}, "network": {"transport": "udp"},
         "dns": {"question": {"name": name, "type": qtype}}}
    if rcode is not None:
        d["dns"]["response_code"] = rcode
    if answers:
        d["dns"]["answers"] = [{"name": o, "type": t, "data": v, **({} if ttl is None else {"ttl": ttl})}
                               for o, t, v, ttl in answers]
    return dt, _dump(d, indent)


def zdns(dt, query, answers, ttls, client=C, rtt=0.125, rcode="NOERROR", native=None):
    """A Zeek dns.log JSON record (scripts/base/protocols/dns/main.zeek: query, qtype_name, rcode_name, answers and
    TTLs vectors, rtt); ts is the query's time, the answer's is ts + rtt. `native`: its own ts, apart from the
    envelope's time (dt)."""
    d = {"ts": T0 + (dt if native is None else native), "uid": "DNS-example-1", "id.orig_h": client, "id.orig_p": 51018, "id.resp_h": RES,
         "id.resp_p": 53, "proto": "udp", "query": query, "qtype_name": "AAAA", "rcode_name": rcode,
         "answers": list(answers), "TTLs": list(ttls)}
    if rtt is not None:
        d["rtt"] = rtt
    return dt, _dump(d)


def deny(dt, dst=ADDR, client=C):
    """A firewall policy line (the cef/firewall extension shape adapted to key=value)."""
    return dt, f"src={client} dst={dst} spt=51020 dpt=443 proto=tcp act=deny bytes=0"


def flow(dt, dst=ADDR, out=192, inn=731, action="allow", client=C, indent=None):
    """An ECS flow record (source.bytes/destination.bytes are wire counters, event.action the policy)."""
    src, dest = {"ip": client, "port": 51021}, {"ip": dst, "port": 443}
    if out is not None:
        src["bytes"] = out
    if inn is not None:
        dest["bytes"] = inn
    d = {"source": src, "destination": dest, "network": {"transport": "tcp"}}
    if action is not None:
        d["event"] = {"action": action}
    return dt, _dump(d, indent)


def conn(dt, dst=ADDR, state="SF", out=192, inn=731, client=C, native=None, payload=None):
    """A Zeek conn.log JSON record (conn/main.zeek: conn_state, history, orig_ip_bytes/resp_ip_bytes on the wire,
    orig_bytes/resp_bytes the payload); a volume of None is left out. `native`: its own ts (first packet), apart
    from the envelope's time (dt)."""
    d = {"ts": T0 + (dt if native is None else native), "uid": "FLOW-example-1", "id.orig_h": client,
         "id.orig_p": 51022, "id.resp_h": dst, "id.resp_p": 443, "proto": "tcp", "service": "tls", "conn_state": state,
         "history": "ShADadFf", "orig_pkts": 4, "resp_pkts": 3}
    for k, v in (("orig_ip_bytes", out), ("resp_ip_bytes", inn)) + tuple(zip(("orig_bytes", "resp_bytes"),
                                                                              payload or (None, None))):
        if v is not None:
            d[k] = v
    return dt, _dump(d)


def wire(raw, form):
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode()).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(r, form="plain", st=None, host="sensor.example.net"):
    dt, raw = r
    st = st or ("corp:dns" if ('"dns"' in raw or "qtype_name" in raw) else "corp:fw")
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": "main", "_raw": wire(raw, form)}


STORY = [dns(0), deny(2), flow(3), conn(4)]


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.dns = analyzers.installed()["dns"]

    def pull(self, events):
        d = self.ed / "seeds" / "01_k" / "raw" / "a"
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": "corp:fw"})
        w = {"n": 1, "earliest": int(min(e["_time"] for e in events) - 60),
             "latest": int(max(e["_time"] for e in events) + 60)}
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()

    def report(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return (out / "incident_report.md").read_text(encoding="utf-8")

    def md_of(self, records, form="plain"):
        return self.md_events([ev(r, form) for r in records])

    def md_events(self, events):
        self.setUp()
        self.pull(events)
        return self.report()

    def each_form(self, records, check):
        for form in FORMS:
            with self.subTest(form=form):
                check(self.md_of(records, form))

    @staticmethod
    def cov_line(md):
        return next(x for x in md.splitlines() if x.startswith("- **Coverage: dns**"))

    @staticmethod
    def dns_lines(md):
        """The module's finding blocks: from its heading to the next heading."""
        out, keep = [], False
        for x in md.splitlines():
            if x.startswith("#"):
                keep = x.startswith("### E") and x.endswith(" in main · corp:dns")
            if keep:
                out.append(x)
        return "\n".join(out)

    def q(self, sql, *args):
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()


class StoryTest(_Case):
    def test_a_resolved_name_then_reached_with_bytes_each_way_and_a_denial(self):
        def check(md):
            self.assertRegex(md, r"\n### E\d+: 192\.0\.2\.17 reached files\.example\.com after resolving it in main "
                                 r"· corp:dns\n")
            self.assertIn("files.example.com → 198.51.100.27 (via edge.example.net, TTL 30 s): reached 2 times: sent "
                          "384 wire bytes, received 1,462 wire bytes; denied by policy 1 time", md)
            self.assertIn("\n- why it stood out: a client's flow to an address its own DNS answer gave, strictly after "
                          "the answer and within its TTL\n", md)
            self.assertRegex(md, r"\n- when: [^\n]*; 4 events; medium severity\n")
            self.assertIn("- **Coverage: dns**: complete (eligible 4, scanned 4, skipped 0, failed 0).", md)
            self.assertNotIn("connect", self.dns_lines(md).lower())    # an answer, an allow or a SYN: never that
        self.each_form(STORY, check)

    def test_the_outcome_words_follow_the_flow_evidence_not_the_answer(self):
        cases = (([dns(0)], None, None),                                    # an answer alone tells nothing more
                 ([dns(0), conn(4, state="S0", inn=0)], "192.0.2.17 tried to reach files.example.com after resolving it",
                  "attempted 1 time with no reply"),
                 ([dns(0), conn(4, state="REJ", inn=0)], "192.0.2.17 tried to reach files.example.com after resolving "
                  "it", "refused by the destination 1 time"),
                 ([dns(0), flow(4, out=None, inn=None)], "192.0.2.17 had a policy allow to files.example.com after "
                  "resolving it, no reply seen", "allowed by policy 1 time, no reply seen"),
                 ([dns(0), deny(4)], "192.0.2.17 was denied going to files.example.com after resolving it",
                  "denied by policy 1 time"))
        for records, title, words in cases:
            with self.subTest(title=title):
                md = self.md_of(records)
                if title is None:
                    self.assertEqual(self.dns_lines(md), "")
                    self.assertIn("- **Coverage: dns**: verified_zero (eligible 1, scanned 1,", md)
                    continue
                self.assertIn(f": {title} in main · corp:dns\n", md)
                self.assertIn(words, md)


class AmbiguityTest(_Case):
    NO_CLAIM = "Flows from 192.0.2.17 to answered addresses not tied to one name"

    def no_claim(self, records, alternative):
        def check(md):
            got = self.dns_lines(md)
            self.assertNotIn("after resolving it", got)
            self.assertIn(f": {self.NO_CLAIM} in main · corp:dns\n", got)
            self.assertIn(alternative, got)
        self.each_form(records, check)

    def test_an_expired_answer_supports_no_claim(self):
        self.no_claim([dns(0), conn(40)], "198.51.100.27: the answer for files.example.com had expired (TTL 30 s)")
        self.no_claim([dns(0, answers=(("files.example.com", "A", ADDR, 0),)), conn(4)],
                      "198.51.100.27: the answer for files.example.com had expired (TTL 0 s)")

    def test_an_answer_to_another_client_supports_no_claim(self):
        self.no_claim([dns(0, client=C2), conn(4)], "198.51.100.27: answered for files.example.com to 192.0.2.18, "
                                                     "not to this client")

    def test_competing_names_for_one_address_support_no_claim(self):
        other = dns(1, name="cdn.example.org", answers=(("cdn.example.org", "A", ADDR, 60),))
        for rows in ([dns(0), other, conn(4)], [other, conn(4), dns(0)]):
            self.no_claim(rows, "198.51.100.27: answered for cdn.example.org and files.example.com within their TTL")

    def test_an_answer_at_the_same_instant_is_not_before_the_flow(self):
        for rows in ([dns(0), conn(0)], [conn(0), dns(0)]):
            self.no_claim(rows, "198.51.100.27: answered for files.example.com at the same instant, not before")

    def test_a_dns_error_or_an_answerless_reply_gives_no_address(self):
        for rows in ([dns(0, answers=(), rcode="NXDOMAIN"), conn(4)], [dns(0, answers=()), conn(4)]):
            md = self.md_of(rows)
            self.assertEqual(self.dns_lines(md), "")
            self.assertIn("- **Coverage: dns**: verified_zero (eligible 2, scanned 2,", md)

    def test_an_unknown_ttl_takes_a_short_window_and_says_so(self):
        loose = (("files.example.com", "A", ADDR, None),)
        md = self.md_of([dns(0, answers=loose), conn(4)])
        self.assertIn("files.example.com → 198.51.100.27 (TTL not logged, 60 s assumed): reached 1 time", md)
        md = self.md_of([dns(0, answers=loose), conn(70)])
        self.assertIn(f": {self.NO_CLAIM} in main · corp:dns\n", md)


class CoverageTest(_Case):
    PROSE = ["2026-03-05 07:01:00 INFO [main] dns lookup cache warmed",
             "2026-03-05 07:01:01 WARN [pool] connection reset by peer, retrying",
             "2026-03-05 07:01:02 INFO [main] resolved the connection pool size from dns settings"]

    def test_prose_that_mentions_dns_or_connections_is_not_eligible(self):
        for raw in self.PROSE:
            for form in FORMS:
                self.assertFalse(self.dns.may_keep(wire(raw, form)), (raw, form))
        self.setUp()
        self.pull([{"_time": T0 + i, "host": "app.example.net", "sourcetype": "corp:app", "index": "main",
                    "_raw": raw} for i, raw in enumerate(self.PROSE)])
        self.assertRegex(self.cov_line(self.report()), r"\(eligible 0, scanned 0,")

    def test_a_record_of_its_own_shape_it_cannot_tell_is_incomplete(self):
        query_only = (0, f"src={C} dst={RES} sport=51017 dport=53 proto=udp domain=files.example.com qt=A")
        zeek_tsv = (0, "1772694063.125\tDNS-example-7\t192.0.2.17\t51018\t192.0.2.53\t53\tudp\t4107\t0.125\t"
                       "files.example.com\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t198.51.100.27\t30\tF\t0\tQUERY")
        zeek_no_rtt = zdns(0, "files.example.com", [ADDR], [30], rtt=None)
        bad_ip = (0, f"src={C} dst=198.51.100.027 spt=51020 dpt=443 proto=tcp act=deny")
        for name, r, reason in (("a query with no reply", query_only, "without the client, time, answer or address"),
                                ("an answer with no reply time", zeek_no_rtt, "without the client, time, answer or "
                                                                              "address"),
                                ("a TSV no family reads", zeek_tsv, "in a format no family reads"),
                                ("a flow without a valid address", bad_ip, "")):
            def check(md, reason=reason):
                line = self.cov_line(md)
                self.assertIn(": incomplete (eligible 1,", line)
                self.assertIn(reason, line)
                self.assertNotIn("verified_zero", line)
            with self.subTest(name):
                self.each_form([r], check)

    def test_wanted_records_are_always_kept_whatever_the_layout(self):
        records = []
        for indent in (None, 2):
            records += [dns(0, indent=indent), flow(3, indent=indent), deny(2), conn(4),
                        zdns(0, "bücher.example.com", ["2001:db8::23"], [33])]
            d = json.loads(dns(0)[1])                                  # the answers before the question
            records.append((0, json.dumps({"dns": {k: d["dns"][k] for k in ("answers", "response_code", "question")},
                                           "source": d["source"], "destination": d["destination"]}, indent=indent)))
        for r in records:
            for form in FORMS:
                e = ev(r, form)
                got = abase.reading_status(e)[0]
                self.assertTrue(self.dns.wants(got), (form, r[1][:80]))
                self.assertTrue(self.dns.may_keep(e["_raw"]), (form, r[1][:80]))

    def test_nothing_raw_is_copied_and_the_proof_is_the_pulls_own_record(self):
        self.pull([ev(r) for r in STORY])
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(0,)])
        bodies = " ".join(b for (b,) in self.q("SELECT body FROM an_obs WHERE analyzer = 'dns'"))
        self.assertNotIn("sensor.example.net", bodies)
        self.assertNotIn("ShADadFf", bodies)


class NormalisationTest(_Case):
    def test_names_compare_by_idna_case_and_root_dot_keeping_their_spelling(self):
        rows = [zdns(0, "Bücher.Example.com.", ["2001:db8::23"], [33]),
                dns(1, name="xn--bcher-kva.example.com", qtype="AAAA",
                    answers=(("xn--bcher-kva.example.com", "AAAA", "2001:0db8:0000::0023", 40),)),
                conn(4, dst="2001:db8:0:0::23")]

        def check(md):
            got = self.dns_lines(md)
            self.assertIn(": 192.0.2.17 reached Bücher.Example.com after resolving it in main · corp:dns\n", got)
            self.assertIn("Bücher.Example.com → 2001:db8::23 (TTL 33-40 s): reached 1 time", got)
            self.assertNotIn("not tied", got)
        self.each_form(rows, check)

    def test_an_answer_that_is_not_an_address_takes_no_part(self):
        md = self.md_of([dns(0, answers=(("files.example.com", "A", "not-an-ip", 30),)), conn(4)])
        self.assertEqual(self.dns_lines(md), "")
        md = self.md_of([dns(0, answers=(("files.example.com", "A", "not-an-ip", 30),))])     # #61: malformed, not
        self.assertIn(": incomplete (eligible 1,", self.cov_line(md))                         # a NODATA zero

    def test_row_order_and_copies_decide_nothing(self):
        once = self.md_of(STORY)
        self.assertEqual(self.md_of(STORY[::-1]), once)
        self.setUp()
        self.pull([ev(r, form) for r in STORY for form in FORMS])    # plain and decoded copies are one record each
        self.assertEqual(re.sub(r"\d+ events", "N events", self.dns_lines(self.report())),
                         re.sub(r"\d+ events", "N events", self.dns_lines(once)))
        self.assertIn("; 4 events; medium severity", self.dns_lines(self.report()))

    def test_two_distinct_flows_at_one_instant_both_count(self):
        md = self.md_of([dns(0), conn(4), flow(4)])
        self.assertIn("reached 2 times: sent 384 wire bytes, received 1,462 wire bytes", md)


class AuditRoundOneTest(_Case):
    """The audit of 578c600 (#57-#63): each break reproduced in the real Markdown, plain, Base64 and URL-quoted."""
    NO_CLAIM = AmbiguityTest.NO_CLAIM
    OTHER = "198.51.100.28"

    def test_57_a_title_counts_only_the_names_with_its_outcome(self):
        rows = [dns(0), dns(1, name="other.example.org", answers=(("other.example.org", "A", self.OTHER, 60),)),
                conn(4), deny(5, dst=self.OTHER)]

        def check(md):
            got = self.dns_lines(md)
            self.assertIn(": 192.0.2.17 reached files.example.com and was denied going to other.example.org after "
                          "resolving them in main · corp:dns\n", got)
            self.assertNotIn("resolved names", got)
        self.each_form(rows, check)

    def test_58_the_least_known_ttl_bounds_the_chain(self):
        for ttl in (2, 0):
            chain = (("files.example.com", "CNAME", "edge.example.net", ttl), ("edge.example.net", "A", ADDR, None))

            def check(md, ttl=ttl):
                got = self.dns_lines(md)
                self.assertNotIn("after resolving it", got)
                self.assertIn(f"198.51.100.27: the answer for files.example.com had expired (TTL {ttl} s, TTL not "
                              "logged for part of the chain, 60 s assumed)", got)
            with self.subTest(ttl=ttl):
                self.each_form([dns(0, answers=chain), conn(4)], check)

    def test_58_a_cycle_or_a_contradictory_owner_maps_nothing(self):
        cycle = (("files.example.com", "CNAME", "edge.example.net", 30),
                 ("edge.example.net", "CNAME", "files.example.com", 30), ("files.example.com", "A", ADDR, 30))
        back = (("files.example.com", "CNAME", "edge.example.net", 30), ("edge.example.net", "A", ADDR, 30),
                ("edge.example.net", "CNAME", "files.example.com", 30))
        for chain in (cycle, back):
            def check(md):
                self.assertEqual(self.dns_lines(md), "")
                self.assertIn(": incomplete (eligible 2,", self.cov_line(md))
            with self.subTest(chain=chain):
                self.each_form([dns(0, answers=chain), conn(4)], check)

    def test_59_zeek_records_are_timed_by_their_own_ts(self):
        # the answer's own time is 2 minutes after the envelope's, the flow's own 2 minutes before: the flow came first
        def check_none(md):
            self.assertEqual(self.dns_lines(md), "")
        self.each_form([zdns(0, "files.example.com", [ADDR], [300], native=120), conn(4, native=-120)], check_none)

        # the envelope says the flow came first; the records' own times say the answer did
        def check(md):
            got = self.dns_lines(md)
            self.assertIn(": 192.0.2.17 reached files.example.com after resolving it in main · corp:dns\n", got)
            self.assertIn("\n- when: 2026-03-05 07:01:00 UTC to 2026-03-05 07:01:04 UTC;", got)
        self.each_form([zdns(10, "files.example.com", [ADDR], [30], native=0), conn(5, native=4)], check)

    def test_60_listed_alternatives_are_the_ones_the_criteria_select(self):
        old = dns(-5000, name="old.example.org", answers=(("old.example.org", "A", ADDR, 30),))

        def check(md):
            got = self.dns_lines(md)
            self.assertIn("198.51.100.27: the answer for files.example.com had expired (TTL 30 s)", got)
            self.assertNotIn("old.example.org", got)
        self.each_form([old, dns(0), conn(40)], check)

    def test_61_a_name_with_an_invalid_escape_supports_nothing(self):
        bad = "bad%ZZ.example.net"

        def check(md):
            self.assertEqual(self.dns_lines(md), "")
            self.assertIn(": incomplete (eligible 2,", self.cov_line(md))
        self.each_form([dns(0, name=bad, answers=((bad, "A", ADDR, 30),)), conn(4)], check)

    def test_61_a_url_view_exists_only_when_the_whole_decode_is_valid(self):
        from voyager.families import base as fbase
        good = quote('{"a":"b"}', safe="")
        self.assertEqual(list(fbase.shared_views(good)), ['{"a":"b"}'])
        for broken in (good[:-3] + "%ZZ" + good[-3:], good[:-3] + "%C3%28" + good[-3:], "a%3Db%C3%28"):
            self.assertEqual(list(fbase.shared_views(broken)), [], broken)

    def test_61_unrelated_json_with_generic_keys_is_not_eligible(self):
        rows = ['{"transaction":"t-1","resource":"/orders/7","question":"where is my order","status":"open"}',
                '{"src_ip":"192.0.2.17","action":"login","transaction":"t-2","resource":"/portal"}']
        for form in FORMS:
            with self.subTest(form=form):
                md = self.md_events([{"_time": T0 + i, "host": "app.example.net", "sourcetype": "corp:app",
                                      "index": "main", "_raw": wire(raw, form)} for i, raw in enumerate(rows)])
                self.assertRegex(self.cov_line(md), r"\(eligible 0, scanned 0,")

    def test_62_copies_of_one_event_merge_two_events_never_do(self):
        def reached(events, n):
            self.assertIn(f"198.51.100.27 (via edge.example.net, TTL 30 s): reached {n} time", self.md_events(events))
        for form in FORMS:
            with self.subTest(form=form):
                reached([ev(dns(0), form), ev(conn(4), form), ev(conn(4), form)], "2")      # two identical rows
                reached([ev(dns(0), form), ev(conn(4), form, host="a.example.net"),
                         ev(conn(4), form, host="b.example.net")], "2")                     # two sensors
                if form != "plain":                                                         # one, plain and decoded
                    reached([ev(dns(0), form), ev(conn(4)), ev(conn(4), form)], "1")

    def test_62_the_step_proves_both_records_by_their_sources(self):
        def check(md):
            self.assertIn("proof: DNS answer records: 1 in main · corp:dns at 2026-03-05 07:01:00 UTC; flow records: "
                          "3 in main · corp:fw from 2026-03-05 07:01:02 UTC to 2026-03-05 07:01:04 UTC", md)
        self.each_form(STORY, check)

    def test_62_a_module_steps_proof_reaches_the_evidence_rows_by_record_ref(self):
        from voyager.analyzers.incident import collect
        ref = "ab" * 12
        proof = [{"what": "flow records", "source": "main · corp:fw", "t0": T0, "t1": T0,
                  "records": [{"eid": "cd" * 12, "ref": ref}]}]
        f = {"rule": "dns.resolved_flow", "title": "t", "severity": "low", "t0": T0, "proof": proof}
        s = collect.module_step(self.dns, f, {ref: 7})
        self.assertEqual(s["hits"], [7])
        self.assertEqual([(g["source"], g["records"], g["hits"]) for g in s["related"]],
                         [("main · corp:fw", proof[0]["records"], [7])])
        for bad in ([{"what": "x"}], [{"what": "x", "source": "s", "t0": T0, "t1": T0, "records": [{"eid": 1}]}]):
            with self.assertRaises(ValueError):
                collect.module_step(self.dns, dict(f, proof=bad), {})

    def test_63_volumes_keep_their_basis_and_say_what_is_missing(self):
        rows = [dns(0), conn(4), conn(5, out=None, inn=None, payload=(100, 500)), conn(6, out=None, inn=None)]

        def check(md):
            self.assertIn("reached 3 times: sent 192 wire bytes (1 of 3 flows) and 100 payload bytes (1 of 3 flows), "
                          "received 731 wire bytes (1 of 3 flows) and 500 payload bytes (1 of 3 flows), volume not "
                          "logged (1 of 3 flows)", md)
        self.each_form(rows, check)



class AuditRoundTwoTest(_Case):
    PART = "TTL not logged for part of the chain, 60 s assumed"

    def test_58_a_link_with_no_ttl_bounds_the_chain_at_60_s_and_says_so(self):
        chain = (("files.example.com", "CNAME", "edge.example.net", 600), ("edge.example.net", "A", ADDR, None))

        def late(md):
            got = self.dns_lines(md)
            self.assertNotIn("after resolving it", got)
            self.assertIn(f"198.51.100.27: the answer for files.example.com had expired (TTL 60 s, {self.PART})", got)
        self.each_form([dns(0, answers=chain), conn(70)], late)

        def early(md):
            self.assertIn(f"files.example.com → 198.51.100.27 (via edge.example.net, TTL 60 s, {self.PART}): reached "
                          "1 time", self.dns_lines(md))
        self.each_form([dns(0, answers=chain), conn(50)], early)

    def test_58_a_zeek_vector_whose_ttls_do_not_match_its_values_maps_nothing(self):
        def check(md):
            self.assertEqual(self.dns_lines(md), "")
            self.assertIn(": incomplete (eligible 2,", self.cov_line(md))
        self.each_form([zdns(0, "files.example.com", ["edge.example.net", ADDR], [0]), conn(4)], check)

    def test_61_any_malformed_answer_element_makes_the_record_incomplete(self):
        bad = "bad%ZZ.example.net"
        for answers in ((("files.example.com", "CNAME", "edge.example.net", 45), (None, "A", ADDR, 30)),
                        (("files.example.com", "CNAME", bad, 45), (bad, "A", ADDR, 30))):
            def check(md):
                self.assertEqual(self.dns_lines(md), "")
                self.assertIn(": incomplete (eligible 2,", self.cov_line(md))
            with self.subTest(answers=answers):
                self.each_form([dns(0, answers=answers), conn(4)], check)

    def test_62_two_answer_records_at_one_time_are_two_occurrences(self):
        def check(md):
            self.assertIn("proof: DNS answer records: 2 in main · corp:dns at 2026-03-05 07:01:00 UTC; flow records: "
                          "1 in main · corp:fw at 2026-03-05 07:01:04 UTC", md)
            self.assertIn("(eligible 3,", self.cov_line(md))
            self.assertEqual([f["count"] for f in self.dns.findings(self.ed)], [3])
        self.each_form([dns(0), dns(0), conn(4)], check)

    def test_60_a_long_lived_answer_before_many_expired_renewals_keeps_the_sweep_linear(self):
        """One answer valid for an hour, then a burst of n short renewals of its name, all valid at once and all
        expired before n flows: every flow takes the long-lived answer, which arrived before every renewal that has
        since left. Four times the records must take about four times as long, not sixteen."""
        import statistics
        import time

        from voyager.analyzers import dns as mod

        def answer(i, t, ttl):
            return {"kind": "dns_answer", "t": t, "refs": (), "eid": b"", "ref": b"",
                    "body": {"client": C, "name": "files.example.com", "shown": "files.example.com", "answered": t,
                             "answers": [[ADDR, ttl, None, []]], "idx": "main", "st": "corp:dns", "rec": f"a{i}"}}

        def flow_(i, t):
            return {"kind": "flow", "t": t, "refs": (), "eid": b"", "ref": b"",
                    "body": {"client": C, "dest": ADDR, "t": t, "outcome": "reached", "out": 1, "out_basis": "wire",
                             "in": 2, "in_basis": "wire", "total": None, "idx": "main", "st": "corp:fw",
                             "rec": f"f{i}"}}

        def timed(n):
            obs = ([answer(-1, T0, 3600)] + [answer(i, T0 + 1 + 5 * i / n, 10) for i in range(n)]
                   + [flow_(i, T0 + 20 + 2900 * i / n) for i in range(n)])
            a = mod.Dns()
            a._seen = lambda ed: obs
            ts = []
            for _ in range(3):
                t = time.perf_counter()
                out = a.findings(None)
                ts.append(time.perf_counter() - t)
            self.assertEqual([f["title"] for f in out], [f"{C} reached files.example.com after resolving it"])
            return statistics.median(ts)
        small, large = timed(8000), timed(32000)
        self.assertLess(large, 8 * small + 0.05, (small, large))

    def test_streaming_spool_bounds_peak_memory(self):
        """Spooling observations to temp SQLite and sweeping per destination IP keeps peak Python memory
        bounded instead of holding every unmatched answer and flow resident."""
        import tracemalloc

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            con = sqlite3.connect(str(p / "mapper.db"))
            self.dns.open(con)
            rows = []
            for i in range(2000):
                eid = (i + 1).to_bytes(12, "big")
                ref = (i + 100001).to_bytes(12, "big")
                rows.append(("dns", "flow", "r1", T0 + i, eid, ref, "plain", C, None, None, None, 0,
                             json.dumps({"client": C, "dest": f"192.0.2.{200 + (i % 50)}", "t": T0 + i,
                                         "outcome": "reached", "out": 10, "out_basis": "wire", "in": 20,
                                         "in_basis": "wire", "total": None, "idx": "net", "st": "corp:fw",
                                         "rec": f"uf{i}"}, sort_keys=True)))
                eid2 = (i + 200001).to_bytes(12, "big")
                ref2 = (i + 300001).to_bytes(12, "big")
                rows.append(("dns", "dns_answer", "r1", T0 + i, eid2, ref2, "plain", C, None, None, None, 0,
                             json.dumps({"client": C, "name": f"u{i}.example.com", "shown": f"u{i}.example.com",
                                         "answered": T0 + i, "answers": [[f"198.51.100.{200 + (i % 50)}", 60.0, None, []]],
                                         "idx": "net", "st": "corp:dns", "rec": f"ua{i}"}, sort_keys=True)))
            con.executemany(
                "INSERT INTO an_obs (analyzer, kind, run, t, eid, ref, view, principal, session, request, object, cites, body) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
            )
            con.commit()
            con.close()
            tracemalloc.start()
            out = self.dns.findings(p)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            self.assertEqual(out, [])
            self.assertLess(peak, 4 * 1024 * 1024, f"peak {peak} bytes")


if __name__ == "__main__":
    unittest.main()
