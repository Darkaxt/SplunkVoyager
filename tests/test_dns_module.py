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


def zdns(dt, query, answers, ttls, client=C, rtt=0.125, rcode="NOERROR"):
    """A Zeek dns.log JSON record (scripts/base/protocols/dns/main.zeek: query, qtype_name, rcode_name, answers and
    TTLs vectors, rtt); ts is the query's time, the answer's is ts + rtt."""
    d = {"ts": T0 + dt, "uid": "DNS-example-1", "id.orig_h": client, "id.orig_p": 51018, "id.resp_h": RES,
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


def conn(dt, dst=ADDR, state="SF", out=192, inn=731, client=C):
    """A Zeek conn.log JSON record (conn/main.zeek: conn_state, history, orig_ip_bytes/resp_ip_bytes)."""
    d = {"ts": T0 + dt, "uid": "FLOW-example-1", "id.orig_h": client, "id.orig_p": 51022, "id.resp_h": dst,
         "id.resp_p": 443, "proto": "tcp", "service": "tls", "conn_state": state, "history": "ShADadFf",
         "orig_ip_bytes": out, "resp_ip_bytes": inn, "orig_pkts": 4, "resp_pkts": 3}
    return dt, _dump(d)


def wire(raw, form):
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode()).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(r, form="plain", st=None):
    dt, raw = r
    st = st or ("corp:dns" if ('"dns"' in raw or "qtype_name" in raw) else "corp:fw")
    return {"_time": T0 + dt, "host": "sensor.example.net", "sourcetype": st, "index": "main", "_raw": wire(raw, form)}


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
        self.setUp()
        self.pull([ev(r, form) for r in records])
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
            self.assertIn("files.example.com → 198.51.100.27 (via edge.example.net, TTL 30 s): reached 2 times, "
                          "384 bytes sent and 1,462 received; denied by policy 1 time", md)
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
        self.assertIn("reached 2 times, 384 bytes sent and 1,462 received", md)


if __name__ == "__main__":
    unittest.main()
