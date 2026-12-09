"""Stage 4.3 (W7): what the entity mapper's pulls keep grows with what is kept, not with a copy of every parsed
event: authentication events are stored compressed, and read back in time order without sorting the table."""
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def secure_rows(seed, n, hours):
    rnd = random.Random(seed)
    out = []
    for i in range(n):
        h, m, s = rnd.choice(hours), rnd.randrange(60), rnd.randrange(60)
        out.append({"_time": f"2026-10-21T{h:02d}:{m:02d}:{s:02d}.000+00:00", "host": f"srv-{i % 40}",
                    "sourcetype": "linux_secure", "index": "os",
                    "_raw": f"Oct 21 {h:02d}:{m:02d}:{s:02d} srv-{i % 40} sshd[{rnd.randrange(1000, 60000)}]: "
                            f"Failed password for user{rnd.randrange(300)} from 10.{rnd.randrange(256)}."
                            f"{rnd.randrange(256)}.{rnd.randrange(1, 255)} port {rnd.randrange(1024, 65535)} ssh2"})
    return out


class AuthStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cdir = Path(self.tmp.name, "entities")
        self.cdir.mkdir()
        (self.cdir / "case.json").write_text(json.dumps({"seeds": []}))

    def pull(self, name, windows):
        from voyager import mapper_store as ms
        folder = self.cdir / "seeds" / name / "raw" / "os__linux_secure"
        folder.mkdir(parents=True)
        sink = ms.raw_sink(self.cdir, folder, {"index": "os", "sourcetype": "linux_secure"})
        try:
            for n, rows in enumerate(windows, 1):
                w = {"n": n, "earliest": 0, "latest": 1}
                sink.begin(w)
                for i in range(0, len(rows), 500):            # pages, as the exporter hands them over
                    sink.rows(rows[i:i + 500])
                sink.commit(w, len(rows))
        finally:
            sink.close()

    def test_auth_events_kept_compressed_in_time_order(self):
        from voyager import mapper_store as ms
        a = [secure_rows(1, 3000, range(12, 24)), secure_rows(2, 3000, range(0, 12))]     # newest window first
        b = [secure_rows(3, 2500, range(6, 18))]                                            # overlaps both
        untimed = [{**r, "_time": ""} for r in secure_rows(4, 3, [1])]
        self.pull("01_a", a)
        self.pull("02_b", [b[0] + untimed])
        evs = list(ms.auth_events(self.cdir))
        self.assertEqual(len(evs), 3000 + 3000 + 2500 + 3)
        ts = [e["t"] for e in evs]
        self.assertEqual(ts[-3:], [None] * 3)                                              # no time: last
        self.assertEqual(ts[:-3], sorted(ts[:-3]))
        raw_bytes = sum(len(json.dumps(e)) for e in evs)
        kept = sum(p.stat().st_size for p in self.cdir.glob("mapper.db*"))
        self.assertLess(kept, raw_bytes * 0.4, (kept, raw_bytes))

    def test_auth_events_in_memory_share_repeated_strings(self):
        """The analysis holds every event: keys and repeated short values (sourcetype, kind, host...) are one
        object each, so the list costs little more than the raw texts."""
        import tracemalloc
        from voyager import mapper_store as ms
        self.pull("01_a", [secure_rows(1, 4000, range(0, 24))])
        tracemalloc.start()
        try:
            evs = list(ms.auth_events(self.cdir))
            held = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
        raw = sum(len(e["raw"]) + 49 for e in evs)                  # the raw strings themselves
        self.assertLess(held - raw, len(evs) * 1400, (held, raw, len(evs)))

    def test_removing_a_pull_removes_its_auth_events(self):
        from voyager import mapper_store as ms
        self.pull("01_a", [secure_rows(1, 1200, range(0, 24))])
        self.pull("02_b", [secure_rows(2, 800, range(0, 24))])
        ms.drop(self.cdir, "seeds/01_a")
        self.assertEqual(len(list(ms.auth_events(self.cdir))), 800)


class RemovalTest(unittest.TestCase):
    """Values searched alone share events; removing one and pulling it again keeps working (review C1, I1)."""
    VA, VB = "203.0.113.50", "10.9.9.9"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cdir = Path(self.tmp.name, "entities")
        self.cdir.mkdir()
        (self.cdir / "case.json").write_text(json.dumps({"seeds": [
            {"value": self.VA, "slug": "01_a", "earliest": "-7d", "latest": "now"},
            {"value": self.VB, "slug": "02_b", "earliest": "-7d", "latest": "now"}]}))

    def pull(self, slug, rows, idx="net", st="fw:traffic"):
        from voyager import mapper_store as ms
        folder = self.cdir / "seeds" / slug / "raw" / f"{idx}__{st.replace(':', '_')}"
        folder.mkdir(parents=True, exist_ok=True)
        sink = ms.raw_sink(self.cdir, folder, {"index": idx, "sourcetype": st})
        try:
            w = {"n": 1, "earliest": 0, "latest": 1}
            sink.begin(w)
            sink.rows(rows)
            sink.commit(w, len(rows))
        finally:
            sink.close()

    def both(self, h):
        return {"_time": f"2026-10-21T{h:02d}:07:00.000+00:00", "host": "fw-01", "sourcetype": "fw:traffic",
                "index": "net", "_raw": f"src={self.VA} dst={self.VB} dport={1000 + h}"}

    def test_value_pulled_again_after_removal(self):
        import sqlite3
        from voyager import mapper_store as ms
        self.pull("01_a", [self.both(1), self.both(2)])
        self.pull("02_b", [self.both(3), self.both(4), self.both(5)])
        ms.drop(self.cdir, "seeds/01_a")
        self.pull("01_a", [self.both(1), self.both(2)])
        con = sqlite3.connect(self.cdir / "mapper.db")
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM co_sample").fetchone()[0], 5)
        finally:
            con.close()


    def test_removed_value_leaves_shared_auth_events_to_the_other(self):
        from voyager import mapper_store as ms
        fail = {"_time": "2026-10-21T06:03:00.000+00:00", "host": "srv-1", "sourcetype": "linux_secure", "index": "os",
                "_raw": f"srv-1 sshd[1]: Failed password for jdoe from {self.VB} port 22 ssh2 {self.VA}"}
        self.pull("01_a", [fail], "os", "linux_secure")
        self.pull("02_b", [fail], "os", "linux_secure")
        self.assertEqual(ms.auth_stats(self.cdir)["duplicates"], 1)
        ms.drop(self.cdir, "seeds/01_a")
        self.assertEqual(len(list(ms.auth_events(self.cdir))), 1)
        st = ms.auth_stats(self.cdir)
        self.assertEqual((st["duplicates"], st["linux_secure: logon"], st["coverage"]["linux_secure"]), (0, 1, [1, 0]))
        ms.drop(self.cdir, "seeds/02_b")
        self.assertEqual(list(ms.auth_events(self.cdir)), [])


class KindTest(unittest.TestCase):
    def test_kind_of_matches_the_patterns(self):
        import auth_samples as asm

        def ref(raw):
            return next((k for k, rx in asm.KINDS if rx.search(raw)), "other")
        cases = ["ORA-28000: the account is locked", "EventCode=4740 user locked out", "ACCOUNT IS LOCKED",
                 "ORA-01017: invalid username/password; logon denied", "Failed password for root", "FAILED login",
                 "pam_unix(sshd:auth): authentication failure", "EventCode=4625", "Auth failed for x",
                 "Login Failed for user", "INCORRECT PASSWORD", "EventCode=4624", "Accepted publickey for x",
                 "session opened for user x", "connection establish ok", "ACTION_NAME=\"LOGON\"", "CONNECT",
                 "User LOGGED IN", "login succeeded", "nothing to see", "ORA-12345 RETURNCODE=1017", "4625x 14625",
                 "authenticated by: DATABASE", "status=Locked", ""]
        for raw in cases:
            self.assertEqual(asm.kind_of(raw), ref(raw), raw)


if __name__ == "__main__":
    unittest.main()
