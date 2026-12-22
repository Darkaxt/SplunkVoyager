"""Stage E (d): the per-entity kind sequence is stored with its run/tag, entity and kind named once each (seq_bin and
its dictionaries) instead of repeating the three strings on every 60-second row. Stores written before keep their
`ent_kind_bin` rows and read the same; a pull removed takes its rows with it. Invented data."""
import json
import shutil
import sqlite3
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

from voyager import mapper_store
from voyager.analyzers.incident import behaviour

B = 1_700_000_000 // 60 * 60
RUN_A = "seeds/01_k/raw/os__audit"
RUN_B = "seeds/02_k/raw/web__access"
ROWS = [  # run, tag, low, sig, b, n
    (RUN_A, "", "srv01.example", "sig_A", B - 600, 2), (RUN_A, "", "srv01.example", "sig_B", B - 300, 1),
    (RUN_A, "", "srv01.example", "sig_A", B - 120, 3), (RUN_A, "", "srv01.example", "sig_B", B - 120, 1),
    (RUN_A, "w", "srv01.example", "sig_C", B - 60, 1), (RUN_A, "", "jdoe", "sig_A", B - 600, 4),
    (RUN_B, "", "srv01.example", "sig_D", B - 900, 1), (RUN_B, "", "srv01.example", "sig_A", B - 30, 5),
    (RUN_A, "", "srv01.example", "sig_B", B, 7),                      # at the cut: never read
]
SEQ_KEYS = ("ent_kind_first_trans", "ent_kind_last_sigs", "ent_kind_trans_cnt", "ent_kind_runs_by_ent",
            "unmeasured_seq_sources")


def _case(test):
    tmp = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, tmp, True)
    ed = Path(tmp) / "entities"
    ed.mkdir(parents=True)
    con = sqlite3.connect(ed / "mapper.db")
    con.executescript(mapper_store.SCHEMA)
    return ed, con


def _seq(ed):
    got = behaviour._scan_bins_ro(ed, {"srv01.example", "jdoe"}, [B - 100, B])
    return {k: (dict(got[k]) if isinstance(got[k], dict) else got[k]) for k in SEQ_KEYS}


def _decoded(con):
    return sorted(con.execute("SELECT p.run, p.tag, l.low, s.sig, x.b, x.n FROM seq_bin x "
                              "JOIN seq_pair p ON p.id = x.pair JOIN seq_low l ON l.id = x.low "
                              "JOIN seq_sig s ON s.id = x.sig"))


class SeqBinTest(unittest.TestCase):
    def test_an_older_store_and_the_compact_one_read_the_same(self):
        old, con = _case(self)
        with con:
            con.executemany("INSERT INTO ent_kind_bin VALUES (?,?,?,?,?,?)", ROWS)
        con.close()
        new, con = _case(self)
        with con:
            for run in (RUN_A, RUN_B):
                mapper_store.write_seq(con, run, [r[1:] for r in ROWS if r[0] == run])
        self.assertEqual(con.execute("SELECT count(*) FROM ent_kind_bin").fetchone()[0], 0)
        self.assertEqual(_decoded(con), sorted(ROWS))
        con.close()
        mixed, con = _case(self)            # an older store a later pull added to
        with con:
            con.executemany("INSERT INTO ent_kind_bin VALUES (?,?,?,?,?,?)", ROWS[:4])
            mapper_store.write_seq(con, RUN_A, [r[1:] for r in ROWS[4:] if r[0] == RUN_A])
            mapper_store.write_seq(con, RUN_B, [r[1:] for r in ROWS if r[0] == RUN_B])
        con.close()
        want = _seq(old)
        self.assertTrue(want["ent_kind_first_trans"])
        self.assertEqual(_seq(new), want)
        self.assertEqual(_seq(mixed), want)

    def test_report_does_not_buffer_legacy_minutes_or_cross_every_entity_with_every_cut(self):
        ed, con = _case(self)
        episodes = []
        with con:
            for i in range(160):
                low, cut = f"host-{i}.example", B + 60 * i
                episodes.append({"id": f"E{i + 1}", "hosts": [low], "t": cut, "source": "os · audit",
                                 "kind_sigs": ["next"]})
                con.executemany("INSERT INTO ent_kind_bin VALUES (?, '', ?, ?, ?, 1)", (
                    (RUN_A, low, "next" if m == 2 else "prior", cut - 60 * m) for m in range(1, 101)
                ))
                # An additional signature in the last minute has not led to 'next' yet.
                # The transition at the cut cannot prove otherwise, even for an early query.
                if i % 2:
                    mapper_store.write_seq(con, RUN_A, [("w", low.upper(), "extra", cut - 60, 1),
                                                       ("w", low, "next", cut, 1)])
        con.close()
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            start, previous_peak = tracemalloc.get_traced_memory()
            result = behaviour.build_behaviour_and_hypotheses(ed, {}, {}, {}, {"episodes": episodes})
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            if not tracing:
                tracemalloc.stop()
        self.assertEqual(result["errors"], [])
        facts = [json.loads(row["meta_json"]) for row in result["behaviour"]]
        self.assertEqual([(f["sequence_measured"], f["novel_transition"]) for f in facts],
                         [(True, False), (True, True)] * 80)
        self.assertLessEqual(peak, max(previous_peak, start + 4 * 1024 * 1024))

    def test_sparse_runs_only_seek_present_entity_pairs(self):
        def scan(size):
            ed, con = _case(self)
            with con:
                for i in range(size):
                    run, low = f"seeds/{i}/raw/history", f"host-{i}.example"
                    mapper_store.write_seq(con, run, [("", low, "before", B - 120, 1),
                                                     ("", low, "after", B - 60, 1),
                                                     ("", low, "future", B, 1)])
            con.close()
            lookups = 0

            def trace(sql):
                nonlocal lookups
                if "FROM seq_bin" in sql:
                    lookups += 1

            connect = sqlite3.connect

            def traced_connect(*args, **kwargs):
                db = connect(*args, **kwargs)
                db.set_trace_callback(trace)
                return db

            with mock.patch.object(sqlite3, "connect", traced_connect):
                got = behaviour._scan_bins_ro(ed, {f"host-{i}.example" for i in range(size)}, [B - 60, B])
            self.assertEqual(got["errors"], [])
            self.assertEqual(got["ent_kind_first_trans"], {
                (f"host-{i}.example", f"seeds/{i}/raw/history", "before", "after"): B - 60 for i in range(size)
            })
            self.assertEqual(got["ent_kind_last_sigs"][("host-0.example", "seeds/0/raw/history", B - 60)], {"before"})
            self.assertEqual(got["ent_kind_last_sigs"][("host-0.example", "seeds/0/raw/history", B)], {"after"})
            return lookups

        small, large = scan(12), scan(48)
        self.assertGreater(small, 0)
        self.assertLessEqual(large, 5 * small, f"sequence statements: {small} → {large}")

    def test_a_second_write_of_the_same_bin_adds_to_it(self):
        _, con = _case(self)
        with con:
            mapper_store.write_seq(con, RUN_A, [("", "jdoe", "sig_A", B, 2)])
            mapper_store.write_seq(con, RUN_A, [("", "jdoe", "sig_A", B, 3), ("", "jdoe", "sig_B", B, 1)])
        self.assertEqual(_decoded(con), [(RUN_A, "", "jdoe", "sig_A", B, 5), (RUN_A, "", "jdoe", "sig_B", B, 1)])

    def test_a_pull_written_now_uses_the_compact_table(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        raw_dir = ed / "seeds" / "01_o" / "raw" / "net__fw"
        raw_dir.mkdir(parents=True)
        (ed / "case.json").write_text('{"seeds":[{"value":"198.51.100.10","slug":"01_o"}]}', encoding="utf-8")
        sink = mapper_store.RawSink(ed, raw_dir, {"index": "net", "sourcetype": "fw:traffic"})
        t0 = 1700340000.0
        w = {"n": 1, "earliest": int(t0 - 60), "latest": int(t0 + 120)}
        try:
            sink.begin(w)
            sink.rows([{"_time": t0 + i * 60, "host": "wkstn01.example", "index": "net", "sourcetype": "fw:traffic",
                        "_raw": f"src_ip=198.51.100.10 dest_ip=203.0.113.50 dst_port=443 action=allow bytes={i}"}
                       for i in range(2)])
            sink.commit(w, 2)
        finally:
            sink.close()
        con = sqlite3.connect(ed / "mapper.db")
        self.assertEqual(con.execute("SELECT count(*) FROM ent_kind_bin").fetchone()[0], 0)
        got = _decoded(con)
        con.close()
        lows = {r[2] for r in got}
        self.assertIn("198.51.100.10", lows)
        self.assertEqual(sum(r[5] for r in got if r[2] == "198.51.100.10"), 2)
        self.assertEqual({r[0] for r in got}, {"seeds/01_o/raw/net__fw"})

    def test_removing_a_pull_removes_its_rows_only(self):
        ed, con = _case(self)
        with con:
            con.executemany("INSERT INTO ent_kind_bin VALUES (?,?,?,?,?,?)", ROWS[:2])
            for run in (RUN_A, RUN_B):
                mapper_store.write_seq(con, run, [r[1:] for r in ROWS if r[0] == run])
        con.close()
        mapper_store.drop(ed, "seeds/01_k", batch=2)
        con = sqlite3.connect(ed / "mapper.db")
        self.assertEqual(_decoded(con), sorted(r for r in ROWS if r[0] == RUN_B))
        self.assertEqual(con.execute("SELECT count(*) FROM ent_kind_bin").fetchone()[0], 0)
        self.assertEqual([r[0] for r in con.execute("SELECT run FROM seq_pair")], [RUN_B])
        # the names only the removed pull used go with it; the ones the other pull shares stay
        self.assertEqual(sorted(r[0] for r in con.execute("SELECT low FROM seq_low")), ["srv01.example"])
        self.assertEqual(sorted(r[0] for r in con.execute("SELECT sig FROM seq_sig")), ["sig_A", "sig_D"])
        con.close()

    def test_a_removal_stopped_before_the_names_finishes_them_next_time(self):
        ed, con = _case(self)
        with con:
            mapper_store.write_seq(con, RUN_B, [r[1:] for r in ROWS if r[0] == RUN_B])
            con.execute("INSERT INTO seq_low (low) VALUES ('jdoe')")    # left by a removal stopped half way
            con.execute("INSERT INTO mapper_meta VALUES ('seq_sweep', '1')")
        con.close()
        mapper_store.drop(ed, "seeds/09_none")
        con = sqlite3.connect(ed / "mapper.db")
        self.assertEqual([r[0] for r in con.execute("SELECT low FROM seq_low")], ["srv01.example"])
        self.assertIsNone(con.execute("SELECT 1 FROM mapper_meta WHERE key = 'seq_sweep'").fetchone())
        con.close()

    def test_a_pull_writing_during_a_removal_never_leaves_bins_without_their_pull(self):
        ed, con = _case(self)
        with con:
            mapper_store.write_seq(con, RUN_A, [r[1:] for r in ROWS if r[0] == RUN_A])
        con.close()
        late = []

        def write_late(db):                 # after the removal emptied the pull's bins, the pull writes one more
            c = sqlite3.connect(db)
            if not late and not c.execute("SELECT 1 FROM seq_bin").fetchone():
                with c:
                    mapper_store.write_seq(c, RUN_A, [("", "jdoe", "sig_Z", B, 1)])
                late.append(1)
            c.close()
        with mock.patch.object(mapper_store, "_DROP_HOOK", write_late):
            with self.assertRaises(mapper_store.DropBusy):
                mapper_store.drop(ed, "seeds/01_k")
        con = sqlite3.connect(ed / "mapper.db")
        self.assertEqual(_decoded(con), [(RUN_A, "", "jdoe", "sig_Z", B, 1)])     # still whole: nothing orphaned
        con.close()
        mapper_store.drop(ed, "seeds/01_k")                                         # run again: finished
        con = sqlite3.connect(ed / "mapper.db")
        self.assertEqual(con.execute("SELECT count(*) FROM seq_bin").fetchone()[0], 0)
        self.assertEqual(con.execute("SELECT count(*) FROM seq_pair").fetchone()[0], 0)
        con.close()

    def test_a_bin_whose_pull_is_unknown_is_not_read(self):
        ed, con = _case(self)
        with con:
            mapper_store.write_seq(con, RUN_A, [r[1:] for r in ROWS if r[0] == RUN_A])
            con.execute("INSERT INTO seq_bin SELECT 99, low, b, sig, n FROM seq_bin")
        con.close()
        got = _seq(ed)
        self.assertNotIn("", {r for runs in got["ent_kind_runs_by_ent"].values() for r in runs})


if __name__ == "__main__":
    unittest.main()
