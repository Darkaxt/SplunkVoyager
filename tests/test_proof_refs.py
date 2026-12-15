"""An observation's proof list never drops witnesses silently: it says how many proofs stand behind it, and every
one stays enumerable in ev_obs_occ by the observation id. Invented values only."""
import json
import shutil
import sqlite3
import tempfile
import unittest
import zlib
from pathlib import Path


class ProofRefsTest(unittest.TestCase):
    def test_a_recurring_logon_keeps_every_witness_and_says_how_many(self):
        from voyager import analyzers
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = Path(tmp) / "src"
        build_case(src)
        ed = Path(tmp) / "case" / "entities"
        stream_copy(src, ed)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        auth_store.create(con)
        times = [1700001000.0 + i * 7200 for i in range(20)]       # 20 separate bursts, two hours apart
        lines = []
        for i, ts in enumerate(times):
            ev = {"t": ts, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                  "target_host": "app01.example", "kind": "logon", "account": "CORP\alice", "target": "CORP",
                  "code": "4624 0x0", "result": "success", "meaning": "logon type 3", "ip": "198.51.100.77",
                  "src_ip": "198.51.100.77", "src_host": "", "os_user": "", "via": "NTLM", "raw": ""}
            lines.append(json.dumps([ts, f"k{i:02d}", ev]))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_ip/raw/win__sec", times[0], times[-1], len(times),
                     zlib.compress("\n".join(lines).encode("utf-8"))))
        con.commit()
        con.close()
        out = Path(tmp) / "out"
        out.mkdir()
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), out, {"entities_dir": str(ed)})

        ev = temporal.read_evidence_ro(dbp)
        obs = [o for o in ev["observations"] if o["obs_id"].startswith("AUTH:") and len(o["occurrences"]) == 20]
        self.assertEqual(len(obs), 1, [len(o["occurrences"]) for o in ev["observations"]])
        o = obs[0]
        con = sqlite3.connect(dbp)
        stored = {r[0] for r in con.execute("SELECT proof_ref FROM ev_obs_occ WHERE obs_id = ?", (o["obs_id"],))}
        con.close()
        self.assertEqual(len(stored), 20, "every witness is enumerable by the observation id")
        meta = json.loads(o.get("meta_json") or "{}")
        self.assertEqual(meta.get("proof_total"), 20)
        self.assertEqual(len(meta.get("proof_refs") or ()) + meta.get("proof_omitted", -1), 20)
        self.assertTrue(set(meta.get("proof_refs") or ()) <= stored)


if __name__ == "__main__":
    unittest.main()
