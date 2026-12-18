"""Tests for incremental backward time-window extension (`pivot_graph extend`, network run backfill,
multi-slice consumers, restart-safe pending resume, and the November + December end-to-end example).

All timestamps are explicit UTC integer epochs; all values are invented RFC 5737 IPs / .example accounts."""
from voyager import published
import argparse
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from app.services import workbench as wb
from voyager import mapper_store as ms
from voyager import pivot_graph as pg
from voyager import splunk_export

# Explicit UTC epochs (no local-timezone dependence)
T_OCT15 = 1792022400  # 2026-10-15T00:00:00Z
T_NOV01 = 1793491200  # 2026-11-01T00:00:00Z
T_NOV15 = 1794700800  # 2026-11-15T00:00:00Z
T_DEC01 = 1796083200  # 2026-12-01T00:00:00Z
T_DEC05 = 1796428800  # 2026-12-05T00:00:00Z
T_DEC15 = 1797292800  # 2026-12-15T00:00:00Z


def _seed_args(cdir, iocs, earliest, latest, **kw):
    return argparse.Namespace(
        case=str(cdir),
        iocs=list(iocs),
        incomplete=False,
        credentials=False,
        reset_range=False,
        no_variants=True,
        earliest=str(earliest),
        latest=str(latest),
        max_events=kw.get("max_events", 500000),
        include=list(kw.get("include", ())),
        stage1_only=kw.get("stage1_only", False),
        base_search=kw.get("base_search", None),
        chunk_stage1=kw.get("chunk_stage1", "1d"),
        chunk_raw="6h",
        min_window_events=1000,
        max_window_events=50000,
        gap_hours=2,
        max_jobs=1,
        app=None,
        exporter="",
        base=None,
        locale=None,
        db=None,
        cookies=None,
        poll=None,
        dry_run=False,
    )


def _exec_args(cdir, iocs=(), earliest=None):
    return argparse.Namespace(
        case=str(cdir),
        iocs=list(iocs),
        earliest=str(earliest) if earliest is not None else None,
        max_jobs=1,
        app=None,
        exporter="",
        base=None,
        locale=None,
        db=None,
        cookies=None,
        poll=None,
        dry_run=False,
    )


def _iso(epoch):
    return datetime.fromtimestamp(int(epoch), timezone.utc).isoformat()


class _FakeSplunk:
    """Offline synthetic Splunk backing `pivot_graph.run_export` over explicit UTC epoch ranges.

    Each event is `{"t": epoch, "index": idx, "sourcetype": st, "host": h, "raw": text, "vals": [v, ...]}`.
    """

    def __init__(self, events, *, fail_if=None):
        self.events = list(events)
        self.fail_if = fail_if
        self.calls = []

    def __call__(self, args, query, out_dir, earliest, latest, chunk, fmt, masks=None, windows=None, sink=None):
        lo = pg._parse_epoch(earliest)
        hi = pg._parse_epoch(latest)
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        is_stage1 = out_dir.name == "stage1"
        rec = {"dir": out_dir, "stage1": is_stage1, "lo": lo, "hi": hi, "query": query}
        self.calls.append(rec)

        if self.fail_if and self.fail_if(rec):
            (out_dir / "manifest.json").write_text(json.dumps({
                "query": query,
                "query_sha256": splunk_export.query_hash(query),
                "earliest": lo,
                "latest": hi,
                "windows": [{"n": 1, "earliest": lo, "latest": hi, "state": "failed"}],
            }), encoding="utf-8")
            return 1

        case = pg.case_load(args.case)
        gid = out_dir.parent.name if is_stage1 else out_dir.parent.parent.name
        pairs = pg._group_members(case, gid)
        gi_to_val = {gi: sd["value"] for gi, sd in pairs}

        if is_stage1:
            wanted_idx = None
            if query.startswith("index=") and not query.startswith("index=*"):
                wanted_idx = query.split()[0].split("=", 1)[1].strip('"')
            buckets = {}
            for ev in self.events:
                if not (lo <= ev["t"] < hi):
                    continue
                if wanted_idx and ev["index"] != wanted_idx:
                    continue
                matched_gis = [gi for gi, v in gi_to_val.items() if v in ev["vals"]]
                if not matched_gis:
                    continue
                b = (ev["t"] // 3600) * 3600
                key = (ev["index"], ev["sourcetype"], b)
                row = buckets.setdefault(key, {"index": ev["index"], "sourcetype": ev["sourcetype"],
                                               "_time": _iso(b), "count": 0})
                row["count"] += 1
                for gi in matched_gis:
                    row[f"s{gi}"] = row.get(f"s{gi}", 0) + 1
            rows = [{k: str(v) for k, v in r.items()} for r in buckets.values()]
        else:
            idx = query.split("index=", 1)[1].split(" ", 1)[0].strip('"')
            st = query.split("sourcetype=", 1)[1].split(" ", 1)[0].strip('"')
            rows = []
            for ev in self.events:
                if not (lo <= ev["t"] < hi):
                    continue
                if ev["index"] != idx or ev["sourcetype"] != st:
                    continue
                matched_gis = [str(gi) for gi, v in gi_to_val.items() if v in ev["vals"]]
                if not matched_gis:
                    continue
                rows.append({
                    "_time": _iso(ev["t"]),
                    "_raw": ev["raw"],
                    "index": ev["index"],
                    "sourcetype": ev["sourcetype"],
                    "host": ev.get("host", "srv01.example"),
                    "voyager_seeds": matched_gis if len(matched_gis) > 1 else matched_gis[0],
                })

        if sink:
            sk = sink()
            try:
                w = {"n": 1, "earliest": lo, "latest": hi}
                sk.begin(w)
                sk.rows(rows)
                sk.commit(w, len(rows))
            finally:
                sk.close()

        (out_dir / "manifest.json").write_text(json.dumps({
            "query": query,
            "query_sha256": splunk_export.query_hash(query),
            "earliest": lo,
            "latest": hi,
            "windows": [{"n": 1, "earliest": lo, "latest": hi, "state": "done", "outcome": "complete"}],
        }), encoding="utf-8")
        return 0


def _db_rows_for_prefix(ed, prefix):
    """Snapshot all rows belonging to `prefix` in mapper.db to verify primary-slice row parity."""
    con = sqlite3.connect(str(ms.path(ed)))
    try:
        snap = {}
        for tbl in ("s1", "pt", "ent", "window"):
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)).fetchone():
                snap[tbl] = sorted(con.execute(
                    f"SELECT * FROM {tbl} WHERE run = ? OR run LIKE ?",
                    (prefix, f"{prefix}/%"),
                ).fetchall())
        return snap
    finally:
        con.close()


def _sample_events():
    return [
        # November events [T_NOV01, T_DEC01)
        {"t": T_NOV01, "index": "net", "sourcetype": "fw:traffic", "host": "fw01.example",
         "raw": "nov start src=198.51.100.41 dst=192.0.2.10 user=alice.example",
         "vals": ["198.51.100.41", "alice.example"]},
        {"t": T_NOV15 + 3600, "index": "net", "sourcetype": "fw:traffic", "host": "fw01.example",
         "raw": "nov mid src=198.51.100.41 dst=192.0.2.11", "vals": ["198.51.100.41"]},
        {"t": T_NOV15 + 7200, "index": "os", "sourcetype": "linux:secure", "host": "app01.example",
         "raw": "nov login user=alice.example from 203.0.113.55", "vals": ["alice.example", "203.0.113.55"]},
        # Exact boundary event at 2026-12-01T00:00:00Z (MUST be counted once: in Dec [Dec1, Dec15), NOT Nov [Nov1, Dec1))
        {"t": T_DEC01, "index": "net", "sourcetype": "fw:traffic", "host": "fw01.example",
         "raw": "boundary dec1-0000 src=198.51.100.41 dst=192.0.2.99 user=alice.example",
         "vals": ["198.51.100.41", "alice.example"]},
        # December events [T_DEC01, T_DEC15)
        {"t": T_DEC05 + 3600, "index": "net", "sourcetype": "fw:traffic", "host": "fw01.example",
         "raw": "dec mid src=198.51.100.41 dst=192.0.2.13", "vals": ["198.51.100.41"]},
        {"t": T_DEC15 - 3600, "index": "net", "sourcetype": "fw:traffic", "host": "fw01.example",
         "raw": "dec end src=198.51.100.41 dst=192.0.2.14", "vals": ["198.51.100.41"]},
        {"t": T_DEC05 + 10800, "index": "os", "sourcetype": "linux:secure", "host": "app01.example",
         "raw": "dec login user=alice.example from 203.0.113.55", "vals": ["alice.example", "203.0.113.55"]},
    ]


class ExtendBackwardsTests(unittest.TestCase):

    def test_november_december_investigation_extend_backwards_end_to_end(self):
        """End-to-end owner example: December investigation extended backwards to November 1st.
        Verifies:
        - December files, mapper.db rows (exact row parity), and end bound are unchanged;
        - Splunk requests during extend cover November only, half-open [Nov 1, Dec 1);
        - an event exactly at Dec 1 00:00:00Z is counted ONCE (not duplicated across slices);
        - the incident report's period and coverage span Nov 1 to the original December end."""
        from voyager.analyzers import incident
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "inv-dec-nov"
            ed = inv / "entities"
            inv.mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({
                "id": "inv-dec-nov", "name": "Dec extended to Nov",
                "earliest": str(T_DEC01), "latest": str(T_DEC15),
            }), encoding="utf-8")

            fake = _FakeSplunk(_sample_events())
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41", "alice.example"], T_DEC01, T_DEC15))
                case0 = pg.case_load(ed)
                dec_gid = case0["seeds"][0]["group"]
                dec_manifest_before = (ed / "groups" / dec_gid / "stage1" / "manifest.json").read_text(encoding="utf-8")
                dec_rows_before = _db_rows_for_prefix(ed, f"groups/{dec_gid}")

                # Extend backwards to Nov 1st (naming one member extends the whole original search team)
                fake.calls.clear()
                pg.cmd_extend(_exec_args(ed, iocs=["198.51.100.41"], earliest=T_NOV01))

            # 1) Splunk requests cover November ONLY, exact half-open [T_NOV01, T_DEC01)
            self.assertTrue(fake.calls)
            for c in fake.calls:
                self.assertEqual((c["lo"], c["hi"]), (T_NOV01, T_DEC01), f"expected [Nov 1, Dec 1), got {c}")

            # 2) December files, mapper.db rows, and end bound are 100% unchanged (row parity)
            self.assertEqual((ed / "groups" / dec_gid / "stage1" / "manifest.json").read_text(encoding="utf-8"),
                             dec_manifest_before)
            self.assertEqual(_db_rows_for_prefix(ed, f"groups/{dec_gid}"), dec_rows_before)

            case1 = pg.case_load(ed)
            by_v = {s["value"]: s for s in case1["seeds"]}
            for v in ("198.51.100.41", "alice.example"):
                self.assertEqual(by_v[v]["search"]["earliest"], T_NOV01)
                self.assertEqual(by_v[v]["search"]["latest"], T_DEC15)
                self.assertEqual(pg.search_bounds(ed, case1, by_v[v]), [T_NOV01, T_DEC15])

            # 3) Boundary event at exact 2026-12-01T00:00:00Z is counted ONCE (Dec=3 + Nov=2 = 5 for 198.51.100.41)
            s1_ip = pg.seed_stage1(ed, by_v["198.51.100.41"])
            self.assertEqual(s1_ip[("net", "fw:traffic")]["count"], 5)
            self.assertEqual(s1_ip[("net", "fw:traffic")]["bins"].get(T_DEC01), 1,
                             "event at exact Dec 1 00:00:00Z must be counted exactly once")
            con = sqlite3.connect(str(ms.path(ed)))
            try:
                boundary_ent = con.execute(
                    "SELECT sum(n) FROM ent WHERE val = '192.0.2.99' AND tag = '0'"
                ).fetchone()[0]
                self.assertEqual(boundary_ent, 1, "boundary event entity must appear exactly once in mapper.db")
            finally:
                con.close()

            # Merged workbench stats count distinct sources across slices (not doubled)
            stats = wb._seed_stats(ed, case1["seeds"])
            self.assertEqual(stats["198.51.100.41"], (5, 1))
            self.assertEqual(stats["alice.example"], (4, 2))

            # 4) Incident report period & coverage show Nov 1 to the original December end
            res, _model, _wins, _logons = incident.prepare(ed)
            self.assertEqual(res["period"][0], T_NOV01)
            self.assertEqual(res["period"][1], T_DEC15 - 1)
            self.assertEqual(res["coverage"]["splunk_export"]["status"], "complete")
            out = incident.Incident().analyze((), ed, {"entities_dir": str(ed), "title": "Dec extended to Nov"})
            md = published.path(ed, "incident_report.md").read_text(encoding="utf-8")
            self.assertIn("2026-11-01", md)
            self.assertIn("2026-12-14", md)
            self.assertIsNotNone(out)

            # Re-extending to an already-covered date is a zero-query no-op
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_exec_args(ed, earliest=T_DEC05))
                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
            self.assertEqual(fake.calls, [])

    def test_two_alike_searches_stay_two_separate_backfill_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fake = _FakeSplunk(_sample_events())
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41"], T_DEC01, T_DEC15))
                pg.cmd_seeds(_seed_args(ed, ["203.0.113.55"], T_DEC01, T_DEC15))
                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))

            case1 = pg.case_load(ed)
            by_v = {s["value"]: s for s in case1["seeds"]}
            bf_a = by_v["198.51.100.41"]["extra_groups"][0]["group"]
            bf_b = by_v["203.0.113.55"]["extra_groups"][0]["group"]
            self.assertNotEqual(bf_a, bf_b)
            self.assertEqual(case1["groups"][bf_a]["values"], ["198.51.100.41"])
            self.assertEqual(case1["groups"][bf_b]["values"], ["203.0.113.55"])

    def test_retry_resumes_same_pending_gap_refuses_new_earlier_and_exposes_restart_safe_resume(self):
        """Pending-gap continuity + restart-safe UI resume:
        - Interrupted backfill keeps same pending group and bounds without widening earliest;
        - A new different earlier request is refused (no hole/overlap);
        - Reading case.json fresh (simulating app restart) exposes pending state for 'Finish the earlier backfill';
        - Resuming (with empty earliest or same earliest) reuses the exact same group and bounds."""
        with tempfile.TemporaryDirectory() as tmp:
            invs = Path(tmp) / "invs"
            inv = invs / "inv-resume-1"
            ed = inv / "entities"
            inv.mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({
                "id": "inv-resume-1", "name": "Resume", "earliest": str(T_DEC01), "latest": str(T_DEC15),
            }), encoding="utf-8")

            fail_raw = True
            fake = _FakeSplunk(_sample_events(), fail_if=lambda r: fail_raw and not r["stage1"] and r["lo"] == T_NOV01)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41"], T_DEC01, T_DEC15))
                with self.assertRaises(SystemExit) as cm:
                    pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
                self.assertEqual(cm.exception.code, 1)

            case1 = pg.case_load(ed)
            sd = case1["seeds"][0]
            bf_gid = sd["extra_groups"][0]["group"]
            self.assertEqual(sd["search"]["earliest"], T_DEC01)
            self.assertEqual(pg.search_bounds(ed, case1, sd), [T_DEC01, T_DEC15])

            # New DIFFERENT earlier request (T_OCT15) while [T_NOV01, T_DEC01) is pending MUST be refused
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_exec_args(ed, earliest=T_OCT15))
            self.assertEqual(fake.calls, [], "must not start a new earlier slice while adjacent slice is pending")
            case_ref = pg.case_load(ed)
            self.assertIn("198.51.100.41", case_ref.get("extend_skipped") or {})
            self.assertIn("unfinished", case_ref["extend_skipped"]["198.51.100.41"])

            # Workbench service also refuses new earlier request while surfacing pending state fresh from case.json
            with mock.patch.object(wb.core, "INV_ROOT", invs):
                with self.assertRaises(RuntimeError):
                    wb.extend_entities("inv-resume-1", earliest=str(T_OCT15))
                # Fresh read from case.json (no in-memory state — survives app restart!)
                einfo = wb.extend_info(ed)
                self.assertEqual(len(einfo["pending"]), 1)
                self.assertEqual(einfo["pending"][0]["group"], bf_gid)
                self.assertEqual((einfo["pending"][0]["earliest"], einfo["pending"][0]["latest"]), (T_NOV01, T_DEC01))
                # "Finish the earlier backfill" (empty earliest) is accepted and spawns resume job
                spawned = []
                with mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                     mock.patch.object(wb.jobs, "_spawn", side_effect=lambda p: spawned.append(p)):
                    jid = wb.extend_entities("inv-resume-1")
                self.assertEqual(len(spawned), 1)
                job = json.loads((inv / "jobs" / jid / "job.json").read_text(encoding="utf-8"))
                self.assertIn("extend", job["steps"][0]["argv"])
                self.assertNotIn("--earliest", job["steps"][0]["argv"])

            # Adversarial hole check: even if an out-of-order [T_OCT15, T_NOV01) slice succeeded while
            # [T_NOV01, T_DEC01) is still done=False, contiguous coverage MUST stay [T_DEC01, T_DEC15)
            case_adv = pg.case_load(ed)
            sd_adv = case_adv["seeds"][0]
            gid_oct = pg._add_backfill_group(ed, case_adv, [sd_adv], sd_adv["search"], T_OCT15, T_NOV01)
            pg.case_save(ed, case_adv)
            with mock.patch.object(pg, "run_export", side_effect=_FakeSplunk(_sample_events())):
                self.assertEqual(pg.run_group(_exec_args(ed), gid_oct), 0)
            case_hole = pg.case_load(ed)
            self.assertEqual(case_hole["seeds"][0]["search"]["earliest"], T_DEC01)
            self.assertEqual(pg.search_bounds(ed, case_hole, case_hole["seeds"][0]), [T_DEC01, T_DEC15])

            # Now resume [T_NOV01, T_DEC01) with empty earliest -> reuses exact pending group, clears pending,
            # and contiguous coverage snaps cleanly to [T_OCT15, T_DEC15)
            fail_raw = False
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_exec_args(ed))
            self.assertFalse(any(c["stage1"] for c in fake.calls), "Stage 1 should be reused on resume")
            case2 = pg.case_load(ed)
            self.assertIsNone(wb.extend_info(ed, case2)["pending"])
            self.assertEqual(case2["seeds"][0]["search"]["earliest"], T_OCT15)
            self.assertEqual(case2["seeds"][0]["search"]["latest"], T_DEC15)

    def test_legacy_search_persists_recovered_options_before_earliest_changes_and_refuses_unresolvable(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "inv"
            ed = inv / "entities"
            fake = _FakeSplunk(_sample_events())
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41"], T_DEC01, T_DEC15, base_search="index=net"))
            case = pg.case_load(ed)
            gid = case["seeds"][0]["group"]
            case["seeds"][0].pop("search", None)
            case["groups"][gid].pop("search", None)
            pg.case_save(ed, case)

            # 1) Unresolvable legacy search (no agreeing finished seeds job) MUST be refused (fail closed)
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
            self.assertEqual(fake.calls, [])
            self.assertIn("198.51.100.41", pg.case_load(ed).get("extend_skipped") or {})

            # 2) Add agreeing finished legacy "seeds" job; verify recovered options are saved BEFORE earliest changes
            jd = inv / "jobs" / "entities-20261215-010101"
            jd.mkdir(parents=True)
            (jd / "job.json").write_text(json.dumps({
                "id": jd.name,
                "status": "done",
                "steps": [{"argv": ["python", "-m", "voyager.pivot_graph", "seeds", str(ed),
                                    "--earliest", str(T_DEC01), "--latest", str(T_DEC15),
                                    "--base-search", "index=net", "--no-variants", "--", "198.51.100.41"]}],
            }), encoding="utf-8")

            saved_snapshots = []
            orig_save = pg.case_save

            def spy_save(cdir, obj):
                orig_save(cdir, obj)
                s0 = (obj.get("seeds") or [{}])[0]
                g0 = (obj.get("groups") or {}).get(gid) or {}
                saved_snapshots.append({
                    "seed_earliest": s0.get("earliest"),
                    "seed_search": dict(s0["search"]) if isinstance(s0.get("search"), dict) else None,
                    "group_search": dict(g0["search"]) if isinstance(g0.get("search"), dict) else None,
                    "extra_n": len(s0.get("extra_groups") or ()),
                })

            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake), \
                 mock.patch.object(pg, "case_save", side_effect=spy_save):
                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))

            # Verify there is a save where recovered options are persisted while earliest is STILL T_DEC01 and extra_n == 0
            self.assertTrue(any(
                sn["seed_search"] and sn["seed_search"]["base_search"] == "index=net"
                and sn["group_search"] and sn["group_search"]["base_search"] == "index=net"
                and sn["seed_earliest"] == str(T_DEC01) and sn["extra_n"] == 0
                for sn in saved_snapshots
            ), f"recovered legacy options must be saved BEFORE creating backfill or changing earliest: {saved_snapshots}")

            # Verify backfill query preserved legacy base_search="index=net"
            s1_calls = [c for c in fake.calls if c["stage1"]]
            self.assertTrue(s1_calls and s1_calls[0]["query"].startswith("index=net "))
            case_after = pg.case_load(ed)
            d_now, missing = pg.legacy_definition(ed, case_after, case_after["seeds"][0])
            self.assertIsNone(missing)
            self.assertEqual(d_now["base_search"], "index=net")
            self.assertEqual((d_now["earliest"], d_now["latest"]), (T_NOV01, T_DEC15))

    def test_slice_specific_max_events_gating_and_per_slice_definitions(self):
        """Each slice keeps its own search definition and decides source inclusion by its own Stage-1 counts:
        a source exceeding max_events in December (6 > 5, skipped) but fitting in November (3 <= 5, pulled)
        is pulled ONLY in the November backfill slice, and both slices preserve exact per-slice bounds."""
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            events = []
            # Source net/fw:traffic: 3 in Nov (<= 5, pulled in Nov) and 6 in Dec (> 5, skipped in Dec)
            for i in range(3):
                events.append({"t": T_NOV01 + (i + 1) * 3600, "index": "net", "sourcetype": "fw:traffic",
                               "raw": f"nov fw {i} 198.51.100.41", "vals": ["198.51.100.41"]})
            for i in range(6):
                events.append({"t": T_DEC01 + (i + 1) * 3600, "index": "net", "sourcetype": "fw:traffic",
                               "raw": f"dec fw {i} 198.51.100.41", "vals": ["198.51.100.41"]})
            # Source os/linux:secure: 1 in Dec (<= 5, pulled in Dec)
            events.append({"t": T_DEC05 + 3600, "index": "os", "sourcetype": "linux:secure",
                           "raw": "dec ssh 198.51.100.41", "vals": ["198.51.100.41"]})

            fake = _FakeSplunk(events)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41"], T_DEC01, T_DEC15, max_events=5))
                case0 = pg.case_load(ed)
                dec_gid = case0["seeds"][0]["group"]
                # Dec pulled os/linux:secure only (net/fw:traffic had 6 > 5 -> skipped)
                self.assertTrue((ed / "groups" / dec_gid / "raw" / "os__linux_secure" / "node.json").is_file())
                self.assertFalse((ed / "groups" / dec_gid / "raw" / "net__fw_traffic" / "node.json").is_file())

                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))

            case1 = pg.case_load(ed)
            bf_gid = case1["seeds"][0]["extra_groups"][0]["group"]
            # Nov pulled net/fw:traffic (3 <= 5) while Dec stays untouched
            self.assertTrue((ed / "groups" / bf_gid / "raw" / "net__fw_traffic" / "node.json").is_file())
            self.assertFalse((ed / "groups" / dec_gid / "raw" / "net__fw_traffic" / "node.json").is_file())
            # Each slice records its own exact search definition (for manager's per-slice recreate)
            self.assertEqual((case1["groups"][dec_gid]["search"]["earliest"],
                              case1["groups"][dec_gid]["search"]["latest"]), (T_DEC01, T_DEC15))
            self.assertEqual((case1["groups"][bf_gid]["search"]["earliest"],
                              case1["groups"][bf_gid]["search"]["latest"]), (T_NOV01, T_DEC01))
            self.assertEqual(case1["groups"][bf_gid]["search"]["max_events"], 5)

    def test_extend_refused_while_recreate_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            with mock.patch.object(pg, "run_export", side_effect=_FakeSplunk(_sample_events())):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41"], T_DEC01, T_DEC15))
            case = pg.case_load(ed)
            case["recreate"] = {"values": ["198.51.100.41"], "phase": "search"}
            pg.case_save(ed, case)
            with self.assertRaises(SystemExit) as cm:
                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
            self.assertEqual(cm.exception.code, 1)

    def test_network_run_backward_extend_pending_refusal_and_restart_safe_resume(self):
        """Backwards-only network manifest extension:
        - Appends only [Nov 1, Dec 1) pending windows newest-first, keeping existing done windows and latest;
        - Refuses a new earlier extend while backfill is pending;
        - Survives app restart (pending_backfill read from manifest.json on disk) and exposes
          'Finish the earlier backfill' resuming the exact same pending windows;
        - Finalizes earliest once backfill windows finish, keeping latest untouched."""
        with tempfile.TemporaryDirectory() as tmp:
            invs = Path(tmp) / "invs"
            inv = invs / "inv-net-1"
            jid = "network-20261215-010101"
            nd = inv / "network" / jid
            pull = nd / "pull"
            pull.mkdir(parents=True)
            (inv / "jobs" / jid).mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({
                "id": "inv-net-1", "name": "Net", "earliest": str(T_DEC01), "latest": str(T_DEC15),
            }), encoding="utf-8")
            (inv / "jobs" / jid / "job.json").write_text(json.dumps({
                "id": jid, "kind": "network", "title": "Shop", "status": "done", "steps": [],
                "meta": {"base": "index=web", "chunk": "1d", "earliest": str(T_DEC01), "latest": str(T_DEC15)},
            }), encoding="utf-8")
            (nd / "query.spl").write_text("index=web", encoding="utf-8")
            (nd / "stream.db").write_bytes(b"")
            orig_windows = [
                {"n": 1, "earliest": T_DEC05, "latest": T_DEC15, "state": "done", "outcome": "complete"},
                {"n": 2, "earliest": T_DEC01, "latest": T_DEC05, "state": "done", "outcome": "complete"},
            ]
            (pull / "manifest.json").write_text(json.dumps({
                "query": "index=web", "earliest": T_DEC01, "latest": T_DEC15, "chunk": "1d",
                "windows": orig_windows,
            }), encoding="utf-8")

            # 1) Already covered date -> no-op
            noop = splunk_export.extend_manifest_backwards(pull, earliest=str(T_DEC05))
            self.assertTrue(noop.get("already_covered"))
            self.assertEqual(noop["added"], 0)

            # 2) Extend backwards to T_NOV01 (30 days of 1d chunks) -> appends 30 pending windows [Nov 1, Dec 1)
            res = splunk_export.extend_manifest_backwards(pull, earliest=str(T_NOV01), chunk="1d")
            self.assertEqual(res["added"], 30)
            self.assertEqual((res["earliest"], res["latest"]), (T_NOV01, T_DEC01))
            m1 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            # Original done windows & original latest untouched; manifest['earliest'] not prematurely widened
            self.assertEqual(m1["windows"][:2], orig_windows)
            self.assertEqual(m1["earliest"], T_DEC01)
            self.assertEqual(m1["latest"], T_DEC15)
            added_ws = m1["windows"][2:]
            self.assertEqual([w["n"] for w in added_ws], list(range(3, 33)))
            self.assertEqual(max(w["latest"] for w in added_ws), T_DEC01)
            self.assertEqual(min(w["earliest"] for w in added_ws), T_NOV01)

            # 3) While pending, a NEW earlier request (T_OCT15) is REFUSED
            with self.assertRaises(RuntimeError):
                splunk_export.extend_manifest_backwards(pull, earliest=str(T_OCT15))

            # 4) Restart-safe pending state read from manifest.json via get_investigation
            with mock.patch.object(wb.core, "INV_ROOT", invs):
                page = wb.get_investigation("inv-net-1")
                n_item = page["network"][0]
                self.assertEqual(n_item["extend_pending"]["earliest"], T_NOV01)
                self.assertEqual(n_item["extend_pending"]["latest"], T_DEC01)
                self.assertEqual(n_item["extend_pending"]["remaining"], 30)

                # Workbench refuses new earlier extend, but accepts "Finish the earlier backfill" (earliest=None)
                with self.assertRaises(RuntimeError):
                    wb.extend_network("inv-net-1", jid, earliest=str(T_OCT15))
                spawned = []
                with mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                     mock.patch.object(wb.jobs, "_spawn", side_effect=lambda p: spawned.append(p)):
                    j2 = wb.extend_network("inv-net-1", jid)
                self.assertEqual(len(spawned), 1)
                self.assertTrue(j2.startswith("reanalysis-"))
            # No duplicate windows were added by resume
            self.assertEqual(len(json.loads((pull / "manifest.json").read_text(encoding="utf-8"))["windows"]), 32)

            # 5) Once all added windows reach done, finalize_backfill advances earliest to T_NOV01 keeping latest=T_DEC15
            m2 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            for w in m2["windows"]:
                w["state"] = "done"
                w["outcome"] = "complete"
            (pull / "manifest.json").write_text(json.dumps(m2), encoding="utf-8")
            self.assertTrue(splunk_export.finalize_backfill(pull))
            m3 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual((m3["earliest"], m3["latest"]), (T_NOV01, T_DEC15))
            self.assertIsNone(splunk_export.pending_backfill_state(pull))

    def test_network_extend_refused_for_unfinished_original_run(self):
        """An unfinished original network run (not all windows done) must NOT enter backward extension."""
        with tempfile.TemporaryDirectory() as tmp:
            invs = Path(tmp) / "invs"
            inv = invs / "inv-net-inc"
            jid = "network-20261215-020202"
            nd = inv / "network" / jid
            pull = nd / "pull"
            pull.mkdir(parents=True)
            (inv / "jobs" / jid).mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({
                "id": "inv-net-inc", "name": "Net Inc", "earliest": str(T_DEC01), "latest": str(T_DEC15),
            }), encoding="utf-8")
            (inv / "jobs" / jid / "job.json").write_text(json.dumps({
                "id": jid, "kind": "network", "title": "Shop", "status": "failed", "steps": [],
                "meta": {"base": "index=web", "chunk": "1d", "earliest": str(T_DEC01), "latest": str(T_DEC15)},
            }), encoding="utf-8")
            (nd / "query.spl").write_text("index=web", encoding="utf-8")
            (nd / "stream.db").write_bytes(b"")
            (pull / "manifest.json").write_text(json.dumps({
                "query": "index=web", "earliest": T_DEC01, "latest": T_DEC15, "chunk": "1d",
                "windows": [
                    {"n": 1, "earliest": T_DEC05, "latest": T_DEC15, "state": "done", "outcome": "complete"},
                    {"n": 2, "earliest": T_DEC01, "latest": T_DEC05, "state": "failed", "notes": []},
                ],
            }), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                splunk_export.extend_manifest_backwards(pull, earliest=str(T_NOV01))
            with mock.patch.object(wb.core, "INV_ROOT", invs):
                page = wb.get_investigation("inv-net-inc")
                self.assertFalse(page["network"][0]["can_extend"])
                self.assertIsNone(page["network"][0]["extend_pending"])

    def test_network_real_exporter_stream_backfill_commit_fail_and_retry_resume(self):
        """Drive the REAL splunk_export._run + network_stream.stream against a fake Splunk service:
        verifies normal window dict shape (including notes=[]), download + NetworkSink commit,
        real failure/retry handling, restart-safe pending resume, and finalization with zero double-counting."""
        from voyager import network_stream

        class _FakeResp:
            def __init__(self, rows):
                self._rows = list(rows)
                self.text = "\n".join(json.dumps({"result": r}) for r in rows) + ("\n" if rows else "")

            def json(self):
                return {"results": self._rows}

        class _FakeSplunkClient:
            default_app = "search"

            def __init__(self, fail_bounds=None):
                self.fail_bounds = set(fail_bounds or ())
                self.jobs = {}
                self.created = []
                self._seq = 0

            def find_jobs(self, marker):
                return []

            def create(self, app, query, earliest, latest, ttl, level="fast", marker=None):
                self._seq += 1
                sid = f"sid_{self._seq}"
                lo, hi = int(earliest), int(latest)
                self.created.append((lo, hi))
                failed = (lo, hi) in self.fail_bounds
                rows = [] if failed else [{
                    "site": "shop.example",
                    "uri_path": f"/search_{lo}",
                    "uri_query": "q=1' OR '1'='1",
                    "count": "3",
                    "et": str(lo + 60),
                    "lt": str(lo + 120),
                    "src": "198.51.100.77",
                    "status": "200",
                    "action": "allowed",
                }]
                self.jobs[sid] = {"lo": lo, "hi": hi, "failed": failed, "rows": rows}
                return sid

            def job(self, sid):
                j = self.jobs.get(sid)
                if not j:
                    return None
                if j["failed"]:
                    return {"isDone": True, "isFailed": True, "dispatchState": "FAILED",
                            "messages": [{"type": "ERROR", "text": "simulated search error"}]}
                return {"isDone": True, "isFailed": False, "dispatchState": "DONE",
                        "resultCount": len(j["rows"]), "eventCount": len(j["rows"]),
                        "diskUsage": 0, "messages": []}

            def results_page(self, sid, app, offset, count, fmt, endpoint):
                j = self.jobs[sid]
                if int(offset) > 0:
                    return None
                return _FakeResp(j["rows"])

            def control(self, sid, action, **extra):
                return True, ""

        with tempfile.TemporaryDirectory() as tmp:
            nd = Path(tmp) / "network" / "network-real-1"
            pull = nd / "pull"
            sp = _FakeSplunkClient()

            # Use max_attempts=1 and poll=0 so failure hits failed state cleanly without slow sleeps
            orig_run_pull = network_stream.run_pull

            def fast_run_pull(sess, query, out_dir, earliest, latest, sink, **kw):
                kw["poll"] = 0
                se, client = sess
                args = argparse.Namespace(
                    query=query, out_dir=str(out_dir), earliest=str(earliest), latest=str(latest),
                    chunk=kw.get("chunk"), app=kw.get("app"), format="jsonl",
                    max_jobs=1, quota_mb=0, poll=0, job_ttl=600, max_attempts=1,
                    page_size=1000, search_level="fast", accept_incomplete=False,
                    keep_jobs=True, merge=False, no_pack=True, mask=None, windows=None,
                    oldest_first=False, grow=False, max_chunk="1d",
                )
                try:
                    se._run(args, client, sink)
                    return 0
                except SystemExit as e:
                    return e.code if isinstance(e.code, int) else 1

            with mock.patch.object(network_stream, "session", return_value=(splunk_export, sp)), \
                 mock.patch.object(network_stream, "run_pull", side_effect=fast_run_pull), \
                 mock.patch.object(network_stream, "refresh", return_value=None):
                # 1) Initial finished network stream over [T_DEC01, T_DEC15)
                rc0 = network_stream.stream(nd, "index=web", str(T_DEC01), str(T_DEC15), chunk="14d", poll=0)
                self.assertEqual(rc0, 0)
                m0 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(len(m0["windows"]), 1)
                self.assertEqual(m0["windows"][0]["state"], "done")
                plan_keys = set(splunk_export._new_window(1, T_DEC01, T_DEC15).keys())

                # 2) Extend backwards to T_NOV01 with 15d chunk -> 2 windows:
                #    n=2 [T_NOV16, T_DEC01) and n=3 [T_NOV01, T_NOV16)
                t_nov16 = T_DEC01 - 15 * 86400
                ext = splunk_export.extend_manifest_backwards(pull, earliest=str(T_NOV01), chunk="15d")
                self.assertEqual(ext["added"], 2)
                m_ext = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
                for w in m_ext["windows"][1:]:
                    self.assertEqual(set(w.keys()), plan_keys, "backfill windows must match plan() exact dict shape")
                    self.assertEqual(w["notes"], [])

                # 3) Drive real exporter where n=2 succeeds and n=3 FAILS
                sp.created.clear()
                sp.fail_bounds = {(T_NOV01, t_nov16)}
                rc1 = network_stream.stream(nd, "index=web", str(T_NOV01), str(T_DEC15), chunk="15d", poll=0)
                self.assertEqual(rc1, 2)
                self.assertEqual(sp.created, [(t_nov16, T_DEC01), (T_NOV01, t_nov16)])

                # Verify fresh from manifest.json: n=2 committed & done, n=3 failed, earliest STILL T_DEC01,
                # pending_backfill reports remaining=1, and a new earlier request T_OCT15 is refused
                m_mid = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(m_mid["earliest"], T_DEC01)
                self.assertEqual(m_mid["latest"], T_DEC15)
                self.assertEqual(m_mid["windows"][1]["state"], "done")
                self.assertEqual(m_mid["windows"][1]["outcome"], "complete")
                self.assertEqual(m_mid["windows"][2]["state"], "failed")
                pb = splunk_export.pending_backfill_state(pull)
                self.assertEqual(pb, {"earliest": T_NOV01, "latest": T_DEC01, "remaining": 1, "total": 2,
                                      "direction": "earlier"})
                with self.assertRaises(RuntimeError):
                    splunk_export.extend_manifest_backwards(pull, earliest=str(T_OCT15))

                # 4) Resume via extend_manifest_backwards(earliest=None) and re-run real stream (n=3 now succeeds)
                res_resume = splunk_export.extend_manifest_backwards(pull, earliest=None)
                self.assertTrue(res_resume["resumed"])
                sp.created.clear()
                sp.fail_bounds = set()
                rc2 = network_stream.stream(nd, "index=web", str(T_NOV01), str(T_DEC15), chunk="15d", poll=0)
                self.assertEqual(rc2, 0)
                # ONLY the failed window n=3 was queried on retry (n=1 and n=2 were never re-queried!)
                self.assertEqual(sp.created, [(T_NOV01, t_nov16)])

                # Finalized manifest: earliest == T_NOV01, latest == T_DEC15, pending cleared
                m_fin = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual((m_fin["earliest"], m_fin["latest"]), (T_NOV01, T_DEC15))
                self.assertIsNone(splunk_export.pending_backfill_state(pull))
                # stream.db has all 3 windows committed once each, site_count = 3*3 = 9 requests (no double-counting)
                con = sqlite3.connect(str(nd / "stream.db"))
                try:
                    pws = sorted(r[0] for r in con.execute("SELECT n FROM pull_window"))
                    self.assertEqual(pws, [1, 2, 3])
                    reqs = con.execute("SELECT requests FROM site_count WHERE site='shop.example'").fetchone()[0]
                    self.assertEqual(reqs, 9)
                finally:
                    con.close()

    def test_extend_entities_update_meta_deferred_until_clean_success(self):
        """update_meta=True persists investigation-wide intent on disk so resuming via the actual UI empty
        payload `{}` after a restart still updates investigation.json earliest upon clean completion, while
        never advancing before success, when all skipped, or for per-search-only backfills and their resumes."""
        import sys as _sys

        def _run_job_argv(argv, fake_sp):
            i = argv.index("voyager.pivot_graph") + 1
            with mock.patch.object(_sys, "argv", ["pivot_graph.py"] + argv[i:]), \
                 mock.patch.object(pg, "run_export", side_effect=fake_sp):
                pg.main()

        with tempfile.TemporaryDirectory() as tmp:
            invs = Path(tmp) / "invs"
            inv = invs / "inv-meta-1"
            ed = inv / "entities"
            inv.mkdir(parents=True)
            inv_p = inv / "investigation.json"
            inv_p.write_text(json.dumps({
                "id": "inv-meta-1", "name": "Meta", "earliest": str(T_DEC01), "latest": str(T_DEC15),
            }), encoding="utf-8")

            events = _sample_events() + [
                {"t": T_OCT15 + 3600, "index": "net", "sourcetype": "fw:traffic", "host": "fw01.example",
                 "raw": "oct hit src=198.51.100.41 dst=192.0.2.15", "vals": ["198.51.100.41"]},
            ]
            fake = _FakeSplunk(events)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41"], T_DEC01, T_DEC15))

            # 1) Calling wb.extend_entities(..., update_meta=True) passes --update-inv-earliest and does NOT
            #    modify investigation.json before the job runs
            spawned = []
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=lambda p: spawned.append(p)):
                jid1 = wb.extend_entities("inv-meta-1", earliest=str(T_NOV01), update_meta=True)
            job1 = json.loads((inv / "jobs" / jid1 / "job.json").read_text(encoding="utf-8"))
            argv1 = job1["steps"][0]["argv"]
            self.assertIn("--update-inv-earliest", argv1)
            self.assertEqual(json.loads(inv_p.read_text(encoding="utf-8"))["earliest"], str(T_DEC01))
            # Mark job1 done so next wb.extend_entities isn't blocked by mock-spawned queued job
            job1["status"] = "failed"
            (inv / "jobs" / jid1 / "job.json").write_text(json.dumps(job1), encoding="utf-8")

            # 2) When all teams are skipped (unrecorded legacy), investigation.json stays unchanged
            case = pg.case_load(ed)
            gid = case["seeds"][0]["group"]
            saved_search = dict(case["seeds"][0]["search"])
            case["seeds"][0].pop("search", None)
            case["groups"][gid].pop("search", None)
            pg.case_save(ed, case)
            _run_job_argv(argv1, fake)
            self.assertEqual(json.loads(inv_p.read_text(encoding="utf-8"))["earliest"], str(T_DEC01))

            # 3) Restore saved search, run argv1 failing midway -> investigation.json stays T_DEC01,
            #    pending backfill persists update_inv_earliest=True in case.json on disk
            case = pg.case_load(ed)
            case["seeds"][0]["search"] = dict(saved_search)
            case["groups"][gid]["search"] = dict(saved_search)
            pg.case_save(ed, case)
            fail_raw = True
            fake_fail = _FakeSplunk(events, fail_if=lambda r: fail_raw and not r["stage1"])
            with self.assertRaises(SystemExit) as cm:
                _run_job_argv(argv1, fake_fail)
            self.assertEqual(cm.exception.code, 1)
            self.assertEqual(json.loads(inv_p.read_text(encoding="utf-8"))["earliest"], str(T_DEC01))
            # Fresh read of case.json (simulating restart): pending visible & update_inv_earliest persisted
            case_disk = pg.case_load(ed)
            self.assertTrue(case_disk["seeds"][0]["extra_groups"][0].get("update_inv_earliest"))
            self.assertIsNotNone(wb.extend_info(ed)["pending"])

            # 4) Drive the ACTUAL UI empty resume payload `{}` (`wb.extend_entities("inv-meta-1")`, NO update_meta!)
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=lambda p: spawned.append(p)):
                jid_res = wb.extend_entities("inv-meta-1")
            job_res = json.loads((inv / "jobs" / jid_res / "job.json").read_text(encoding="utf-8"))
            argv_res = job_res["steps"][0]["argv"]
            self.assertNotIn("--earliest", argv_res)
            self.assertNotIn("--update-inv-earliest", argv_res)
            job_res["status"] = "done"
            (inv / "jobs" / jid_res / "job.json").write_text(json.dumps(job_res), encoding="utf-8")

            fail_raw = False
            _run_job_argv(argv_res, fake_fail)
            meta_after = json.loads(inv_p.read_text(encoding="utf-8"))
            self.assertEqual(meta_after["earliest"], str(T_NOV01),
                             "resuming via actual UI `{}` payload must honor persisted investigation-wide intent")
            self.assertEqual(meta_after["latest"], str(T_DEC15))
            self.assertIsNone(wb.extend_info(ed)["pending"])

            # 5) Per-search-only backfill (naming values, even if update_meta=True) MUST NEVER set or inherit
            #    update_inv_earliest, and resuming it via `{}` MUST leave investigation.json untouched!
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=lambda p: spawned.append(p)):
                jid_per = wb.extend_entities("inv-meta-1", earliest=str(T_OCT15),
                                             values=["198.51.100.41"], update_meta=True)
            job_per = json.loads((inv / "jobs" / jid_per / "job.json").read_text(encoding="utf-8"))
            argv_per = job_per["steps"][0]["argv"]
            self.assertNotIn("--update-inv-earliest", argv_per)
            job_per["status"] = "failed"
            (inv / "jobs" / jid_per / "job.json").write_text(json.dumps(job_per), encoding="utf-8")

            fail_raw = True
            with self.assertRaises(SystemExit):
                _run_job_argv(argv_per, fake_fail)
            # Persisted per-search backfill must NOT have update_inv_earliest
            case_per = pg.case_load(ed)
            per_eg = next(eg for eg in case_per["seeds"][0]["extra_groups"] if not eg.get("done"))
            self.assertFalse(per_eg.get("update_inv_earliest"))

            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=lambda p: spawned.append(p)):
                jid_per_res = wb.extend_entities("inv-meta-1")
            job_per_res = json.loads((inv / "jobs" / jid_per_res / "job.json").read_text(encoding="utf-8"))
            argv_per_res = job_per_res["steps"][0]["argv"]
            job_per_res["status"] = "done"
            (inv / "jobs" / jid_per_res / "job.json").write_text(json.dumps(job_per_res), encoding="utf-8")

            fail_raw = False
            _run_job_argv(argv_per_res, fake_fail)
            # Search itself extended to T_OCT15, but investigation.json["earliest"] MUST stay T_NOV01!
            self.assertEqual(pg.case_load(ed)["seeds"][0]["search"]["earliest"], T_OCT15)
            meta_final = json.loads(inv_p.read_text(encoding="utf-8"))
            self.assertEqual(meta_final["earliest"], str(T_NOV01),
                             "per-search backfill and its `{}` resume must leave investigation.json untouched")
            self.assertEqual(meta_final["latest"], str(T_DEC15))

    def test_delete_entities_and_ui_route_hooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            invs = Path(tmp) / "invs"
            inv = invs / "inv-del-ext"
            ed = inv / "entities"
            inv.mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({
                "id": "inv-del-ext", "name": "Del Ext", "earliest": str(T_DEC01), "latest": str(T_DEC15),
            }), encoding="utf-8")
            with mock.patch.object(pg, "run_export", side_effect=_FakeSplunk(_sample_events())):
                pg.cmd_seeds(_seed_args(ed, ["198.51.100.41"], T_DEC01, T_DEC15))
                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
            gids = pg.seed_all_groups(pg.case_load(ed)["seeds"][0])
            self.assertEqual(len(gids), 2)
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.entities, "_report_job", return_value=None):
                wb.delete_entities("inv-del-ext", values=["198.51.100.41"])
            for g in gids:
                self.assertFalse((ed / "groups" / g).exists())
            self.assertEqual(pg.case_load(ed)["groups"], {})

        root = Path(__file__).resolve().parent.parent
        tpl = (root / "app" / "templates" / "investigation.html").read_text(encoding="utf-8")
        js = "\n".join((root / "app" / "static" / "js" / f).read_text(encoding="utf-8")
                       for f in ("workbench_inv.js", "workbench_inv_findings.js"))
        rt = (root / "app" / "routes" / "workbench.py").read_text(encoding="utf-8")
        self.assertIn('id="r-save-extend"', tpl)
        self.assertIn('id="em-extend"', tpl)
        self.assertIn("/entities/extend", js)
        self.assertIn("/extend", rt)
        self.assertIn("data-extend-finish", js)
        self.assertIn("data-ext-net", js)
        self.assertIn("data-ext-net-finish", js)
        self.assertIn("Finish the earlier backfill", js)
        self.assertIn("/api/inv/<slug>/network/<jid>/extend", rt)


if __name__ == "__main__":
    unittest.main()
