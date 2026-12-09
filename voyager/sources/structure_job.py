"""
Q7: profile the raw logs an investigation already holds into anonymised structure reports, one per sourcetype.

    python voyager/sources/structure_job.py --inv DIR --data-dir DATA [--key-words "w1 w2"]

No Splunk search runs and nothing leaves the computer: each report goes to the outbox in DATA/sources/sources.db
(pending, or blocked when the final leak check finds a sample value or real name in it). Memory: one running
profile per sourcetype; the sample values for the leak check go to a temporary on-disk SQLite table.
"""
import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT))   # U1: a Release 4 jobrun starts this by path; remove after Release 4.1

from voyager.sources import github, saved  # noqa: E402
from voyager.sources.anonymise import Blocked, ValueSet, anonymised_body  # noqa: E402
from voyager.sources.shape import Profile  # noqa: E402
from voyager.sources.store import open_sources, shape_hash  # noqa: E402

NAME_FIELDS = ("index", "sourcetype", "source", "host")


def main(argv=None, log=print):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--inv", required=True)
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--key-words", default="", help="the owner's extra generic key words (shape_key_words)")
    github.add_post_args(ap)
    a = ap.parse_args(argv)
    extra = set(a.key_words.lower().split())

    for jid in saved.skipped_jobs(a.inv):
        log(f"skipped network job {jid}: it keeps aggregated rows, not raw events")
    profiles, names, values, errors, per_shape = {}, set(), ValueSet(Path(a.data_dir) / "sources"), [], set()
    t0, n = time.time(), 0
    try:
        for ev in saved.saved_events(a.inv, errors, per_shape):
            st = str(ev.get("sourcetype") or "unknown")
            p = profiles.get(st)
            if p is None:
                p = profiles[st] = Profile()
            for _, v in p.add(ev):
                values.add(v)
            for f in NAME_FIELDS:
                if ev.get(f):
                    names.add(str(ev[f]))
            n += 1
            if n % 50_000 == 0:
                log(f"{n} events read")
        for folder, err in errors:
            log(f"could not read the saved folder {folder} ({err}); its remaining events were skipped")
        if not n:
            log("no saved raw events in this investigation (entity-mapper searches keep them)")
            return 0
        log(f"{n} events of {len(profiles)} sourcetypes read in {time.time() - t0:.0f} s")

        store = open_sources(a.data_dir)
        counts = {"pending": 0, "blocked": 0, "unchanged": 0}
        try:
            for st, p in sorted(profiles.items()):
                ps = store.pseudonym("sourcetype", st)
                prof = p.to_dict()
                if st in per_shape:                       # Stage 4.3 pulls keep a few events per shape, not all
                    prof["per_shape"] = True
                try:
                    body, status, reason = anonymised_body(ps, prof, None, values, names, extra), "pending", ""
                except Blocked as b:
                    body, status = "", "blocked"
                    reason = "the leak check found a sample " + " and a ".join(b.categories) + " in the report"
                eid = store.queue(ps, "sourcetype", body, shape_hash(prof), status, reason, prof, "saved")
                counts["unchanged" if eid is None else status] += 1
                log(f"{ps}: {prof['events']} events, {len(prof['keys'])} keys -> "
                    f"{'unchanged' if eid is None else status}")
        finally:
            store.close()
        log(f"outbox: {counts['pending']} ready to review, {counts['blocked']} blocked, "
            f"{counts['unchanged']} unchanged." + ("" if a.post else " Nothing was sent: see the Sources page."))
        github.post_after_job(a, log)
        return 0
    finally:
        values.close()


if __name__ == "__main__":
    sys.exit(main())
