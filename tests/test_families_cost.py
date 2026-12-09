"""Stage 10.2 (V9): every family together stays within about 60 microseconds per event on the fixtures. Every
fixture is invented (documentation addresses, example domains)."""
import gc
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_families import FIX, events  # noqa: E402
from voyager import families  # noqa: E402
from voyager.sources.shape import detect_format, fields  # noqa: E402

BUDGET_US = 60.0


def per_event_us(evs) -> float:
    """Microseconds per event the family parsers add to a profile: the format, key pairs and template are the
    profile's own (it computes them for every event anyway), so they are made before the clock starts. As timeit
    does, the best of twenty runs (load only ever adds time) with the cyclic collector off (it would collect the
    heap of every earlier test), so a busy machine or a long test session does not fail the check."""
    prepared = []
    for e in evs:
        raw = e["_raw"].strip()
        fmt = detect_format(raw)
        tmpl = families.lazy_template(raw, fmt)
        tmpl()
        prepared.append((raw, fmt, fields(raw, fmt), tmpl))
    best = None
    enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(20):
            s = families.Sampler()
            t = time.perf_counter()
            for raw, fmt, pairs, tmpl in prepared:
                s.add(raw, fmt, pairs, tmpl)
            dt = time.perf_counter() - t
            best = dt if best is None else min(best, dt)
    finally:
        if enabled:
            gc.enable()
    return best / len(prepared) * 1e6


class CostTest(unittest.TestCase):
    """V9: the cost of reading an event with every family, over every family fixture."""

    def test_every_family_within_budget(self):
        evs = [e for p in sorted(FIX.glob("*.log")) for e in events(p.name)]
        self.assertGreater(len(evs), 20)
        evs = evs * max(1, 3000 // len(evs))
        us = per_event_us(evs)
        print(f"\nV9: {us:.1f} us per event over {len(evs)} events, {len(families.FAMILIES)} families")
        self.assertLess(us, BUDGET_US)


if __name__ == "__main__":
    unittest.main()
