"""Command family timing and rarity shared by evidence, sampling and assessment."""
from array import array
from collections import defaultdict
import math
import statistics

from .command_spool import Variants, volume


class _TimingAcc:
    """Streaming timing accumulator: never drops exact first/last or late timestamps."""

    def __init__(self):
        self.first_t = None
        self.last_t = None
        self.count = 0
        self._samples = array("d")

    def add(self, t):
        if t is None:
            return
        ft = float(t)
        self.count += 1
        self.first_t = ft if self.first_t is None else min(self.first_t, ft)
        self.last_t = ft if self.last_t is None else max(self.last_t, ft)
        # Decimating timestamps multiplies apparent intervals. Keep one float per proof.
        self._samples.append(ft)

    def summary(self) -> dict:
        if self.count == 0 or self.first_t is None:
            return {"first_t": None, "last_t": None, "span_s": 0.0, "periodicity": "unknown", "cadence": "no timestamps"}
        span_s = max(0.0, self.last_t - self.first_t)
        if self.count < 2:
            return {"first_t": self.first_t, "last_t": self.last_t, "span_s": 0.0, "periodicity": "single", "cadence": "single observation"}
        clean = sorted(self._samples)
        nonzero = [clean[i] - clean[i - 1] for i in range(1, len(clean)) if clean[i] > clean[i - 1]]
        if not nonzero:
            return {"first_t": self.first_t, "last_t": self.last_t, "span_s": round(span_s, 1),
                    "periodicity": "burst", "cadence": f"burst ({self.count} at same second)"}
        med = statistics.median(nonzero)
        in_band = sum(1 for d in nonzero if abs(d - med) <= max(5.0, 0.35 * med))
        if self.count >= 3 and med >= 10.0 and (in_band / len(nonzero)) >= 0.7:
            periodicity = "periodic"
            if med >= 3600:
                cadence = f"~every {med / 3600:.1f}h (periodic)"
            elif med >= 60:
                cadence = f"~every {med / 60:.1f}m (periodic)"
            else:
                cadence = f"~every {med:.0f}s (periodic)"
        elif span_s <= 60.0 and self.count >= 3:
            periodicity = "burst"
            cadence = f"burst ({self.count} in {int(math.ceil(span_s)) or 1}s)"
        else:
            periodicity = "irregular"
            cadence = f"irregular ({self.count} over {int(math.ceil(span_s))}s)"
        return {
            "first_t": self.first_t,
            "last_t": self.last_t,
            "span_s": round(span_s, 1),
            "median_interval_s": round(med, 1),
            "periodicity": periodicity,
            "cadence": cadence,
        }


def _cohort(g):
    return g['executable'], g['host'], g['caller'], g['linked']


def _baselines(groups):
    # Count observations, not templates: a large family of unique arguments
    # must not look rare simply because it has no repeated variant.
    peaks, one_offs = defaultdict(int), defaultdict(int)
    for g in groups:
        key = _cohort(g)
        peaks[key] = max(peaks[key], g['_dominant'])
        if g['_dominant'] == 1:
            one_offs[key] += volume(g)
    return peaks, one_offs


def _limit(peak):
    return max(1, peak // 5) if peak >= 3 else 0


def _candidates(variants, limit):
    # Read only the ranked index for spooled groups, not the command bodies.
    if isinstance(variants, Variants):
        yield from variants.db.execute('SELECT vol,first_t,vid FROM variants WHERE gid=? AND vol<=?',
                                       (variants.gid, limit))
    else:
        for v in variants:
            if volume(v) <= limit:
                yield volume(v), v['_timing'].first_t, v['variant_id']


def _rarity(g, variants, peak, one_offs):
    """One witness for an uncommon family or uncommon tail; bulk variation is context only."""
    total, own = volume(g), g['_dominant']
    cross = total <= _limit(peak) and one_offs <= _limit(peak)
    if not cross and own == 1 and peak >= 3:
        return None, (f'{total:,} one-off variant(s) in this family; {one_offs:,} observations across one-off '
                      f'families beside a command seen {peak:,} times.')
    limit = total if cross else _limit(own)
    if not limit:
        return None, ''
    count = occurrences = singles = 0
    first = None
    for n, t, vid in _candidates(variants, limit):
        count += 1
        occurrences += n
        singles += n == 1
        key = (t is None, t or 0, vid)
        if first is None or key < first:
            first = key
    if not count:
        return None, ''
    if occurrences > limit:
        return None, (f'{count:,} low-frequency variants ({singles:,} one-off) account for {occurrences:,} '
                      f'observations against a family baseline of {own:,}; not rare together.')
    basis = 'another command for the same executable, host and caller' if cross else 'this family’s dominant command'
    return first[2], (f'Rare command variation: {count:,} variant(s) seen {occurrences:,} time(s) together '
                      f'vs {peak if cross else own:,} for {basis}.')


def _finalize_groups(state):
    peaks, one_offs = _baselines(state["groups"].values())
    variants_by_id = state["variants"]
    groups_out = []

    for g_id, g in state["groups"].items():
        if state["db"] is not None:
            v_list = Variants(state["db"], g_id)
        else:
            v_list = [variants_by_id[vid] for vid in g["_variant_ids"]]
            v_list.sort(key=lambda x: (-volume(x), x["_timing"].first_t is None,
                                       x["_timing"].first_t or 0.0, x["variant_id"]))
        key = _cohort(g)
        witness, note = _rarity(g, v_list, peaks[key], one_offs[key])
        suspicious = 0
        incomplete = False
        changes, exceptions = [], []

        for idx, v in enumerate(v_list):
            if state["db"] is not None:
                clock = _TimingAcc()
                for t, in state["db"].execute('SELECT observed FROM proof WHERE variant=?', (v["variant_id"],)):
                    clock.add(t)
            else:
                clock = v.pop("_timing")
            t_info = clock.summary()
            suspicious += int(v["suspicious"])
            incomplete |= v["scan_incomplete"]
            if isinstance(v["instances"], dict):
                v["instances"] = sorted(v["instances"].values(), key=lambda x: (x["launch_t"] is None, x["launch_t"] or 0, x["instance_id"]))
            for inst in v["instances"]:
                v["process_instances"] += int(inst["is_launch"])
                v["same_event_proofs"] += int(inst["how"] == "same event")
            v["explicit_ids"] = sorted(v["explicit_ids"])
            v["first_t"] = t_info["first_t"]
            v["last_t"] = t_info["last_t"]
            v["timing"] = t_info
            vol = volume(v)
            is_rare = v["variant_id"] == witness
            if is_rare:
                v["is_exception"] = True
                exceptions.append(v["variant_id"])
            if state["db"] is not None:
                variants_by_id.finish(v)
            if idx > 0 and (state["db"] is None or g["linked"] or is_rare or v["suspicious"]):
                changes.append(f"variant {v['variant_id']} ({vol}x)")

        timing = g["_timing"].summary()
        groups_out.append({
            "group_id": g_id,
            "executable": g["executable"],
            "template": g["template"],
            "host": g["host"],
            "caller": g["caller"],
            "supplied_identities": sorted(g["supplied_identities"]),
            "destination": g["destination"],
            "provenance": sorted(g["provenances"]),
            "linked": g["linked"],
            "observed_outcome": g["observed_outcome"],
            "attempts": g["attempts"],
            "executions": g["executions"],
            "records": g["records"],
            "witnesses": sorted(g["witnesses"]),
            "precision_pairs": g["precision_pairs"],
            "process_instances": len(g["_launch_instances"]),
            "same_event_proofs": len(g["_same_event"]),
            "distinct_commands": len(g["_fps"]),
            "dominant_volume": g["_dominant"],
            "rarity_note": note,
            "scan_incomplete": incomplete,
            "suspicious_variants": suspicious,
            "exception_variants": len(exceptions),
            "first_t": timing["first_t"],
            "last_t": timing["last_t"],
            "span_s": timing["span_s"],
            "periodicity": timing["periodicity"],
            "cadence": timing["cadence"],
            "changes": changes,
            "exceptions": exceptions,
            "explicit_ids": sorted(g["explicit_ids"]),
            "variants": v_list,
        })

    groups_out.sort(key=lambda x: (-x["suspicious_variants"], -x["exception_variants"],
                                   -volume(x), x["group_id"]))
    return groups_out
