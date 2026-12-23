"""Merge older and compact kind histories and answer profile queries at their own cutoffs."""
from __future__ import annotations

import heapq
import itertools
import sys
from collections import defaultdict
from operator import itemgetter

from voyager import kinds

from .origins import _split_source
from .thresholds import SEQUENCE_MIN_PRIOR_TRANSITIONS


def _ranges(con, tables, max_cut, subjects, covered):
    """Discover existing primary-key ranges, not a product of every pull and every subject.

    Inactive entities still establish run coverage. Group on stored spellings before folding case:
    several tags, spellings and both storage formats can contribute to one entity's minute.
    """
    parts = defaultdict(list)
    if "ent_kind_bin" in tables:
        for run, tag, low in con.execute(
            "SELECT run, tag, low FROM ent_kind_bin WHERE b < ? AND n > 0 AND low != '' AND sig != '' "
            "GROUP BY run, tag, low", (max_cut,)
        ):
            if run:
                covered.add(run)
            entity = low.strip().lower()
            if entity in subjects:
                parts[entity, run].append((run, tag, low))
    if "seq_bin" in tables:
        pairs = {i: run for i, run in con.execute("SELECT id, run FROM seq_pair") if run}
        for pair, low_id, low in con.execute(
            "SELECT x.pair, x.low, l.low FROM seq_bin x JOIN seq_low l ON l.id = x.low "
            "JOIN seq_sig s ON s.id = x.sig WHERE x.b < ? AND x.n > 0 AND l.low != '' AND s.sig != '' "
            "GROUP BY x.pair, x.low", (max_cut,)
        ):
            run = pairs.get(pair)
            if run:
                covered.add(run)
                entity = low.strip().lower()
                if entity in subjects:
                    parts[entity, run].append((pair, low_id))
    return parts


def _rows(con, part, cut, known):
    if len(part) == 3:
        # Legacy key ends in (sig, b): only the current range needs a file-backed sort.
        for b, sig in con.execute("SELECT b, sig FROM ent_kind_bin WHERE run = ? AND tag = ? AND low = ? "
                                  "AND b < ? AND n > 0 AND sig != '' ORDER BY b", (*part, cut)):
            yield b, kinds.same(sig)
        return
    text = con.cursor()
    for b, sid in con.execute("SELECT b, sig FROM seq_bin WHERE pair = ? AND low = ? AND b < ? AND n > 0 ORDER BY b",
                              (*part, cut)):
        same = known.get(sid)
        if same is None:
            row = text.execute("SELECT sig FROM seq_sig WHERE id = ?", (sid,)).fetchone()
            same = known[sid] = sys.intern(kinds.same(row[0])) if row and row[0] else ""
        if same:
            yield b, same


def _matches(scope, run, label):
    if not scope or run.lower() == scope.lower():
        return True
    idx, st = _split_source(scope)
    return _split_source(label) == (idx.lower(), st.lower())


def _fold(rows, entity, run, cuts, questions, out):
    """Answer before consuming the cutoff minute. Only the diagnostic scan requests all transitions."""
    previous = set()
    count = 0
    ci = 0
    predecessors = {sig: set() for group in questions.values() for _, sigs in group for sig in sigs}
    flags = out["sequence_flags"]

    def answer(cut):
        if not questions:
            key = entity, run, cut
            if previous:
                out["ent_kind_last_sigs"][key] = previous
            out["ent_kind_trans_cnt"][key] = count
        elif count >= SEQUENCE_MIN_PRIOR_TRANSITIONS:
            for i, sigs in questions[cut]:
                # Across matching runs, measured and novel are both existential.
                if flags.get(i) != (True, True):
                    flags[i] = True, any(not previous.issubset(predecessors[s]) for s in sigs)

    for minute, group in itertools.groupby(rows, key=itemgetter(0)):
        while ci < len(cuts) and cuts[ci] <= minute:
            answer(cuts[ci])
            ci += 1
        current = {sig for _, sig in group}
        if previous:
            count += 1
            if questions:
                for sig in current:
                    if sig in predecessors:
                        predecessors[sig].update(previous)
            else:
                for a in previous:
                    for b in current:
                        out["ent_kind_first_trans"].setdefault((entity, run, a, b), minute)
        previous = current
    if previous:
        if not questions:
            out["ent_kind_runs_by_ent"][entity].add(run)
        for cut in cuts[ci:]:
            answer(cut)


def scan(con, tables, active_lows, sorted_cuts, queries, labels, covered, out):
    """The report retains two flags per query, not a signature set per entity × run × cutoff."""
    by_entity = defaultdict(list)
    if queries is not None:
        for i, (_, value, _, _, t, _, _, sigs, scope) in enumerate(queries):
            if sigs:
                by_entity[value.lower()].append((int(t // 60) * 60, i, sigs, scope))
    subjects = active_lows if queries is None else by_entity
    con.execute("PRAGMA temp_store = FILE")
    con.execute("BEGIN")  # coverage, names and the two kinds of ranges belong to one snapshot
    parts = _ranges(con, tables, sorted_cuts[-1], subjects, covered)
    known: dict[int, str] = {}                      # a stored kind -> what it is
    for (entity, run), ranges in parts.items():
        questions = defaultdict(list)
        cuts = sorted_cuts
        if queries is not None:
            for cut, i, sigs, scope in by_entity[entity]:
                if _matches(scope, run, labels(run)):
                    questions[cut].append((i, sigs))
            if not questions:
                continue
            cuts = sorted(questions)
        streams = [_rows(con, part, cuts[-1], known) for part in ranges]
        _fold(heapq.merge(*streams, key=itemgetter(0)), entity, run, cuts, questions, out)
    con.execute("COMMIT")
