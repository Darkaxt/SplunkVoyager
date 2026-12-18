"""Anonymous command outcomes for the published generation. Never reopen the event streams."""
import json
import re
import sqlite3
import zlib
from contextlib import closing
from functools import lru_cache

from voyager import published

from . import command_binding, command_reasons as reasons
from .workspace import store


def _n(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError
    return value


def _counts(ka, classify=None):
    if not ka or (ka['coverage']['status'] == 'failed' and not ka['explicit_targets']):
        raise ValueError
    stats = ka['stats']
    linked = missing = inside = unknown = 0
    for row in ka['explicit_targets']:
        hits = sum(_n(c['count']) for c in row['commands'])
        gaps = sum(_n(g['count']) for g in row['command_gaps'])
        if hits + gaps != _n(row['count']):
            raise ValueError
        linked += hits
        missing += gaps
        if classify:
            for gap in row['command_gaps']:
                state = classify(gap)
                if state is None or state == 'mixed':
                    unknown += gap['count']
                elif state:
                    inside += gap['count']
    if not classify:
        inside, unknown = _n(stats['removed_window']), _n(stats['unknown_window'])
    if inside + unknown > missing:
        raise ValueError
    return _n(stats['distinct_explicit_targets']), _n(linked), _n(missing), inside, unknown


def header(ka):
    try:
        totals = _counts(ka)
        values = reasons.breakdown(ka)
        reasons.describe(values, totals[2])
        counts = ','.join(map(str, totals))
        detail = ','.join(map(str, values))
    except (KeyError, TypeError, ValueError):
        return '<meta name="voyager-command-proof" content="unknown">'
    return (f'<meta name="voyager-command-proof" content="{counts}">\n'
            f'<meta name="voyager-command-proof-detail" content="{detail}">' + command_binding.header(ka))


def _legacy_model(con):
    # Pre-header reports: seek the fixed serialized fields, not the potentially multi-GB graph or logons.
    # Bound both the search and captured fragment. A limit hit is unknown, never a partial aggregate.
    key = b'"kerberos_analysis":'
    end = b',"kerb_failures":'
    buf = bytearray()
    stats = coverage = None
    found = False
    for i in range(257):
        name = f'snapshot:{i:012d}' if i else 'snapshot'
        row = con.execute('SELECT v FROM ws_snapshot WHERE k=? AND length(v)<=?', (name, 2 << 20)).fetchone()
        if not row:
            break
        if not i:
            if isinstance(row[0], bytes):
                if not re.fullmatch(rb'z1:[1-9]\d*', row[0]):
                    break
                continue
            buf.extend(row[0].encode())
        else:
            dec = zlib.decompressobj()
            buf.extend(dec.decompress(row[0], 1 << 20))
            if not dec.eof:
                break
        if not found:
            start = buf.find(key)
            if start < 0:
                del buf[:-len(key)]
                continue
            del buf[:start + len(key)]
            found = True
        # Findings and service lists can dwarf the actual target rows. Keep only the two small
        # objects we need while seeking the next field, including across chunk boundaries.
        for field in (b'"stats":', b'"coverage":', b'"explicit_targets":'):
            if field == b'"stats":' and stats is not None or field == b'"coverage":' and coverage is not None:
                continue
            pos = buf.find(field)
            if pos < 0:
                del buf[:-len(field)]
                break
            del buf[:pos]
            if field == b'"explicit_targets":':
                break
            close = buf.find(b'}')
            if close < 0:
                break
            obj = json.loads(buf[len(field):close + 1])
            if field == b'"stats":':
                stats = obj
            else:
                coverage = obj
            del buf[:close + 1]
        if stats is None or coverage is None or not buf.startswith(b'"explicit_targets":'):
            continue
        if len(buf) > 8 << 20:
            break
        stop = buf.find(end)
        if stop >= 0:
            return dict(json.loads(b'{' + buf[:stop] + b'}'), stats=stats, coverage=coverage)
    raise ValueError


def _classifier(con, rev):
    """Older grouped gaps have no run. Only classify when every possible pull agrees over the entire span."""
    from voyager.topup_legacy import REMOVED
    from .launch_coverage import _Span
    if not rev or con.execute('SELECT n FROM topup_rev WHERE id=1').fetchone() != (rev,):
        return lambda gap: None
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='an_gap'").fetchone():
        return lambda gap: None
    windows = [[], []]
    for a, b, reason in con.execute("SELECT w.earliest,w.latest,g.reason FROM pull_window w LEFT JOIN an_gap g "
                                    "ON g.run=w.run AND g.analyzer='actions' WHERE NOT ((w.run GLOB 'groups/*/stage1' "
                                    "OR w.run GLOB 'seeds/*/stage1') AND w.run NOT GLOB '*/*/*/*') LIMIT 50001"):
        if a is None or b is None or b <= a or sum(map(len, windows)) >= 50000:
            return lambda gap: None
        windows[reason == REMOVED].append((a, b, False, False))
    spans = [_Span(w) for w in windows]

    def classify(gap):
        import bisect
        a, b = gap.get('t0'), gap.get('t1')
        if type(a) not in (int, float) or type(b) not in (int, float) or b < a:
            return None
        if all(span._covered(a, b) for span in spans):
            return 'mixed'
        for index, span in enumerate(spans):
            other = spans[1 - index]
            j = bisect.bisect_right(other.span_starts, b) - 1
            if span._covered(a, b) and (j < 0 or other.spans[j][1] <= a):
                return bool(index)
        return None
    return classify


@lru_cache(maxsize=64)
def _legacy(ed, generation, rev):
    db = store._connect_ro(ed, timeout=0.1)
    if db is None:
        return None
    with closing(db) as con:
        con.execute('BEGIN')
        if con.execute("SELECT v FROM ws_snapshot WHERE k='generation'").fetchone() != (generation,):
            raise ValueError
        try:
            ka = _legacy_model(con)
        except ValueError:
            return None
        classify = _classifier(con, rev)
        counts = _counts(ka, classify)
        return counts, reasons.describe(reasons.breakdown(ka, classify), counts[2])


def status_line(ed):
    """Read notice and evidence stamp from the same complete published HTML, even after a failed later save."""
    try:
        folder = published.current(ed)
        if not folder:
            return None
        version, complete, identity = store.report_file_info(ed)[0]
        if not complete or version < 96:
            return '- Commands: unknown'
        with (folder / 'incident_report.html').open('rb') as f:
            head = f.read(4096)
        notice = 'incomplete' if b'<meta name="voyager-command-history" content="incomplete">' in head else 'none'
        stamp = re.search(rb'<meta name="voyager-evidence" content="(\d{1,19})">', head)
        rev = _n(int(stamp[1])) if stamp else 0
        counts, detail = reasons.read_header(head)
        measured = detail is not None
        if not detail and (counts or b'voyager-command-proof' not in head):
            gen = store.report_generation(ed)
            if gen and store.workbook_current(ed, (folder / 'incident_events.xlsx').stat(), timeout=0.1):
                saved = _legacy(ed, gen, rev)
                if saved and (not counts or counts[:3] == saved[0][:3]):
                    counts, detail = counts or saved[0], saved[1]
        if published.current(ed) != folder or store._file_id((folder / 'incident_report.html').stat()) != identity:
            return '- Commands: unknown'
        prefix = f'- Commands: report_rev {rev}; '
        if not counts:
            return prefix + f'counts unknown; notice {notice}'
        targets, linked, missing, inside, unknown = counts
        if inside + unknown > missing:
            raise ValueError
        if missing:
            notice = ('no-launch-records' if detail and detail[0] == 'no-launch-records' else
                      'incomplete; dominant ' + (detail[0] if detail else 'unknown'))
            if detail:
                notice += f'\n- Command gaps: report_rev {rev}; {detail[1]}'
        if measured and targets:
            notice += command_binding.line(head, rev, missing, linked)
        return (prefix + f'targets {targets}; linked {linked}; unresolved {missing}; removed-window {inside}; '
                f'unknown {unknown}; notice {notice}')
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, RecursionError, zlib.error):
        return '- Commands: unknown'
