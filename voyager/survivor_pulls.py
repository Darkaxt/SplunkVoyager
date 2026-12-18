"""Add Actions evidence for still-mapped values. Never rewrite a shared search after pruning."""
from collections import defaultdict
from contextlib import closing
import time

from voyager import common, cred_seeds, origin_process as op, topup, topup_legacy as legacy

NAME = 'survivors'
TITLE = 'process history for remaining values'


def _spans(con, run, manifest):
    from voyager.topup_replay import _done
    from voyager.topup_unit import _held
    pin = _held(con, run)
    windows = manifest['windows']
    done = _done(windows)
    if not pin or not done or len(done) != len(windows) or any(
            not a.is_integer() or not b.is_integer() or a >= b for a, b in done.values()):
        return None
    if done == {n: (a, b) for n, (a, b, _) in pin.items()}:
        return done
    # Imported chunks are not dates. For a NEW search use the original request's
    # finished intervals only when its counts agree with the whole chunk set.
    if (set(pin) == set(range(1 - len(pin), 1)) and pin[0] == (None, None, 0)
            and all(a is None and b is None and type(n) is int and n >= 0 for a, b, n in pin.values())
            and all(type(w.get('records')) is int and w['records'] >= 0 for w in windows)
            and sum(w['records'] for w in windows) == sum(r for _, _, r in pin.values())):
        receipt = legacy.imported(con, run)
        if receipt and (receipt[1] or receipt[0] != sum(r for _, _, r in pin.values())):
            return None
        return done
    return None


def _selection(ed, run):
    from voyager import splunk_export as se
    folder = ed / run
    if (not topup._group_raw(run) or folder.resolve() != folder or not folder.is_relative_to(ed)
            or any((folder / f).is_symlink() for f in ('node.json', 'manifest.json'))):
        return None
    m = common.read_json(folder / 'manifest.json', {})
    if not m or se.Manifest(folder).load() != m:
        return None
    if m.get('query') and not m.get('masked') and se.query_hash(m['query']) != m.get('query_sha256'):
        return None
    selected, why = legacy.original(ed, run, selection_only=True)
    if why:
        return None
    return m, selected


def _remaining(a, b, covered):
    for lo, hi in sorted(covered):
        if a >= b:
            break
        if a < lo:
            yield a, min(lo, b)
        a = max(a, hi)
    if a < b:
        yield a, b


def plan(ed):
    """One query per distinct surviving term and source. Count original value-windows,
    not export fragments. A finished empty search is evidence too."""
    from voyager import pivot_graph as pg, splunk_export as se
    con = topup._open(ed)
    if con is None:
        return {}, {}
    with closing(con):
        failed, gaps = topup._state(con, 'actions')
        removed = {r for r, why in gaps.items() if why == legacy.REMOVED}
        if not removed:
            return {}, {}
        counts = dict(removed=len(removed), covered=0, uncovered=0, unknown=0)
        version = topup.module('actions').selection_version
        stamps = topup._versions(con, 'actions')
        blocked = failed | set(gaps) | {r for r, view in con.execute(
            "SELECT run, view FROM an_cov WHERE analyzer='actions' AND n>0") if view in topup.UNREAD}
        folders = {r.rsplit('/', 1)[-1] for r in removed}
        measured = defaultdict(list)
        for (r, n), ver in stamps.items():
            if ver == version and r not in blocked and topup._group_raw(r) and r.split('/')[-1] in folders:
                measured[r].append(n)
        dismissed = cred_seeds.unmapped(ed)
        wanted, covered, routes = defaultdict(set), defaultdict(list), {}
        for run in [*sorted(removed), *sorted(measured)]:
            if run not in removed and not wanted:
                break
            try:
                item = _selection(ed, run)
                if not item:
                    raise ValueError
                m, (idx, st, slots, expand) = item
                if '*' in idx or '*' in st:
                    raise ValueError
                slots = {i: v for i, v in slots.items() if cred_seeds.tag(v) not in dismissed}
                if not slots:
                    continue
                spans = _spans(con, run, m)
                if not spans:
                    raise ValueError
                if run not in removed:
                    # No clock-only matches: prove the other selection and its parser stamps.
                    result, why = legacy.original(ed, run)
                    if why:
                        continue
                    if set(measured[run]) != {n for n, in con.execute('SELECT n FROM pull_window WHERE run=?', (run,))}:
                        continue
                    expand = result[2]['expanded']
                for i, value in slots.items():
                    term = pg.seed_terms(list(pg.variants(value)) if expand else [('as given', value)])
                    key = idx, st, m['app'], term
                    if run not in removed:
                        covered[key].extend(spans.values())
                        continue
                    q = pg.group_query(idx, st, {i: term}, [i])
                    token = op.signature([m['app'], se.query_hash(q), version])
                    route = f'{run}/survivors/{token}'
                    routes.setdefault(key, (route, (idx, st, m['app'], str(i)), q, value))
                    wanted[key].update(spans.values())
                    for n, a, b in con.execute('SELECT n, earliest, latest FROM pull_window WHERE run=?', (route,)):
                        if route not in blocked and stamps.get((route, n)) == version:
                            covered[key].append((a, b))
            except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError):
                counts['unknown'] += int(run in removed)
        todo = {}
        for key, spans in wanted.items():
            route, identity, q, value = routes[key]
            pending, end = [], None
            for a, b in sorted(spans):
                missing = list(_remaining(a, b, covered[key]))
                counts['uncovered' if missing else 'covered'] += 1
                for lo, hi in missing:
                    if end is None or end < hi:
                        pending.append((max(lo, end) if end is not None else lo, hi))
                        end = hi
            if pending and route not in blocked:
                todo[route] = (identity, q, value, sorted(pending))
        return todo, counts


def snapshot(ed, counts):
    path = ed / 'topup' / 'remaining.json'
    counts = dict(counts, revision=topup.revision(ed))
    if summary(ed) != counts:
        common.write_json_atomic(path, counts)


def summary(ed):
    try:
        data = common.read_json(ed / 'topup' / 'remaining.json', {})
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if type(v) is int and v >= 0} if isinstance(data, dict) else {}


class _Actions(op._Actions):
    def accepts(self, event, reading):
        from voyager.pivot_graph import ev_tags
        if self.host not in ev_tags(event):
            raise topup.Refused('a process record lacks its selected value tag')
        return True


def run(args, ed, rec, halt):
    from voyager import splunk_export as se, topup_replay as replay
    d, argv = ed.parent, replay._argv(args)
    replay._guard(d, ed)
    case = ed / 'case.json'
    stamp = op._pin(case)
    if topup.applicability(d, 'actions')[0] is not True:
        raise topup.Refused('the case no longer needs this process evidence')
    todo, counts = plan(ed)
    if not todo or op.signature(todo) != rec.data.get('survivor_scope'):
        raise topup.Refused('the remaining search selection changed')
    attempt = replay.Attempt(ed, args.job, [NAME], {r: [NAME] for r in todo}, rec,
                             lambda app: topup.check_instance(d, argv, app), halt, guard=lambda: replay._guard(d, ed))
    rec.save(admitted=True, attempt=attempt.attempt, phase='export', phase_started=time.time(), modules=attempt.plan,
             coverage=counts, plan={r: len(item[-1]) for r, item in todo.items()})

    def pin(path):
        return op._pin(path) if path.exists() else None

    sources = {(ed / route).parent.parent for route in todo}
    pins = {p: pin(p) for source in sources for p in (source / 'manifest.json', source / 'node.json')}
    for route, (identity, query, value, windows) in todo.items():
        folder = ed / route
        temp = folder / '.topup' / attempt.attempt
        source = folder.parent.parent
        files = source / 'manifest.json', source / 'node.json'
        app = identity[2]

        def ready():
            attempt.ready()
            if (temp.resolve() != temp or not temp.is_relative_to(ed) or attempt.check(app)
                    or op._pin(case) != stamp or cred_seeds.tag(value) in cred_seeds.unmapped(ed)
                    or any(pin(p) != pins[p] for p in files)):
                raise topup.Refused('the remaining search or investigation changed')
            return True

        ready()
        if temp.exists():
            raise topup.Refused('invalid export location')
        rec.pull(route, temp, windows)
        rec.data['pulls'][route]['query_sha256'] = se.query_hash(query)
        rec.save()
        try:
            with closing(_Actions(attempt, route, identity, windows, ready)) as sink:
                rc = replay._export(args, query, temp, str(windows[0][0]), str(windows[-1][1]), windows,
                                    [value], sink, app, ready)
                if rc or sink.windows:
                    return 'failed', 'unfinished remaining search', 1
            rec.data['pulls'][route]['exported'] = True
            rec.unit(route, NAME, 'committed')
        finally:
            rec.drop(route)
    _, final = plan(ed)
    snapshot(ed, final)
    rec.save(coverage=final)
    return ('partial' if final.get('uncovered') or final.get('unknown') else 'ok'), None, 0
