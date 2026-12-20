"""One-hop process evidence for key-account 4648s. No host seed, graph ingestion or raw replay files."""
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import time

from voyager import common, cred_seeds, explicit_accounts, published, pull, topup
from voyager.analyzers.incident.temporal.principals import PrincipalResolver
from voyager.analyzers.incident.win_match import _norm_host

FOUND = 'origin_process.json'
NAME = 'origins'
TITLE = 'process history for explicit credentials'


def _computer(value):
    host = _norm_host(value)
    if (re.fullmatch(r'[a-z0-9_][a-z0-9_-]*(?:\.[a-z0-9_][a-z0-9_-]*)*', host)
            and not re.fullmatch(r'[0-9.]+', host) and host not in {'localhost', 'unknown', 'none', 'null'}):
        return host
    return None


def requests(case, events):
    """Resolve direct key participation before discarding the local account and source context."""
    keys = explicit_accounts._roots(case)
    resolver = PrincipalResolver()
    for key in keys:
        resolver.observe(key)
    for caller, realm, target, domain, host, source in events:
        resolver.observe(caller, domain=realm)
        resolver.observe(target, domain=domain)
    roots = {resolver.resolve(k): hashlib.sha256(k.encode()).hexdigest() for k in keys}
    wanted = set()
    for caller, realm, target, domain, host, source in events:
        if not _computer(host) or not source:
            continue
        for account, dom in ((caller, realm), (target, domain)):
            who = resolver.resolve(account, domain=dom)
            if who and who in roots:
                wanted.add((roots[who], _computer(host), source))
    return sorted(wanted)


def _missing(lo, hi, covered):
    """Keep disjoint completed slices on Resume and on range extensions, including empty results."""
    for a, b in sorted([*covered, (hi, hi)]):
        end = min(hi, int(a))
        while lo < end:
            yield lo, min(end, lo + 86400)
            lo = min(end, lo + 86400)
        lo = max(lo, int(b))


def _sources(ed, case, seed, con):
    from voyager import pivot_graph as pg
    bounds = pg.search_bounds(ed, case, seed)
    if not bounds or bounds[0] >= bounds[1]:
        return
    for path, _ in pg.seed_raw(ed, seed):
        node = Path(path)
        folder = node.parent
        if folder.resolve() != folder or not folder.is_relative_to(ed) or node.is_symlink():
            continue
        meta = common.read_json(node, {})
        idx, st = meta.get('index'), meta.get('sourcetype')
        if not all(isinstance(s, str) and s and not re.search(r'[\x00-\x1f*?"|`\\]', s) for s in (idx, st)):
            continue
        run = folder.relative_to(ed).as_posix()
        if (len(run.split('/')) != 4 or run.split('/')[0] not in ('groups', 'seeds')
                or run.split('/')[2] != 'raw' or pg.slug(f'{idx}__{st}', 90) != folder.name):
            continue
        if not con.execute('SELECT 1 FROM pull_window WHERE run=? LIMIT 1', (run,)).fetchone():
            continue
        manifest = folder / 'manifest.json'
        if manifest.is_symlink():
            continue
        app = common.read_json(manifest, {}).get('app')
        if topup.app_error(app):
            continue
        known = con.execute("SELECT 1 FROM an_cov WHERE analyzer='actions' AND run=? AND family='windows' "
                            "AND event_type IN ('1','5','4688','4689') AND n>0 LIMIT 1", (run,)).fetchone()
        yield run, idx, st, app, bounds, bool(known)


def plan(ed, *, display=None):
    """Only sources actually pulled for this key: its event source and known process sources."""
    if not (ed / 'mapper.db').is_file():
        return {}
    from voyager import lineage_recovery
    rows = common.read_json(published.path(ed, FOUND), [])
    has_recovery = bool(common.read_json(published.path(ed, lineage_recovery.FOUND), []))
    if not rows and not has_recovery:
        return {}
    case = common.read_json(ed / 'case.json', {})
    if case.get('recreate'):
        return {}
    blocked = cred_seeds.unmapped(ed)
    roots = {hashlib.sha256(key.encode()).hexdigest(): seed for key, seed in explicit_accounts._roots(case).items()}
    sources, targets, todo = {}, {}, {}
    with closing(topup._open(ed)) as con:
        for key, host, source in rows:
            if key not in roots or not host or host != _computer(host) or cred_seeds.tag(host) in blocked:
                continue
            if display is not None:
                display[1].add(host)
            if key not in sources:
                sources[key] = list(_sources(ed, case, roots[key], con))
            for run, idx, st, app, bounds, known in sources[key]:
                if st.lower() != source and not known:
                    continue
                identity = (idx, st, app, host)
                parent, ranges = targets.setdefault(identity, (run, []))
                ranges.append(bounds)
        # A parent identifies the selected source to use for a new export, not
        # who owns the coverage. The token binds index, source, app and computer.
        by_token = {}
        if targets:
            for previous, lo, hi in con.execute(
                    "SELECT run,earliest,latest FROM pull_window WHERE run GLOB '*/origins/*' "
                    "AND earliest IS NOT NULL AND latest IS NOT NULL"):
                prefix, _, suffix = previous.rpartition('/origins/')
                if prefix and re.fullmatch('[a-f0-9]{24}', suffix):
                    by_token.setdefault(suffix, {}).setdefault(previous, []).append((lo, hi))
        for identity, (parent, ranges) in targets.items():
            run = origin_route(parent, identity)
            history = by_token.get(run.rsplit('/', 1)[1], {})
            covered = [span for spans in history.values() for span in spans]
            windows = []
            for lo, hi in sorted(ranges):
                windows.extend(_missing(lo, hi, covered + windows))
            if display is not None:
                # Preserve actual receipt owners for start/end counts; history must not add them twice.
                for previous, spans in history.items():
                    display[0][previous] = identity[3], spans, []
                if windows or run in history:
                    display[0][run] = identity[3], history.get(run, []), windows
            if windows:
                todo[run] = identity, sorted(windows)
        todo.update(lineage_recovery.plan_recovery(ed, con, case, roots, blocked, targets, todo, display=display))
    return todo


def origin_route(parent, identity, link=False):
    token = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:24]
    prefix = 'link-' if link else ''
    return f'{parent}/origins/{prefix}{token}'


def signature(todo):
    return hashlib.sha256(json.dumps(todo, sort_keys=True).encode()).hexdigest()


def _query(idx, st, names):
    # Search raw candidates like group_query. Only the local parser decides event type and exact computer.
    from voyager.pivot_graph import seed_terms, spl_quote
    terms = seed_terms([('computer', name) for name in names])
    return (f'index={spl_quote(idx)} sourcetype={spl_quote(st)} {terms} '
            '(4688 OR 4689 OR ("Sysmon" AND (1 OR 5))) | fields _time _raw index sourcetype host')


def _pin(path):
    # Readers can update access time. Pin the file and its modification, not a read of it.
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns


def _sizes(path):
    try:
        db = path.stat().st_size
        try:
            wal = Path(str(path) + '-wal').stat().st_size
        except FileNotFoundError:
            wal = 0
        return db, wal
    except OSError:
        return None


def _measure(rec, before, after, counts):
    """Fixed size, piggyback on window progress. File lengths at boundaries, not bytes written."""
    stats = rec.data.setdefault('storage', {})
    for key, ids in (('starts', ('1', '4688')), ('ends', ('5', '4689'))):
        stats[key] = stats.get(key, 0) + sum(n for (_, eid, _), n in counts.items() if eid in ids)
    if before is None or after is None:
        stats['incomplete'] = True
        return
    stats['db-delta'] = after[0] - stats.setdefault('initial', before[0])
    stats['wal-max'] = max(stats.get('wal-max', 0), before[1], after[1])
    for i, key in enumerate(('window-db-max', 'window-wal-max')):
        stats[key] = max(stats.get(key, 0), after[i] - before[i])


class _Actions(pull.WindowSink):
    """One bounded transaction per interval. Only the existing masked action projection reaches disk."""
    def __init__(self, attempt, run, identity, windows, ready):
        self.attempt, self.before_submit = attempt, ready
        self.idx, self.st, _, self.host = identity
        self.windows = set(windows)
        from voyager import lineage_recovery
        self.linkage_only = lineage_recovery.is_recovery_route(run)
        self.actions = topup.module('actions')
        if not self.actions:
            raise topup.Refused('process parser unavailable')
        super().__init__(attempt.ed / 'mapper.db', run)
        try:
            self.actions.open(self.con)
            from voyager import process_linkage as _pl
            _pl.open(self.con)
            self._pl_seen = 0
            self._pl_linked = 0
            self.number = self.con.execute('SELECT coalesce(max(n),0) FROM pull_window WHERE run=?', (run,)).fetchone()[0]
        except BaseException:
            self.close()
            raise

    def done(self, n):
        # Export numbers restart at one. Only plan() can skip a committed absolute interval.
        return False

    def on_begin(self, w):
        self.attempt.ready()
        self.span = float(w['earliest']), float(w['latest'])
        if self.span not in self.windows:
            raise topup.Refused('unplanned process interval')
        self.counts = Counter()
        self._pl_seen = 0
        self._pl_linked = 0
        self.before = _sizes(self.path)

    def accepts(self, event, reading):
        return _norm_host(reading['fields'].get('computer') or reading['host']) == self.host

    def on_rows(self, rows):
        from voyager.analyzers.base import reading_status
        self.attempt.ready()
        from voyager.mapper_store import _unwrap
        for row in rows:
            event = _unwrap(row)
            if (event.get('index'), event.get('sourcetype')) != (self.idx, self.st):
                raise topup.Refused('process evidence outside the selected source')
            r, status = reading_status(event)
            if not r or r['t'] is None:
                if self.linkage_only or status not in ('not_read', 'empty'):
                    self.counts['', '', status if status == 'invalid_encoding' else 'error'] += 1
                continue
            if not (self.span[0] <= r['t'] < self.span[1]) or not self.actions.wants(r):
                continue
            if not self.accepts(event, r):
                continue
            if self.linkage_only:
                from voyager import process_linkage as _pl
                row = _pl.extract(r)
                if not row:
                    self.counts['', '', 'error'] += 1
                else:
                    self._pl_seen += 1
                    if _pl.observe(self.con, self.run, r):
                        self._pl_linked += 1
                    self.counts[r['family'], r['event_type'], r['view']] += 1
                    self.counts['', '', 'seen'] += 1
            elif self.actions.observe(self.con, self.run, r):
                from voyager import process_linkage as _pl
                self._pl_seen += 1
                if _pl.observe(self.con, self.run, r):
                    self._pl_linked += 1
                self.counts[r['family'], r['event_type'], r['view']] += 1
                self.counts['', '', 'seen'] += 1

    def commit(self, w, records):
        self.before_submit()
        self.number += 1
        if not self.linkage_only:
            self.con.executemany('INSERT INTO an_cov VALUES (?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n',
                                 [('actions', self.run, *key, count) for key, count in self.counts.items()])
            self.con.execute('INSERT INTO an_win VALUES (?,?,?,?)',
                             ('actions', self.run, self.number, self.actions.selection_version))
        from voyager import process_linkage as _pl
        _pl.record_window(
            self.con, self.run, self.number, self.span[0], self.span[1],
            self._pl_seen, self._pl_linked,
            unread=sum(self.counts['', '', k] for k in ('error', 'invalid_encoding')),
        )
        topup.bump(self.con)
        with self.attempt.boundary():
            super().commit(dict(w, n=self.number), records)
        self.windows.remove(self.span)
        _measure(self.attempt.record, self.before, _sizes(self.path), self.counts)
        self.attempt.record.window(self.run)


def run(args, ed, rec, halt):
    from voyager import topup_replay as replay
    d, argv = ed.parent, replay._argv(args)
    replay._guard(d, ed)
    generation = published.path(ed, FOUND)
    case = ed / 'case.json'
    pins = {p: _pin(p) for p in (generation, case)}
    todo = plan(ed)
    if not todo or signature(todo) != rec.data.get('origin_scope'):
        raise topup.Refused('the process evidence request changed')
    from voyager import lineage_recovery
    has_recovery = any(lineage_recovery.is_recovery_route(r) for r in todo)
    rec_generation = published.path(ed, lineage_recovery.FOUND) if has_recovery else None
    if rec_generation is not None:
        pins[rec_generation] = _pin(rec_generation)
    attempt = replay.Attempt(ed, args.job, [NAME], {r: [NAME] for r in todo}, rec,
                             lambda app: topup.check_instance(d, argv, app), halt, guard=lambda: replay._guard(d, ed))
    rec.save(admitted=True, attempt=attempt.attempt, phase='export', phase_started=time.time(), modules=attempt.plan,
             computers={r: identity[3] for r, (identity, _) in todo.items()},
             plan={r: len(wins) for r, (_, wins) in todo.items()})
    for route in todo:
        source = (ed / route).parent.parent
        for p in (source / 'node.json', source / 'manifest.json'):
            pins[p] = _pin(p)
    for route, (identity, windows) in todo.items():
        idx, st, app, host = identity
        folder = ed / route
        if folder.resolve() != folder or not folder.is_relative_to(ed):
            raise topup.Refused('invalid process evidence location')
        source = folder.parent.parent
        current = (case, generation, source / 'node.json', source / 'manifest.json')
        if rec_generation is not None:
            current = (*current, rec_generation)

        def ready():
            attempt.ready()
            if (attempt.check(app) or cred_seeds.tag(host) in cred_seeds.unmapped(ed) or
                    published.path(ed, FOUND) != generation or
                    (rec_generation is not None and published.path(ed, lineage_recovery.FOUND) != rec_generation) or
                    any(_pin(p) != pins[p] for p in current) or folder.resolve() != folder):
                raise topup.Refused('the process source or investigation changed')
            attempt.ready()
            return True

        ready()
        temp = folder / '.topup' / attempt.attempt
        if temp.resolve() != temp or temp.exists():
            raise topup.Refused('invalid process export location')
        rec.pull(route, temp, windows)
        try:
            with closing(_Actions(attempt, route, identity, windows, ready)) as sink:
                names = [host, host.split('.')[0]] if '.' in host else [host]
                rc = replay._export(args, _query(idx, st, names), temp, str(windows[0][0]), str(windows[-1][1]),
                                    windows, names, sink, app, ready)
                if rc or sink.windows:
                    return 'failed', 'unfinished process evidence search', 1
            # Closing the writer can checkpoint WAL pages into the database after the last commit.
            stats = rec.data.get('storage', {})
            final = _sizes(sink.path)
            if final and 'initial' in stats:
                stats['db-delta'] = final[0] - stats['initial']
            else:
                stats['incomplete'] = True
            rec.data['pulls'][route]['exported'] = True
            rec.unit(route, NAME, 'committed')
        finally:
            rec.drop(route)
    return 'ok', None, 0
