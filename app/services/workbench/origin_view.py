"""Local process-only entity rows. No search, new seed, raw scan or status-bridge payload."""
from contextlib import closing
import json
import sqlite3

from voyager import archive, origin_process as op, published, rebuild, topup
from voyager.analyzers.base import UNREAD
from voyager.analyzers.incident import command_reasons
from . import hold, topups


def _empty(ed):
    with published.path(ed, 'incident_report.html').open('rb') as f:
        counts, _ = command_reasons.read_header(f.read(4096))
    if counts is None:
        return 'the saved report has no verified target counts'
    if not counts[0]:
        return 'no explicit-credential targets in this case'
    if not counts[2]:
        return 'no unresolved explicit-credential commands in the saved report'
    if not published.path(ed, op.FOUND).is_file():
        return 'the saved report has no originating computer list yet'
    return 'no eligible originating computer for a directly mapped account in the saved report'


def _history(con, attempts, routes):
    # Resolved targets drop out of the next report's request list. Keep their measured rows visible.
    for _, rec in reversed(attempts):
        for run in rec.get('plan') or {}:
            if run in routes:
                continue
            spans = list(con.execute('SELECT earliest,latest FROM pull_window WHERE run=?', (run,)))
            if not spans:
                continue
            host = (rec.get('computers') or {}).get(run)
            if not host:
                # Older attempts: one indexed, already masked action, never a scan of event text.
                first = con.execute("SELECT body FROM an_obs WHERE analyzer='actions' AND run=? LIMIT 1", (run,)).fetchone()
                if first:
                    body = json.loads(first[0])
                    host = (body.get('fields') or {}).get('computer') or body.get('host')
            if host and op._computer(host):
                routes[run] = op._computer(host), spans, []


def _rows(con, routes, live, reason):
    hosts = {}
    for run, (host, spans, pending) in routes.items():
        row = hosts.setdefault(host, dict(host=host, done=0, total=0, starts=0, ends=0, unread={},
                                         earliest=None, latest=None, state='done'))
        row['done'] += len(spans)
        row['total'] += len(spans) + len(pending)
        for lo, hi in spans + pending:
            if row['earliest'] is None or lo < row['earliest']:
                row['earliest'] = lo
            if row['latest'] is None or hi > row['latest']:
                row['latest'] = hi
        for event, view, n in con.execute("SELECT event_type,view,n FROM an_cov WHERE analyzer='actions' AND run=?", (run,)):
            if view == 'failed':
                row.update(state='failed', reason='process analysis failed')
            elif view in topup.UNREAD:
                why = UNREAD[view]
                row['unread'][why] = row['unread'].get(why, 0) + n
            elif event in ('1', '4688'):
                row['starts'] += n
            elif event in ('5', '4689'):
                row['ends'] += n
        if pending and row['state'] not in ('searching', 'failed'):
            if live and run in live['pulls'] and not live['pulls'][run].get('exported'):
                row['state'] = 'searching'
            elif live:
                row['state'] = 'queued'
            elif reason:
                row.update(state='paused', reason=reason)
            else:
                row['state'] = 'pending'
    return hosts


def _view(d, states):
    ed = d / 'entities'
    routes, requested = {}, set()
    todo = op.plan(ed, display=(routes, requested))
    attempts = [(h, r) for h, r in topups._attempts(d) if r.get('names') == [op.NAME]]
    live = next((r for h, r in reversed(attempts) if topups._live(h, r)), None)
    paused = next((s for s in states if s.get('analyzer') in (op.NAME, 'actions') and s['state'] == 'paused'), None)
    reason = 'case archived' if archive.frozen(d) is not None else \
        'automatic updates paused' if hold.held(d) is not None else None
    if not reason and paused:
        reason = paused['reason']
        if any(h.name == paused['job'] and r.get('outcome') in ('failed', 'refused') and not topup.stopped(h)
               for h, r in attempts):
            reason = 'failed: ' + reason
    if todo and not live and not reason:
        argv = topup.transport(d)
        reason = 'case connection unavailable' if not argv else next((why for app in {i[2] for i, _ in todo.values()}
                                                                   if (why := topup.check_instance(d, argv, app))), None)
    hosts = {}
    if routes or attempts:
        db = topup._open(ed)
        if db is None:
            return {'hosts': [], 'reason': 'the local process store is unavailable'}
        with closing(db) as con:
            con.execute('BEGIN')
            _history(con, attempts, routes)
            hosts = _rows(con, routes, live, reason)
    for host in requested - hosts.keys():
        hosts[host] = dict(host=host, state='unavailable', reason='no eligible selected source with a verified time range')
    return {'hosts': [hosts[k] for k in sorted(hosts)], 'reason': None if hosts else _empty(ed)}


def progress(d):
    """A busy case: show the current attempt's own windows, not a fresh database plan."""
    if (d / rebuild.MARK).exists():
        return [], status(d, [])
    try:
        return _progress(d)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return [], {'hosts': [], 'reason': 'process search progress unavailable'}


def _progress(d):
    for home, rec in reversed(topups._attempts(d)):
        if not topups._live(home, rec):
            continue
        done, total = topup.Record(home / topup.RECORD).progress()
        states = [dict(analyzer=name, module=rec.get('module'), reason=rec.get('waiting'), job=home.name,
                       state='waiting' if not rec.get('started') or rec.get('waiting') else 'fetching',
                       progress=dict(done=done, total=total) if total else None) for name in rec.get('names', ())]
        hosts = {}
        for run, (host, n, lo, hi) in (rec.get('routes') or {}).items():
            row = hosts.setdefault(host, dict(host=host, done=0, total=0, earliest=lo, latest=hi,
                                              starts=0, ends=0, state='queued'))
            pull = rec['pulls'].get(run, {})
            row['done'] += pull.get('done', 0)
            row['total'] += n
            row['earliest'] = min(lo, row['earliest'])
            row['latest'] = max(hi, row['latest'])
            if pull:
                row['state'] = 'searching'
        return states, {'hosts': list(hosts.values())} if hosts else None
    return [], None


def status(d, states):
    if (d / rebuild.MARK).exists():
        return {'hosts': [], 'reason': 'the investigation is being replaced'}
    try:
        return _view(d, states)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
        return {'hosts': [], 'reason': 'the local process coverage could not be read'}
