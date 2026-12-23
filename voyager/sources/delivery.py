"""Local digest progress and the fixed vocabulary allowed on the status bridge."""
import json
import sqlite3
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone

# The bridge samples the same app process. Never persist an interrupted operation as live.
_ACTIVE = {}
_FALLBACK = {}  # Last build in this process only, so a short fallback remains visible after posting.
_REASONS = {'none', 'parts-missing', 'parts-unreadable', 'version', 'generation', 'base'}
_CURRENT = ContextVar('delivery_operation', default=None)
_STAGES = {'starting', 'resources', 'profiles', 'coverage', 'nodes', 'sampling', 'sending', 'values', 'sources',
           'detections', 'saved-report', 'pairs', 'samples', 'templates', 'analysis', 'snapshot', 'masking', 'leak-check'}


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


@contextmanager
def tracking(key):
    _FALLBACK.pop(key, None)
    token = _CURRENT.set(key)
    start = _now()
    _ACTIVE[key] = ('starting', start, start)
    try:
        yield
    finally:
        _ACTIVE.pop(key, None)
        _CURRENT.reset(token)


def stage(name):
    key = _CURRENT.get()
    if key is not None and name in _STAGES:
        _ACTIVE[key] = (name, _ACTIVE[key][1], _now())


def fallback(reason):
    key = _CURRENT.get()
    if key is not None and reason in _REASONS:
        _FALLBACK[key] = reason


def progress(key):
    active = _ACTIVE.get(key)
    if not active:
        return 'idle'
    name, start, since = active
    return f'stage {name}; start {start}; stage since {since}'


_RUN = uuid.uuid4().hex  # The app builds digests; the separate poster owns its own progress.
_TRANSIENT = {'building', 'starting', 'poster-busy', 'busy'}

BUILD = {'archived', 'busy', 'report-due', 'no-store', 'building', 'changed', 'build-error', 'build-io', 'build-db',
         'build-memory', 'no-body', 'unchanged', 'queued', 'duplicate', 'queue-error', 'poster-busy', 'starting'}
POST = {'running', 'complete', 'locked', 'no-token', 'no-repo', 'error', 'stopped'}


def note(store, ps, state):
    # Diagnostics must not prevent a build, delivery, or a status update.
    key = 'delivery:' + ps
    if state in _TRANSIENT:
        state = f'{state}:{_RUN}'
    try:
        if store.get_meta(key) != state:
            store.set_meta(key, state)
    except sqlite3.Error:
        pass


def poster(data_dir, state):
    from contextlib import closing
    from voyager.sources.store import open_sources
    try:
        with closing(open_sources(data_dir)) as store:
            note(store, 'poster', state)
    except (OSError, sqlite3.Error, RuntimeError):
        pass


def _reason(reason):
    if not reason:
        return 'none'
    for prefix, word in (('network: timed out', 'timed-out'), ('network:', 'network'), ('proxy credentials', 'proxy'),
                         ('token rejected', 'auth'), ('the token may not', 'permission'), ('rate limited:', 'rate'),
                         ('repository not found', 'repository'), ('GitHub refused', 'rejected'),
                         ('GitHub error 413', 'size'), ('GitHub error', 'http')):
        if str(reason).startswith(prefix):
            return word
    return 'other'


def waiting(store, ps):
    # Only hand off a missed launch. A transport failure stays on the hourly retry policy.
    return store.db.execute("SELECT 1 FROM outbox WHERE pseudonym=? AND status='pending' AND reason='' "
                            "AND body<>'' LIMIT 1", (ps,)).fetchone() is not None


def pending(store):
    try:
        total, cases = store.db.execute(
            "SELECT count(*), count(CASE WHEN pseudonym LIKE 'inv-%' THEN 1 END) FROM outbox WHERE status='pending'"
        ).fetchone()
        return f'Outbox: investigations {cases}; other {total - cases} pending'
    except sqlite3.Error:
        return 'Outbox: unknown'


def line(store, ps):
    try:
        build, _, run = (store.get_meta('delivery:' + ps) or '').partition(':')
        if build in _TRANSIENT and run != _RUN:
            build = 'stale (previous run)'
        elif build not in BUILD:
            build = 'unknown'
        poster_state = store.get_meta('delivery:poster')
        result = store.get_meta('delivery:sent:' + ps)
        row = store.db.execute('SELECT status,reason FROM outbox WHERE pseudonym=? ORDER BY id DESC LIMIT 1',
                               (ps,)).fetchone()
        status, reason = row or ('empty', '')
        profile = store.db.execute('SELECT profile_json FROM profiles WHERE pseudonym=?', (ps,)).fetchone()
        try:
            version = json.loads(profile[0])['versions']['report'] if profile else None
        except (ValueError, KeyError, TypeError):
            version = None
        live = '; ' + progress(ps) if build == 'building' else ''
        return (f"- Digest: {build}; "
                f"outbox {status if status in (*store.OPEN, 'empty') else 'unknown'}; reason {_reason(reason)}; "
                f"last sent {result if result in ('report', 'notice') else 'unknown'}; "
                f"poster {poster_state if poster_state in POST else 'unknown'}; "
                f"builder version {version if type(version) is int and version > 0 else 'unknown'}{live}; "
                f"fallback {_FALLBACK.get(ps, 'unknown')}")
    except sqlite3.Error:
        return '- Digest: unknown'
