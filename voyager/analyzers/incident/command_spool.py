"""Private report-lifetime SQLite indexes. No command bodies or credentials in the proof spool."""
from contextlib import closing, contextmanager
import hashlib
import json
import sqlite3


@contextmanager
def proofs():
    # Like coverage.DiskBackedEventSpool: SQLite owns and removes the private temp file.
    with closing(sqlite3.connect('')) as db:
        db.executescript('''
            PRAGMA journal_mode=OFF;
            PRAGMA synchronous=OFF;
            PRAGMA temp_store=FILE;
            PRAGMA cache_size=-4096;
            CREATE TABLE proof(variant, id, t, body, gid, PRIMARY KEY(variant,id)) WITHOUT ROWID;
            CREATE INDEX chronological ON proof(gid,t,id);
            CREATE TABLE seen(scope, key, PRIMARY KEY(scope,key)) WITHOUT ROWID;
            CREATE TABLE attempts(account, host, t REAL, origin, session, gid, iid, local);
            CREATE INDEX attempt_lookup ON attempts(account,host,t);
        ''')
        yield db


class KeySet:
    def __init__(self, db, scope):
        self.db, self.scope = db, scope

    def _key(self, item):
        return self.scope, hashlib.blake2b(repr(item).encode(), digest_size=16).digest()

    def __contains__(self, item):
        return self.db.execute('SELECT 1 FROM seen WHERE scope=? AND key=?', self._key(item)).fetchone() is not None

    def add(self, item):
        self.db.execute('INSERT OR IGNORE INTO seen VALUES (?,?)', self._key(item))

    def update(self, items):
        for item in items:
            self.add(item)

    def __len__(self):
        return self.db.execute('SELECT count(*) FROM seen WHERE scope=?', (self.scope,)).fetchone()[0]


class Instances:
    """Re-iterable for correlation and sampling, never serialized into report artifacts."""
    def __init__(self, db, variant, gid):
        self.db, self.variant, self.gid = db, variant, gid

    def __contains__(self, key):
        return self.db.execute('SELECT 1 FROM proof WHERE variant=? AND id=?', (self.variant, key)).fetchone() is not None

    def __setitem__(self, key, value):
        self.db.execute('INSERT OR REPLACE INTO proof VALUES (?,?,?,?,?)',
                        (self.variant, key, value.get('launch_t'), json.dumps(value, separators=(',', ':')), self.gid))

    def __getitem__(self, key):
        return json.loads(self.db.execute('SELECT body FROM proof WHERE variant=? AND id=?', (self.variant, key)).fetchone()[0])

    def __iter__(self):
        for body, in self.db.execute('SELECT body FROM proof WHERE variant=?', (self.variant,)):
            yield json.loads(body)


def volume(row):
    return sum(int(row.get(k) or 0) for k in ('attempts', 'executions', 'records'))


def ordered_instances(group):
    variants = group.get('variants') or []
    first = variants[0].get('instances') if variants else None
    if isinstance(first, Instances):
        by_id = {v['variant_id']: v for v in variants}
        total, pop = first.db.execute('SELECT count(*), count(t) FROM proof WHERE gid=?', (first.gid,)).fetchone()
        rows = first.db.execute('SELECT variant,body FROM proof WHERE gid=? AND t IS NOT NULL ORDER BY t,id', (first.gid,))
        return pop, total - pop, ((by_id[vid], json.loads(body)) for vid, body in rows)
    # Small in-memory callers (standalone analysis without workspace publication).
    pairs = [(v, i) for v in variants for i in v.get('instances') or ()]
    launches = [(v, i) for v, i in pairs if i.get('is_launch', True) and i.get('launch_t') is not None]
    launches.sort(key=lambda pair: (pair[1]['launch_t'], pair[1].get('instance_id', '')))
    return len(launches), len(pairs) - len(launches), launches
