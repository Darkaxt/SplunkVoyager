"""Private report-lifetime SQLite indexes. Proofs contain no command bodies; variant text is masked."""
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
            CREATE TABLE proof(variant, id, t, body, gid, observed, PRIMARY KEY(variant,id)) WITHOUT ROWID;
            CREATE INDEX chronological ON proof(gid,t,id);
            CREATE TABLE variants(vid PRIMARY KEY, gid, vol, first_t, fp, body, sample) WITHOUT ROWID;
            CREATE INDEX ranked ON variants(gid,vol DESC,first_t IS NULL,first_t,vid);
            CREATE INDEX fingerprints ON variants(fp);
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
        self.observed = None

    def __contains__(self, key):
        return self.db.execute('SELECT 1 FROM proof WHERE variant=? AND id=?', (self.variant, key)).fetchone() is not None

    def __setitem__(self, key, value):
        self.db.execute('INSERT INTO proof VALUES (?,?,?,?,?,?) ON CONFLICT(variant,id) DO UPDATE SET body=excluded.body',
                        (self.variant, key, value.get('launch_t'), json.dumps(value, separators=(',', ':')), self.gid, self.observed))

    def __getitem__(self, key):
        return json.loads(self.db.execute('SELECT body FROM proof WHERE variant=? AND id=?', (self.variant, key)).fetchone()[0])

    def __iter__(self):
        for body, in self.db.execute('SELECT body FROM proof WHERE variant=?', (self.variant,)):
            yield json.loads(body)


def volume(row):
    return sum(int(row.get(k) or 0) for k in ('attempts', 'executions', 'records'))


class VariantStore:
    """One mutable variant at a time; sort and replay by family from the private database."""
    def __init__(self, db):
        self.db = db

    def get(self, vid):
        row = self.db.execute('SELECT body FROM variants WHERE vid=?', (vid,)).fetchone()
        if row:
            v = json.loads(row[0])
            v['instances'] = Instances(self.db, vid, v['group_id'])
            v['explicit_ids'] = set(v['explicit_ids'])
            return v

    def put(self, v, t):
        fields = dict(v, explicit_ids=sorted(v['explicit_ids']))
        del fields['instances']
        fields.pop('_timing', None)
        self.db.execute("""INSERT INTO variants VALUES (?,?,?,?,?,?,NULL) ON CONFLICT(vid) DO UPDATE SET
            vol=excluded.vol, body=excluded.body, first_t=CASE WHEN first_t IS NULL OR excluded.first_t<first_t
            THEN excluded.first_t ELSE first_t END""",
                        (v['variant_id'], v['group_id'], volume(v), t, v['command_fp'], json.dumps(fields)))

    def finish(self, v):
        sample = {key: v[key] for key in ('variant_id', 'suspicious_reasons', 'is_exception', 'suspicious')}
        fields = v.copy()
        del fields['instances']
        self.db.execute('UPDATE variants SET body=?, sample=? WHERE vid=?',
                        (json.dumps(fields), json.dumps(sample), v['variant_id']))

    def __getitem__(self, vid):
        return json.loads(self.db.execute('SELECT sample FROM variants WHERE vid=?', (vid,)).fetchone()[0])

    def __len__(self):
        return self.db.execute('SELECT count(*) FROM variants').fetchone()[0]


class Variants:
    def __init__(self, db, gid):
        self.db, self.gid = db, gid

    def __iter__(self):
        for body, in self.db.execute('SELECT body FROM variants WHERE gid=? ORDER BY vol DESC,first_t IS NULL,first_t,vid',
                                     (self.gid,)):
            v = json.loads(body)
            v['instances'] = Instances(self.db, v['variant_id'], self.gid)
            yield v

    def __len__(self):
        return self.db.execute('SELECT count(*) FROM variants WHERE gid=?', (self.gid,)).fetchone()[0]


def compact(evidence):
    highlighted = {row['group_id'] for row in evidence['assessment']['highlights']}
    for group in evidence['groups']:
        variants = group['variants']
        group['variant_count'] = len(variants)
        group['variants'] = []
        if group['linked'] or group['group_id'] in highlighted or group['suspicious_variants'] or group['scan_incomplete']:
            for v in variants:
                v.pop('instances', None)
                group['variants'].append(v)
        else:
            group['changes'] = []
        corr = group.get('correlation')
        if isinstance(corr, dict):
            m = corr.get('matches')
            if hasattr(m, 'non_context_matches'):
                corr['matches'] = m.non_context_matches()
            cr = corr.get('context_references')
            if hasattr(cr, '_is_lazy_context_refs'):
                corr['context_references'] = []


def ordered_instances(group):
    variants = group.get('variants') or []
    if isinstance(variants, Variants):
        total, pop = variants.db.execute('SELECT count(*), count(t) FROM proof WHERE gid=?', (variants.gid,)).fetchone()
        rows = variants.db.execute('SELECT v.sample,p.body FROM proof p JOIN variants v ON v.vid=p.variant '
                                   'WHERE p.gid=? AND p.t IS NOT NULL ORDER BY p.t,p.id', (variants.gid,))
        return pop, total - pop, ((json.loads(sample), json.loads(body)) for sample, body in rows)
    # Small in-memory callers (standalone analysis without workspace publication).
    pairs = [(v, i) for v in variants for i in v.get('instances') or ()]
    launches = [(v, i) for v, i in pairs if i.get('is_launch', True) and i.get('launch_t') is not None]
    launches.sort(key=lambda pair: (pair[1]['launch_t'], pair[1].get('instance_id', '')))
    return len(launches), len(pairs) - len(launches), launches
