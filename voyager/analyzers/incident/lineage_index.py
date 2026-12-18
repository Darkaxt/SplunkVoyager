"""Read retained linkage by indexed identity, not by loading a case's process graph."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import sqlite3

from voyager import lineage_recovery, process_linkage
from .win_match import _norm_host, _norm_pid, _short_proc


def image(val):
    name = _short_proc(str(val or '')).strip().strip("'\"").lower()
    return '' if name in ('', 'unknown', '-', 'none') else name


def compatible(a, b):
    from .kerberos import _same_image
    return not image(a) or not image(b) or _same_image(a, b)


def _same_start(a, b):
    if a['family'] != b['family'] or a['start_t'] != b['start_t']:
        return False
    if not all(compatible(a[k], b[k]) for k in ('proc', 'parent_proc')):
        return False
    return all(not a[k] or not b[k] or a[k] == b[k] for k in ('pguid', 'ppguid', 'ppid'))


def _coalesce(records):
    # Process richer records first. A sparse copy cannot choose between competing identities.
    ranked = sorted(records, key=lambda r: (-sum(bool(r[k]) for k in ('pguid', 'ppguid', 'ppid', 'parent_proc')), r['run'], r['ref']))
    result = []
    for rec in ranked:
        matches = [r for r in result if _same_start(r, rec)]
        if len(matches) == 1:
            existing = matches[0]
            existing['runs'].add(rec['run'])
            for k in ('pguid', 'ppguid', 'ppid', 'proc', 'parent_proc'):
                if not existing[k] or existing[k] == 'unknown':
                    existing[k] = rec[k]
        else:
            result.append(rec)
    for r in result:
        key = tuple(r[k] for k in ('host', 'pid', 'start_t', 'pguid', 'ppguid', 'ppid', 'proc', 'parent_proc'))
        r['node_id'] = hashlib.blake2b(repr(key).encode(), digest_size=12).hexdigest()
    return result


def _fallback(con, tables, hosts):
    """Project only legacy windows and successful audit launches for relevant hosts onto temporary disk."""
    con.executescript('''
        PRAGMA temp_store=FILE;
        PRAGMA temp.cache_size=-4096;
        CREATE TEMP TABLE fallback(run,ref,t,host,family,action,pid,ppid,pguid,ppguid,proc,parent_proc);
        CREATE INDEX temp.by_pid ON fallback(host,pid,t);
        CREATE INDEX temp.by_parent ON fallback(host,ppid,t);
        CREATE TEMP TABLE wanted(host PRIMARY KEY) WITHOUT ROWID;
    ''')
    if 'an_obs' not in tables or not hosts:
        return
    con.executemany('INSERT INTO wanted VALUES (?)', ((host,) for host in hosts))
    for analyzer, kind in [('actions', 'action'), ('linux', 'audit_group')]:
        where = ''
        if analyzer == 'actions' and {'proc_link', 'proc_link_win'} <= tables:
            where = f''' AND NOT EXISTS (SELECT 1 FROM proc_link_win w WHERE w.run=o.run
                         AND w.ver={process_linkage.LINKAGE_VERSION} AND w.earliest<=o.t AND o.t<w.latest)'''
        host_expr = "coalesce(nullif(json_extract(body,'$.fields.computer'),''),json_extract(body,'$.host'))" if analyzer == 'actions' else "coalesce(nullif(json_extract(body,'$.host'),''),json_extract(body,'$.node'))"
        sql = f'''SELECT run,ref,t,body FROM an_obs o WHERE analyzer=? AND kind=? {where}
                  AND CASE WHEN json_valid(body) THEN lower(rtrim(trim({host_expr}),'.')) IN wanted ELSE 0 END'''
        for run, ref, t, body in con.execute(sql, (analyzer, kind)):
            b = json.loads(body)
            act = str(b.get('action') or '').lower()
            if analyzer == 'linux':
                if act not in ('execve', 'execveat') or str(b.get('outcome')).lower() != 'success' or b.get('exit') not in (0, None):
                    continue
                host = _norm_host(b.get('host') or b.get('node'))
                f = b.get('process') or {}
                if not isinstance(f, dict):
                    continue
                pid, ppid, proc = _norm_pid(str(f.get('pid') or '')), _norm_pid(str(f.get('ppid') or '')), f.get('exe')
                t = b.get('t') if b.get('t') is not None else t
                family = 'linux'
            else:
                if act not in ('4688', '4689', '1', '5'):
                    continue
                f = b.get('fields') or {}
                host = _norm_host(f.get('computer') or b.get('host'))
                pid = _norm_pid(str(f.get('new_process_id' if act == '4688' else 'process_id') or ''))
                ppid, proc, family = '', f.get('process'), 'windows'
            if host and pid and t is not None:
                con.execute('INSERT INTO fallback VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                            (run, ref.hex() if isinstance(ref, bytes) else str(ref), float(t), host, family, act,
                             pid, ppid, '', '', proc or 'unknown', ''))


class RetainedIndex:
    def __init__(self, ed, hosts, coverage):
        self.con = None
        self.linked = False
        self.origins = {lineage_recovery.run_hash(w['run']): w['run'] for w in coverage.get('windows', ())
                        if '/origins/' in w['run'] and not lineage_recovery.is_recovery_route(w['run'])}
        self.spans = defaultdict(list)
        for w in coverage.get('windows', ()):
            if w['status'] in ('measured_with_links', 'measured_empty') and None not in (w['earliest'], w['latest']):
                self.spans[w['run']].append((w['earliest'], w['latest']))
        for spans in self.spans.values():
            spans.sort()
        self.records = lru_cache(maxsize=256)(self._records)
        if not ed or not (Path(ed) / 'mapper.db').is_file():
            return
        self.con = sqlite3.connect((Path(ed) / 'mapper.db').resolve().as_uri() + '?mode=ro', uri=True)
        try:
            tables = {r[0] for r in self.con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.linked = 'proc_link' in tables
            _fallback(self.con, tables, hosts)
            if self.linked and not self.con.execute("SELECT 1 FROM sqlite_master WHERE name='proc_link_parent_guid'").fetchone():
                # Old linkage stores lack this secondary index; avoid a scan for every tree node.
                self.con.executescript("""CREATE TEMP TABLE guid_children AS SELECT host,ppguid,pid,t FROM proc_link
                    WHERE ppguid!='' AND host IN wanted; CREATE INDEX temp.gc ON guid_children(host,ppguid,t);""")
                self.guid_children = 'guid_children'
            else:
                self.guid_children = 'proc_link'
        except BaseException:
            self.close()
            raise

    def close(self):
        self.records.cache_clear()
        if self.con is not None:
            self.con.close()

    def covered(self, parent, child):
        for run in parent['runs'] & child['runs']:
            cursor = parent['start_t']
            for lo, hi in self.spans[run]:
                if lo > cursor:
                    break
                cursor = max(cursor, hi)
                if cursor > child['start_t']:
                    return True
        return False

    def _records(self, host, pid):
        if not self.con:
            return [], []
        by_time, ends = defaultdict(list), []
        for table in (('proc_link', 'fallback') if self.linked else ('fallback',)):
            for run, ref, t, fam, act, ppid, guid, parent_guid, proc, parent in self.con.execute(
                    f'SELECT run,ref,t,family,action,ppid,pguid,ppguid,proc,parent_proc FROM {table} WHERE host=? AND pid=?', (host, pid)):
                guid = process_linkage._norm_guid(guid)
                if act in ('4689', '5'):
                    ends.append((t, guid))
                    continue
                by_time[t].append(dict(host=host, pid=pid, ppid=ppid, pguid=guid, ppguid=process_linkage._norm_guid(parent_guid),
                                       proc=proc or 'unknown', parent_proc=parent, family=fam, source=f'{fam}:{act}',
                                       ref=ref, run=run, runs={run}, start_t=t, end_t=None, next_start=None))
        starts = sorted(by_time)
        ends.sort()
        records = []
        for i, t in enumerate(starts):
            for rec in _coalesce(by_time[t]):
                if i + 1 < len(starts):
                    rec['next_start'] = starts[i + 1]
                j = bisect_left(ends, (t, ''))
                while j < len(ends):
                    end, guid = ends[j]
                    if rec['next_start'] is not None and end > rec['next_start']:
                        break
                    if not guid or not rec['pguid'] or guid == rec['pguid']:
                        rec['end_t'] = end
                        break
                    j += 1
                records.append(rec)
        return [r['start_t'] for r in records], records

    def candidates(self, host, pid, t):
        times, records = self.records(host, pid)
        hi = bisect_right(times, t)
        return records[bisect_left(times, times[hi - 1]):hi] if hi else []

    def guid(self, host, guid):
        if not self.con or not self.linked or not guid:
            return None, False
        found = None
        for pid, in self.con.execute("SELECT DISTINCT pid FROM proc_link WHERE host=? AND pguid=? AND pguid!=''", (host, guid)):
            for rec in self.records(host, pid)[1]:
                if rec['pguid'] == guid:
                    if found is not None:
                        return None, True
                    found = rec
        return found, False

    def children(self, node):
        if not self.con:
            return
        host, t = node['host'], node['start_t']
        queries = [('fallback', 'ppid', node['pid'])]
        if self.linked:
            queries.append(('proc_link', 'ppid', node['pid']))
            if node['pguid']:
                queries.append((self.guid_children, 'ppguid', node['pguid']))
        for table, field, key in queries:
            query = f"SELECT pid,t FROM {table} WHERE host=? AND {field}=? AND {field}!='' AND t>=?"
            args = [host, key, t]
            if node['next_start'] is not None:
                query += ' AND t<?'
                args.append(node['next_start'])
            if node['end_t'] is not None:
                query += ' AND t<=?'
                args.append(node['end_t'])
            for pid, at in self.con.execute(query, args):
                for rec in self.candidates(host, pid, at):
                    if rec['start_t'] == at and rec[field] == key:
                        yield rec
