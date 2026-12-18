"""Local inputs for the digest's detection section. Never copy raw events into a report cache."""
import json
from collections import Counter

from voyager.sources import delivery


def mark(ed):
    out = []
    for name in ('case.json', 'mapper.db', 'mapper.db-wal'):
        try:
            st = (ed / name).stat()
        except FileNotFoundError:
            continue
        if name != 'mapper.db-wal' or st.st_size:
            out.append([name, st.st_mtime_ns, st.st_size])
    return out


def projection(res):
    # Before other analyzers append their findings. Only the original detections supply templates.
    fields = ('id', 'idx', 'st', 'sev', 'rule', 'cat', 'title', 'criterion', 'count', 't0', 't1', 'hits')
    return {'period': res.get('period'), 'refs': [hit.get('ref') for hit in res['hits']],
            'findings': [{k: row[k] for k in fields if k in row} for row in res['findings']]}


def published_parts(ed, filename, current):
    """The report text belongs to the published generation, not to the digest renderer's release."""
    from voyager import published, report_scope, topup
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace
    try:
        parts = json.loads(published.path(ed, filename).read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None, 'parts-missing'
    except (OSError, ValueError):
        return None, 'parts-unreadable'
    lists = ('lines', 'sources', 'series', 'hosts', 'accounts', 'ids')
    if (not isinstance(parts, dict) or not isinstance(parts.get('versions'), dict) or 'base' not in parts
            or not all(isinstance(parts.get(k), list) for k in lists) or not parts['lines']
            or not all(isinstance(parts.get(k), dict) for k in ('firm', 'extra'))):
        return None, 'parts-unreadable'
    if not parts.get('generation') or parts['generation'] != workspace.report_generation(ed):
        return None, 'generation'
    rev = topup.revision(ed)
    if rev is None or rev != topup.published_rev(ed):
        return None, 'generation'
    stored, complete, _ = workspace.report_file_stamp(ed)
    target = current['report']
    if not complete or stored != parts['versions'].get('report') or type(stored) is not int or stored > target:
        return None, 'version'
    if stored < target and (ed.name != 'entities' or not report_scope.skips(
            ed.parent, stored, target, incident.REPORT_SCOPE)):
        return None, 'version'
    # The optional detection projection has independent dependencies. Older reports have no projection.
    if any(parts['versions'].get(k) != current[k] for k in ('rules', 'families')):
        parts.pop('detections', None)
    return parts, 'none'


def detections(ed, parts, base_of):
    from voyager.analyzers.anomalies import detect
    delivery.stage('detections')
    saved = (parts or {}).get('detections')
    if isinstance(saved, dict) and saved.get('mark') == mark(ed) and saved.get('findings') is not None:
        if all(isinstance(h, str) and len(h) == 24 for h in saved.get('refs', ())) and base_of(saved) == parts['base']:
            return saved
    return detect.analyse(ed)


def pairs(con, keys):
    # Seek the first component of co's (a,b,run,tag) index instead of grouping every non-seed pair.
    if keys:
        yield from con.execute('SELECT a,b,sum(n) FROM co WHERE a IN (SELECT value FROM json_each(?)) '
                               'GROUP BY a,b ORDER BY a,b', (json.dumps(list(keys)),))


def templates(con, res, masker):
    """Use each referenced hit once, including when several findings share it."""
    hits = res.get('hits') or []
    refs = res.get('refs')
    left = Counter(i for f in res['findings'] for i in f.get('hits') or ())
    shared = {}

    def held(indices):
        for i in indices or ():
            if i in shared:
                value = shared[i]
            else:
                if refs is not None:
                    row = con.execute('SELECT raw FROM anom_hit WHERE h=? LIMIT 1', (bytes.fromhex(refs[i]),)).fetchone()
                    if not row:
                        raise ValueError('missing detection evidence')
                    raw = row[0]
                else:
                    raw = hits[i].get('raw') if i < len(hits) else None
                value = masker.template(raw) if raw else None
            left[i] -= 1
            if left[i]:
                shared[i] = value
            else:
                shared.pop(i, None)
            if value:
                yield value
    return held
