"""Prove the original group pull without rerunning discovery or executing text from a manifest."""
import json
import re
from contextlib import closing

from voyager import common, topup

GROUP = 'not read: original group unavailable'
MEMBERS = 'not read: original group membership cannot be proved'
NODE = 'not read: original node selection cannot be proved'
HASH = 'not read: original query hash missing'
QUERY = 'not read: original query hash does not match the selection'
IMPORT = 'not read: legacy import is incomplete or changed'
COUNTS = 'not read: legacy record counts disagree'
BOUNDS = 'not read: original window bounds are missing or invalid'
APP = 'not read: original Splunk app missing'
STAGE = 'not read: group is now discovery only'
MANIFEST = 'not read: the pull\'s manifest cannot be read'
WORDS = {GROUP: 'no-group', MEMBERS: 'members', NODE: 'selection', HASH: 'no-hash', QUERY: 'query',
         IMPORT: 'import', COUNTS: 'counts', BOUNDS: 'bounds', APP: 'app', STAGE: 'stage1', MANIFEST: 'manifest'}


def _selection(ed, run, gid, folder):
    """When the original text is unavailable, use only a unique recorded source and actual slot tags."""
    from voyager import pivot_graph as pg
    with closing(topup._open(ed)) as con:
        rows = topup._rows(con, 'SELECT DISTINCT idx, st, col FROM s1 WHERE run=? AND n>0',
                           (f'groups/{gid}/stage1',))
        sources = {(idx, st) for idx, st, _ in rows if pg.slug(f'{idx}__{st}', 90) == folder}
        if len(sources) != 1:
            return {}
        idx, st = sources.pop()
        slots = {int(t) for t, in topup._rows(con, 'SELECT tag FROM pt WHERE run=?', (run,)) if str(t).isdigit()}
        if not slots:
            slots = {int(c[1:]) for i, s, c in rows if (i, s) == (idx, st) and re.fullmatch(r's[0-9]+', c)}
        return {'index': idx, 'sourcetype': st, 'seeds': sorted(slots)}


def original(ed, run, pinned=None):
    """Only the generator's quoted source pair and numeric slot tags are inputs. The hash must match in full."""
    from voyager import pivot_graph as pg, splunk_export as se
    out = ed / run
    case = common.read_json(ed / 'case.json', {}) or {}
    gid = run.split('/')[1]
    group = (case.get('groups') or {}).get(gid)
    if not isinstance(group, dict):
        return None, GROUP
    if (group.get('search') or {}).get('stage1_only'):
        return None, STAGE
    try:
        m = common.read_json(out / 'manifest.json', {})
    except (OSError, ValueError):
        return None, MANIFEST
    if not isinstance(m, dict) or not m:
        return None, MANIFEST
    if topup.app_error(m.get('app')):
        return None, APP
    if not m.get('query_sha256'):
        return None, HASH
    try:
        pairs = pg._group_members(case, gid)
        members = dict(pairs)
        values = group.get('values')
        if not pairs or len(members) != len(pairs) or any(
                i < 0 or not s['value'] or (values is not None and values[i] != s['value']) for i, s in pairs):
            return None, MEMBERS
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return None, MEMBERS
    node = out / 'node.json'
    try:
        meta = common.read_json(node, {})
    except (OSError, ValueError):
        return None, NODE
    if not isinstance(meta, dict):
        return None, NODE
    text = str(m.get('query') or '')
    pair = re.match(r'^index=("(?:[^"\\]|\\.)*") sourcetype=("(?:[^"\\]|\\.)*") ', text)
    try:
        idx = meta.get('index') or (pair and json.loads(pair[1]))
        st = meta.get('sourcetype') or (pair and json.loads(pair[2]))
        tags = text.rpartition(' | eval voyager_seeds=')[2]
        take = [int(i) for i in meta.get('seeds', re.findall(r',"(\d+)",null\(\)\)', tags))]
        if not idx or not st or not take:
            # After admission, recheck the same inputs against membership and the hash, not the discovery table.
            saved = pinned or _selection(ed, run, gid, out.name)
            idx, st = idx or saved.get('index'), st or saved.get('sourcetype')
            take = take or [int(i) for i in saved.get('seeds', [])]
        if not idx or not st or not take or take != sorted(set(take)) or pg.slug(f'{idx}__{st}', 90) != out.name:
            return None, NODE
    except (TypeError, ValueError):
        return None, NODE
    if not set(take) <= members.keys():
        return None, MEMBERS
    masks = [s['value'] for _, s in pairs if s.get('kind') == 'credential']
    if m.get('masked') and not masks:
        return None, MEMBERS
    # Older groups did not save no_variants. Neither form is accepted without the exact original digest.
    for expand in (False, True):
        terms = {i: pg.seed_terms(list(pg.variants(members[i]['value'])) if expand else
                                 [('as given', members[i]['value'])]) for i in take}
        q = pg.group_query(idx, st, terms, take)
        if se.query_hash(q) == m['query_sha256']:
            if m.get('masked') and text and se.mask_text(q, [v for s in masks for _, v in pg.variants(s)]) != text:
                return None, MEMBERS
            return (q, masks, {'index': idx, 'sourcetype': st, 'seeds': list(map(str, take))}), None
    return None, QUERY


def imported(con, run):
    rows = topup._rows(con, 'SELECT good, bad, parts_sig, imported_at FROM legacy_import WHERE run=?', (run,))
    return rows[0] if rows else None


def prove_import(ed, out, run, pin, windows, done):
    """Negative rows are storage chunks, never time windows. Require a complete import of the whole pull."""
    from voyager import mapper_store as ms
    if (set(pin) != set(range(1 - len(pin), 1)) or pin.get(0) != (None, None, 0) or
            any(e is not None or lt is not None or type(n) is not int or n < 0 for e, lt, n in pin.values())):
        return None, IMPORT
    with closing(topup._open(ed)) as con:
        proof = imported(con, run)
    if not proof or proof[1] != 0 or proof[0] != sum(r for _, _, r in pin.values()):
        return None, IMPORT
    sig = ms.parts_signature(out)
    if sig and json.dumps(sig) != proof[2]:
        return None, IMPORT
    if len(done) != len(windows):
        return None, BOUNDS
    counts = {int(w['n']): w.get('records') for w in windows}
    if any(type(n) is not int or n < 0 for n in counts.values()) or sum(counts.values()) != proof[0]:
        return None, COUNTS
    return (proof, {n: (*bounds, counts[n]) for n, bounds in done.items()}), None
