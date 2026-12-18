"""Prove the original group pull without rerunning discovery or executing text from a manifest."""
import json
import re
import zipfile
from contextlib import closing

from voyager import common, topup

GROUP = 'not read: original group unavailable'
MEMBERS = 'not read: selected group membership is inconsistent'
REMOVED = 'not read: a selected group slot is no longer present'
MASK = 'not read: original credential masking cannot be proved'
NODE = 'not read: original node selection cannot be proved'
HASH = 'not read: original query hash missing'
QUERY = 'not read: original query hash does not match the selection'
CHUNKS = 'not read: legacy chunks or completion marker are incomplete'
RECEIPT = 'not read: existing import receipt reports errors or conflicting counts'
SIGNATURE = 'not read: original part signatures changed'
PARTS = 'not read: original per-window part names cannot be confirmed'
INVALID = 'not read: original part is unreadable or has invalid records'
SHORT = 'not read: original part count differs from its window'
COUNTS = 'not read: legacy record counts disagree'
BOUNDS = 'not read: original window bounds are missing or invalid'
APP = 'not read: original Splunk app missing'
STAGE = 'not read: group is now discovery only'
MANIFEST = 'not read: the pull\'s manifest cannot be read'
WORDS = {GROUP: 'no-group', MEMBERS: 'membership', REMOVED: 'removed-slot', MASK: 'mask',
         NODE: 'selection', HASH: 'no-hash', QUERY: 'query',
         CHUNKS: 'chunks', RECEIPT: 'bad-receipt', SIGNATURE: 'part-changed', PARTS: 'part-name',
         INVALID: 'part-invalid', SHORT: 'part-count', COUNTS: 'counts', BOUNDS: 'bounds', APP: 'app', STAGE: 'stage1', MANIFEST: 'manifest'}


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


def original(ed, run, pinned=None, *, selection_only=False):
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
        if len(members) != len(pairs) or (values is not None and not isinstance(values, list)):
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
    # Pruning compacts group.values but deliberately preserves each surviving search tag (gi).
    # The digest below binds the value to its actual slot; the list is not a slot-indexed array.
    if selection_only:
        slots = {i: members[i]['value'] for i in take if i in members}
        if any(i < 0 or not isinstance(v, str) or not v or (values is not None and v not in values)
               for i, v in slots.items()):
            return None, MEMBERS
        # A fresh selection, never an assertion that we reproduced the old query.
        return (idx, st, slots, (group.get('search') or {}).get('no_variants') is False), None
    if not set(take) <= members.keys():
        return None, REMOVED
    for i in take:
        value = members[i].get('value')
        if i < 0 or not isinstance(value, str) or not value or (values is not None and value not in values):
            return None, MEMBERS
    masks = [s['value'] for _, s in pairs if s.get('kind') == 'credential' and s.get('value')]
    if m.get('masked') and not masks and not text:
        return None, MASK
    # Older groups did not save no_variants. Neither form is accepted without the exact original digest.
    for expand in (False, True):
        terms = {i: pg.seed_terms(list(pg.variants(members[i]['value'])) if expand else
                                 [('as given', members[i]['value'])]) for i in take}
        q = pg.group_query(idx, st, terms, take)
        if se.query_hash(q) == m['query_sha256']:
            if m.get('masked') and text and se.mask_text(q, [v for s in masks for _, v in pg.variants(s)]) != text:
                return None, MASK
            return (q, masks, {'index': idx, 'sourcetype': st, 'seeds': list(map(str, take)), 'expanded': expand}), None
    return None, QUERY


def imported(con, run):
    rows = topup._rows(con, 'SELECT good, bad, parts_sig, imported_at FROM legacy_import WHERE run=?', (run,))
    return rows[0] if rows else None


def _verify_parts(out, windows, sig, check):
    """Before import receipts existed, a zero marker alone did not rule out skipped malformed lines."""
    from voyager import exportfiles, mapper_store as ms
    expected = {}
    for w in windows:
        if type(w['n']) is not int or w['n'] < 1 or w.get('file') != f"part-{w['n']:04d}.jsonl":
            return PARTS
        expected[w['file']] = w['records']
    try:
        parts = exportfiles.parts(out, 'jsonl')
        if not sig or {p.name for p in parts} != expected.keys() or exportfiles.parts(out, 'csv'):
            return PARTS
        for part in parts:
            check()
            count = 0
            with part.open() as stream:
                for line in stream:
                    if not line.strip():
                        continue
                    if not isinstance(json.loads(line), dict):
                        return INVALID
                    count += 1
                    if count % 5000 == 0:
                        check()
            if count != expected[part.name]:
                return SHORT
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, EOFError):
        return INVALID
    return None if sig == ms.parts_signature(out) else SIGNATURE


def prove_import(ed, out, run, pin, windows, done, check):
    """Negative rows are storage chunks, never time windows. Require a complete import of the whole pull."""
    from voyager import mapper_store as ms
    if (set(pin) != set(range(1 - len(pin), 1)) or pin.get(0) != (None, None, 0) or
            any(e is not None or lt is not None or type(n) is not int or n < 0 for e, lt, n in pin.values())):
        return None, CHUNKS
    with closing(topup._open(ed)) as con:
        proof = imported(con, run)
    total = sum(r for _, _, r in pin.values())
    if proof is not None and (proof[1] != 0 or proof[0] != total):
        return None, RECEIPT
    if len(done) != len(windows):
        return None, BOUNDS
    counts = {int(w['n']): w.get('records') for w in windows}
    if any(type(n) is not int or n < 0 for n in counts.values()) or sum(counts.values()) != total:
        return None, COUNTS
    sig = ms.parts_signature(out)
    if proof is None:
        if why := _verify_parts(out, windows, sig, check):
            return None, why
    elif sig and json.dumps(sig) != proof[2]:
        return None, SIGNATURE
    return (proof, {n: (*bounds, counts[n]) for n, bounds in done.items()}), None
