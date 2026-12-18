"""Fixed vocabulary for saved command gaps. Candidate rows are not events."""
import re
from collections import Counter

from . import command_binding, launch_coverage as lc

BUCKETS = ('time-lost', 'no-pid', 'no-host-launch', 'pre-window', 'rejected', 'mixed', 'other')
_LABELS = {'no process id': 'no-pid', 'no host or time on the record': 'missing-host-or-time',
           lc.NO_MATCH: 'no-match', lc.NO_COVERAGE: 'no-coverage', lc.REBUILD: 'history-gap',
           lc.INCOMPLETE: 'unverified', lc.ENDED: 'ended', lc.REPLAY: 'pull-not-updated',
           lc.READ: 'read-error', lc.LARGE: 'oversized', lc.PARSE: 'parse-error',
           'launch of another program': 'different-program', 'launch in another logon session': 'different-session',
           'launch without a command line': 'empty-command'}
WORDS = (*_LABELS.values(), 'ambiguous', 'other', 'pid-conflict')
_LABELS[command_binding.CONFLICT] = 'pid-conflict'
REJECTED = {'ended', 'different-program', 'different-session', 'ambiguous'}


def label(reason):
    if not isinstance(reason, str):
        return 'other'
    if reason == lc.UNDATED:
        return 'unverified'
    if reason.startswith('ambiguous:'):
        return 'ambiguous'
    if lc.REPLAY in reason.split('; '):
        return 'pull-not-updated'
    return _LABELS.get(reason, 'other')


def dominant(rows):
    counts = Counter()
    for row in rows:
        for gap in row.get('command_gaps') or ():
            count = gap.get('count')
            if type(count) is int and count > 0:
                counts[label(gap.get('reason'))] += count
    return max(WORDS, key=counts.__getitem__) if counts else None


def _saved_bucket(word, gap, classify):
    if word == 'no-pid':
        return word
    if word in REJECTED:
        return 'rejected'
    if word == 'empty-command':
        return 'other'
    a, b = gap.get('t0'), gap.get('t1')
    if type(a) not in (int, float) or type(b) not in (int, float) or a != b:
        return 'time-lost'
    if classify and classify(gap) == 'mixed':
        return 'mixed'
    return 'other'


def breakdown(ka, classify=None):
    """Two partitions: window/binding evidence and the analyzer's recorded reasons. Never infer a launch
    inventory from no-match. Older rows lose times, and group hosts include linked events in mixed rows."""
    from .kerberos import _image
    from .win_match import _norm_host
    reasons, buckets = Counter(), Counter()
    images, hosts, pairs = set(), set(), set()
    partial = False
    for row in ka['explicit_targets']:
        if not row.get('command_gaps'):
            continue
        image = _image(row.get('process'))
        if image:
            images.add(image)
        else:
            partial = True
        known = {_norm_host(g.get('host')) for g in row['command_gaps']}
        for item in row.get('unmatched') or ():
            host = _norm_host(item.get('host'))
            known.add(host)
            if host and item.get('pid'):
                pairs.add((host, str(item['pid'])))
        group = {_norm_host(h) for h in row.get('hosts') or ()} - {''}
        if not row.get('commands') or len(group) == 1:
            known.update(group)
        elif '' in known and not group.issubset(known):
            partial = True
        known.discard('')
        hosts.update(known)
        partial |= not known
        for gap in row['command_gaps']:
            word = label(gap.get('reason'))
            reasons[word] += gap['count']
            buckets[_saved_bucket(word, gap, classify)] += gap['count']
    measured = ka.get('command_buckets')
    if measured is not None:
        buckets = Counter({k: measured.get(k, 0) for k in BUCKETS})
    return (len(images), len(hosts), len(pairs), int(partial), int(measured is not None),
            *(buckets[k] for k in BUCKETS), *(reasons[k] for k in WORDS))


def describe(values, missing):
    if len(values) == 5 + len(BUCKETS) + len(WORDS) - 1:  # pre-v103
        values = (*values, 0)
    if len(values) != 5 + len(BUCKETS) + len(WORDS) or any(type(v) is not int or not 0 <= v < 2**63 for v in values):
        raise ValueError
    images, hosts, pairs, partial, measured = values[:5]
    buckets, reasons = values[5:5 + len(BUCKETS)], values[5 + len(BUCKETS):]
    if sum(buckets) != missing or sum(reasons) != missing:
        raise ValueError
    top = WORDS[reasons.index(max(reasons))] if missing else None
    parts = [f'{k} {v}' for k, v in zip(BUCKETS, buckets)]
    parts.extend((f'processes {images}', f'hosts {hosts}', f'observed-host-pids {pairs}',
                  'identity partial' if partial else 'identity grouped',
                  'launch-index measured' if measured else 'launch-index unknown'))
    parts.extend(f'{k} {v}' for k, v in zip(WORDS, reasons) if v)
    return top, '; '.join(parts)


def read_header(head):
    match = re.search(rb'<meta name="voyager-command-proof" content="([0-9,]{9,99})">', head)
    if not match:
        return None, None
    counts = tuple(int(v) for v in match[1].split(b','))
    if len(counts) != 5 or any(v >= 2**63 for v in counts) or counts[3] + counts[4] > counts[2]:
        raise ValueError
    detail = re.search(rb'<meta name="voyager-command-proof-detail" content="([0-9,]{1,1024})">', head)
    if not detail:
        return counts, None
    top, text = describe(tuple(int(v) for v in detail[1].split(b',')), counts[2])
    return counts, (command_binding.notice(command_binding.read(head, counts[2], counts[1]), top), text)
