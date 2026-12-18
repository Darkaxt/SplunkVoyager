"""Anonymous evidence about failed process joins. Alternative keys are never used to link."""
import bisect
import hashlib
import re
from collections import Counter

from .win_match import _norm_pid

LINKS = ('linked-field', 'linked-encoded-field', 'linked-time', 'linked-combined', 'changed-pid')
SOURCES = ('pid-flat', 'pid-xml', 'pid-classic', 'pid-subject', 'pid-alias', 'pid-conflict', 'pid-excluded',
           'pid-absent', 'pid-restored', 'kept-starts', 'usable-starts', 'with-command', 'example-starts')
JOIN = ('pid-role-resolved', 'pid-repeat', 'pid-role-conflict', 'explicit-hosts', 'kept-hosts', 'launch-hosts',
        'kept-overlap', 'host-overlap', 'host-alternate', 'no-pulled-launch', 'host-proof-unknown')
CONFLICT = 'conflicting caller process IDs'
UNDATED = 'the original pull has no verified time bounds'
WORDS = ('host-any', 'host-form', 'numeric-pid', 'later', 'within-minute', 'within-hour', 'within-day', 'over-day',
         'no-prior', 'already-ended', 'undated-current', 'undated-old', 'undated-gap', 'missing-run', 'unknown-run',
         'open-error', 'schema-error', 'window-error', 'coverage-error', 'gap-error', 'key-error', 'launch-error',
         'old-window', 'partial-window', 'index-incomplete') + LINKS


def first_record(seen, machine, text, t, item, sample, prior):
    # Auth blocks precede graph examples (local clock) and samples (original _time).
    # Only samples consult the alternate identity: never suppress another primary event.
    from voyager.common import to_epoch
    host = machine.strip().lower()
    payload = text.encode('utf-8', 'replace')

    def digest(clock, prefix=''):
        return hashlib.blake2b(f'{prefix}{host}|{clock!r}|'.encode('utf-8', 'replace') + payload,
                               digest_size=12).digest()

    if sample:
        if seen.contains_digest(digest(t, 'graph:')):
            return False
        if isinstance(item[1], str) and ':' in item[1]:
            local = to_epoch(item[1], naive='local')
            if local != t and seen.contains_digest(digest(local)):
                return False
    elif len(item) == 8 and prior != t:
        seen.add_bytes(digest(prior, 'graph:'))
    return seen.add_bytes(digest(t))


_MESSAGE = re.compile(r'(?im)^Process Information:[ \t]*\r?\n(?:\t[^\n]*\n)*?\t+Process ID:[ \t]*(\w+)[ \t]*\r?$')
_ORIGINS = ('xml', 'kv', 'message', 'canonical')
PAIRS = tuple(f'pid-{a}-{b}' for i, a in enumerate(_ORIGINS) for b in _ORIGINS[i:])


_SPELLINGS = ('ProcessID', 'ProcessId', 'spaced', 'underscore', 'other')
KV = (tuple(f'kv-{a}-{b}' for a in _SPELLINGS for b in _SPELLINGS)
      + ('kv-subject', 'kv-caller', 'kv-client', 'kv-more', 'kv-dec-hex', 'kv-hex-dec', 'kv-dec-dec', 'kv-hex-hex',
         'kv-thread-first', 'kv-thread-second', 'kv-image-first', 'kv-image-second', 'kv-across-target',
         'kv-across-message', 'kv-across-subject', 'kv-across-computer', 'miss-timed', 'miss-no-time'))
_ALL = WORDS + SOURCES + JOIN + PAIRS + KV


def _kv_shape(name):
    if name in ('ProcessID', 'ProcessId'):
        return name
    return 'spaced' if ' ' in name else 'underscore' if '_' in name else 'other'


def _kv_proof(raw, seen, roles, counts):
    # First two distinct numeric IDs in input order per role, never chosen for matching.
    found = set()
    for role, values in seen.items():
        if len(values) < 2:
            continue
        if len(roles[role]) > 2:
            found.add('kv-more')
        a, b = values.values()
        if role == 'processid':
            found.add(f'kv-{a[0]}-{b[0]}')
        else:
            found.add('kv-' + role.removesuffix('processid'))
        found.add(f'kv-{a[1]}-{b[1]}')
        for pos, entry in (('first', a), ('second', b)):
            for key, word in (('Thread_?ID', 'thread'), ('Process_?Name', 'image')):
                if re.compile(r'[\s,;]+' + key + r'\s*=', re.I).match(raw, entry[3]):
                    found.add(f'kv-{word}-{pos}')
        for key, word in (('TargetServerName', 'target'), ('Message', 'message'),
                          ('SubjectUserName|SubjectLogonId', 'subject'), ('Computer|ComputerName', 'computer')):
            if re.compile(r'\b(?:' + key + r')\s*=', re.I).search(raw, a[3], b[2]):
                found.add('kv-across-' + word)
    counts.update(found)


def _repeat_pairs(raw, roles, leaf, extra, xml, counts):
    """One count per disagreeing source pair per event, never one per spelling or occurrence.
    Only diagnose IDs already involved in a repeated role; a message cannot introduce a new candidate."""
    found = set()
    for role, ids in roles.items():
        if len(ids) < 2:
            continue
        # When the family merely projects a parsed value it is not a second origin.
        canonical = {extra} if role == leaf and extra else set()
        sources = {'xml' if xml else 'kv': ids - canonical, 'canonical': canonical}
        if role == 'processid':
            sources['message'] = ids.intersection(_norm_pid(m[1]) for m in _MESSAGE.finditer(raw))
        for i, a in enumerate(_ORIGINS):
            if not sources.get(a):
                continue
            for b in _ORIGINS[i:]:
                if sources.get(b) and len(sources[a] | sources[b]) > 1:
                    found.add(f'pid-{a}-{b}')
    counts.update(found)


_THREAD = re.compile(r'[\s,;]+Thread_?ID\s*=', re.I)


def caller(raw, counts):
    """Use the family's decoded field and provenance. A target or system execution ID is not a caller."""
    from voyager import families
    from .kerberos import _KV, _XML
    fam, got, src, _, _ = families.read_view({'_raw': raw})
    if not fam or fam.name != 'windows':
        got, src = {}, {}
    key = src.get('process_id', '').lower()
    native = re.fullmatch(r'(?:event\.)?eventdata\.data\[(\w+)\]', key)
    leaf = native[1] if native else key.removeprefix('winlog.event_data.').removeprefix('event_data.')
    allowed = ('processid', 'subjectprocessid', 'callerprocessid', 'clientprocessid')
    canonical = _norm_pid(got.get('process_id')) if leaf in allowed else ''
    # The family selects one field. Keep the v100 subject/section support and reject competing numeric IDs.
    xml = re.search(r'<(?:Data\s|EventID\b)', raw, re.I)
    if xml:
        pairs = ((m, m[2]) for m in _XML.finditer(raw) if m[1])
    else:
        pairs = ((m, next((v for v in m.group(2, 3, 4) if v is not None), '')) for m in _KV.finditer(raw)
                 if not m.start() or raw[m.start() - 1] not in '.@-')
    # An explicitly labelled subject/caller outranks a generic process. Client is a fallback only.
    # Never choose between disagreeing IDs of the same role by field order or launch availability.
    roles = {name: set() for name in allowed}
    rendered = set()
    seen = {}
    # Flattened System.Execution has a decimal ProcessID next to ThreadID before Computer
    # and the event data. Keep it separate even if the family projected it as process_id.
    writer = ''
    computer = subject_field = target_field = False
    early_pid = False
    for match, value in pairs:
        name = match[1].lower().replace('_', '').replace(' ', '')
        if not xml:
            if name in ('computer', 'computername'):
                computer = True
            elif name in ('subjectusername', 'subjectlogonid'):
                subject_field = True
            elif name == 'targetservername':
                target_field = True
            elif (match[1] == 'ProcessID' and not (writer or computer or subject_field or target_field or rendered)
                  and value.isdecimal() and _THREAD.match(raw, match.end())):
                writer = _norm_pid(value)
                writer_pos = ('ProcessID', 'dec', match.start(), match.end())
                continue
            elif writer and name in allowed and not (computer and subject_field and target_field):
                early_pid = True
        if name in allowed:
            pid = _norm_pid(value)
            rendered.add(pid)
            if pid:
                roles[name].add(pid)
                if not xml and len(roles[name]) <= 2:
                    seen.setdefault(name, {}).setdefault(pid, (_kv_shape(match[1]),
                                                               'hex' if value.lower().startswith('0x') else 'dec',
                                                               match.start(), match.end()))
    if writer and computer and subject_field and target_field and not early_pid:
        if key == 'processid' and canonical == writer:
            canonical = ''
    elif writer:
        # Incomplete header evidence: restore both the candidate and its original diagnostic position.
        positions = {writer: writer_pos}
        for pid, position in seen.get('processid', {}).items():
            if pid != writer:
                positions[pid] = position
                break
        seen['processid'] = positions
        roles['processid'].add(writer)
        rendered.add(writer)
        writer = ''
    if any(len(values) > 1 for values in seen.values()):
        _kv_proof(raw, seen, roles, counts)
    extra = canonical if canonical and canonical not in roles[leaf] else ''
    if canonical:
        roles[leaf].add(canonical)
    if any(len(group) > 1 for group in roles.values()):
        _repeat_pairs(raw, roles, leaf, extra, xml, counts)
    subject = roles['subjectprocessid'] | roles['callerprocessid']
    ids = subject or roles['processid'] or roles['clientprocessid']
    source = 'pid-xml' if xml else 'pid-flat'
    if subject:
        source = 'pid-subject' if roles['subjectprocessid'] else 'pid-alias'
    elif not roles['processid'] and ids:
        source = 'pid-alias'
    if len(ids) == 1 and ((writer and writer not in ids) or len(set.union(*roles.values())) > 1):
        counts['pid-role-resolved'] += 1
    elif len(ids) > 1:
        counts['pid-repeat' if any(len(group) > 1 for group in roles.values()) else 'pid-role-conflict'] += 1
    elif canonical and rendered != {canonical}:
        counts['pid-restored'] += 1
    if not ids:
        match = _MESSAGE.search(raw)
        if match and (pid := _norm_pid(match[1])):
            ids.add(pid)
            source = 'pid-classic'
    if len(ids) != 1:
        source = 'pid-conflict' if ids else 'pid-excluded' if key else 'pid-absent'
    counts[source] += 1
    return got, next(iter(ids)) if len(ids) == 1 else '', source == 'pid-conflict'


class Probe:
    def __init__(self):
        self.counts = Counter(dict.fromkeys(_ALL, 0))
        self.forms = set()
        self.undated = {}
        self.failure = None
        self.host_only = Counter()
        self.explicit, self.kept, self.recorded = set(), set(), set()

    def record_host(self, host, *, explicit=False, kept=False):
        # Records, not just joinable PIDs. Never infer upstream availability from a case's host inventory.
        group = self.explicit if explicit else self.recorded
        if not host or (len(group) >= 50000 and host not in group):
            self.counts['host-proof-unknown'] = 1
            return
        group.add(host)
        if kept:
            self.kept.add(host)

    def finish(self, hosts):
        if hosts is not None:
            self.counts['host-any'] += sum(n for h, n in self.host_only.items() if h in hosts)
        else:
            self.counts['index-incomplete'] += sum(self.host_only.values())
        c = self.counts
        if hosts is None or self.failure:
            c['host-proof-unknown'] = 1
        # Keep positive observations even on an incomplete read, but never report absence from one.
        c['explicit-hosts'], c['kept-hosts'], c['launch-hosts'] = map(len, (self.explicit, self.kept, self.recorded))
        c['kept-overlap'] = len(self.explicit & self.kept)
        c['host-overlap'] = len(self.explicit & self.recorded)
        absent = self.explicit - self.recorded
        forms = {(h.partition('.')[0], '.' in h) for h in self.recorded}
        c['host-alternate'] = sum((h.partition('.')[0], '.' not in h) in forms for h in absent)
        if not c['host-proof-unknown']:
            c['no-pulled-launch'] = len(absent)
        return dict(c)

    def linked(self, change, times, ends, starts, sess, image):
        # Attribute a recovery only where the previous key could not have linked.
        from .kerberos import _same_image
        field, encoded, old_t = change
        if field == 'changed':
            self.counts['changed-pid'] += 1
            return
        time = old_t is None
        if old_t is not None:
            i, j = bisect.bisect_right(times, old_t), bisect.bisect_left(ends, old_t)
            if not i or (j and ends[j - 1] >= times[i - 1]):
                time = True
            else:
                group = starts[times[i - 1]]
                one = next(iter(group.values()))
                time = (len(group) != 1 or not one[2] or (sess and one[1] and sess != one[1])
                        or not _same_image(image, one[5]))
        if field or time:
            key = 'linked-combined' if field and time else 'linked-time' if time else (
                'linked-encoded-field' if encoded else 'linked-field')
            self.counts[key] += 1

    def launch(self, host, pid):
        if self.forms is not None:
            short, dot, _ = host.partition('.')
            self.forms.add((short, bool(dot), pid))
            if len(self.forms) > 100000:
                self.forms = None

    def miss(self, cov, run, host, pid, t, times, reason, ended):
        from . import launch_coverage as lc
        c = self.counts
        if not run and len(cov.runs) == 1:
            run = next(iter(cov.runs))
        if self.failure:
            c[self.failure] += 1
        elif run in self.undated:
            c[self.undated[run]] += 1
        elif not run and len(cov.runs) > 1:
            c['missing-run'] += 1
        elif run and run not in cov.runs:
            c['unknown-run'] += 1
        elif reason == lc.REBUILD:
            c['old-window'] += 1
        elif reason and any(part in (lc.REPLAY, lc.READ, lc.PARSE, lc.LARGE) for part in reason.split('; ')):
            c['partial-window'] += 1
        c['miss-no-time' if t is None else 'miss-timed'] += 1
        if not pid or t is None:
            if host and (host in self.host_only or len(self.host_only) < 50000):
                self.host_only[host] += 1
            elif host:
                c['index-incomplete'] += 1
            return
        if self.forms is None or cov.launch_hosts is None:
            c['index-incomplete'] += 1
        if not host:
            return
        if times or (cov.launch_hosts is not None and host in cov.launch_hosts):
            c['host-any'] += 1
        short, dot, _ = host.partition('.')
        if self.forms is not None and (short, not bool(dot), pid) in self.forms:
            c['host-form'] += 1
        if times:
            c['numeric-pid'] += 1
        i = bisect.bisect_right(times, t)
        if not i:
            c['no-prior'] += 1
        elif ended:
            c['already-ended'] += 1
        if i < len(times):
            delta = times[i] - t
            c['later'] += 1
            c['within-minute' if delta <= 60 else 'within-hour' if delta <= 3600 else
              'within-day' if delta <= 86400 else 'over-day'] += 1


def header(ka):
    probe = ka.get('command_binding')
    if not probe:
        return ''
    values = [probe.get(k, 0) for k in _ALL]
    if not all(type(n) is int and 0 <= n < 2**63 for n in values):
        return ''
    return '\n<meta name="voyager-binding-v5" content="' + ','.join(map(str, values)) + '">'


def read(head, missing, linked):
    match = re.search(rb'<meta name="voyager-binding-v[12345]" content="([0-9,]{1,2400})">', head)
    if not match or b',,' in match[1] or match[1].strip(b',') != match[1]:
        return ''
    numbers = [int(x) for x in match[1].split(b',')]
    words = WORDS + SOURCES + JOIN if b'voyager-binding-v3' in match[0] else (
        WORDS + SOURCES if b'voyager-binding-v2' in match[0] else WORDS)
    if b'voyager-binding-v4' in match[0]:
        words = WORDS + SOURCES + JOIN + PAIRS
    if b'voyager-binding-v5' in match[0]:
        words = _ALL
    if len(numbers) != len(words) or any(v >= 2**63 for v in numbers):
        return ''
    values = numbers[:len(WORDS)]
    if sum(values[-len(LINKS):]) > linked or max(values[:-len(LINKS)]) > missing:
        return ''
    return dict(zip(words, numbers))


def line(head, rev, missing, linked):
    counts = read(head, missing, linked)
    if not counts:
        return ''
    if counts.get('host-proof-unknown'):
        counts['no-pulled-launch'] = 'unknown'
    counts = {k: v for k, v in counts.items() if v or not k.startswith('kv-')}
    return f'\n- Command binding: report_rev {rev}; ' + '; '.join(f'{k} {n}' for k, n in counts.items())


def notice(counts, reason):
    if (reason in ('unverified', 'no-match', 'no-pid', 'pid-conflict', 'no-coverage') and counts
            and counts.get('explicit-hosts') and not counts.get('host-proof-unknown', 1)
            and not counts.get('host-alternate', 1) and not counts.get('host-overlap', 1)
            and not any(counts.get(k) for k in ('old-window', 'partial-window', 'undated-gap', 'undated-old'))
            and counts.get('no-pulled-launch') == counts['explicit-hosts']):
        return 'no-launch-records'
    return reason
