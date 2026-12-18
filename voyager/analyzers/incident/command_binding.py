"""Anonymous evidence about failed process joins. Alternative keys are never used to link."""
import bisect
import hashlib
import re
from collections import Counter

from .win_match import _norm_pid

LINKS = ('linked-field', 'linked-encoded-field', 'linked-time', 'linked-combined', 'changed-pid')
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


def caller_pid(raw):
    """Use named caller fields, not a target PID, provider execution PID or a PID in command text."""
    from .kerberos import _KV, _XML
    if re.search(r'<(?:Data\s|EventID\b)', raw, re.I):
        pairs = ((m[1], m[2]) for m in _XML.finditer(raw) if m[1])
    else:
        pairs = ((m[1], next((v for v in m.group(2, 3, 4) if v is not None), '')) for m in _KV.finditer(raw))
    pids = {_norm_pid(value) for name, value in pairs
            if name.lower().replace('_', '').replace(' ', '') in ('processid', 'subjectprocessid', 'callerprocessid', 'clientprocessid')}
    if not pids:
        match = re.search(r'(?im)^Process Information:[ \t]*\r?\n(?:\t[^\n]*\n)*?\t+Process ID:[ \t]*(\w+)[ \t]*\r?$', raw)
        if match:
            return _norm_pid(match[1])
    return pids.pop() if len(pids) == 1 else ''


class Probe:
    def __init__(self):
        self.counts = Counter(dict.fromkeys(WORDS, 0))
        self.forms = set()
        self.undated = {}
        self.failure = None
        self.host_only = Counter()

    def finish(self, hosts):
        if hosts is not None:
            self.counts['host-any'] += sum(n for h, n in self.host_only.items() if h in hosts)
        else:
            self.counts['index-incomplete'] += sum(self.host_only.values())
        return dict(self.counts)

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
    values = [probe.get(k, 0) for k in WORDS]
    if not all(type(n) is int and 0 <= n < 2**63 for n in values):
        return ''
    return '\n<meta name="voyager-binding-v1" content="' + ','.join(map(str, values)) + '">'


def line(head, rev, missing, linked):
    match = re.search(rb'<meta name="voyager-binding-v1" content="([0-9,]{1,1024})">', head)
    if not match or b',,' in match[1] or match[1].strip(b',') != match[1]:
        return ''
    values = [int(x) for x in match[1].split(b',')]
    if len(values) != len(WORDS) or sum(values[-len(LINKS):]) > linked or max(values[:-len(LINKS)]) > missing:
        return ''
    return f'\n- Command binding: report_rev {rev}; ' + '; '.join(f'{k} {n}' for k, n in zip(WORDS, values))
