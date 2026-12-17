"""An event's evidence as the report shows it: credentials and key material masked (I4), the payload a rule matched
isolated from its event, payloads folded into patterns, and how a record showed it (run as a process, in a request
URL or body, in a log)."""
import re

from voyager.analyzers.incident.fmt import _natural


_KEY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-{0,5})(.*?)(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)


_KRB5_HASH = re.compile(r"(\$krb5(?:tgs|asrep)\$\d+\$)([^\s\"'<>|;]{16,})", re.I)


_SECRET = re.compile(r"(?i)((?:\b|(?<=\\[rnt]))(?:[a-z0-9]+[_-]){0,3}(?:password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?key"
                     r"|auth[_-]?token|client[_-]?secret|authorization)[\"']?\s*[=:]\s*[\"']?"
                     r"(?:(?:basic|bearer|digest|negotiate|ntlm|token|apikey|api[_-]?key|oauth|hawk|kerberos|wsse|[a-z]{2,6}4-[a-z0-9-]+|hmac-?sha-?\d+|scram-?sha-?\d+(?:-plus)?|dpop|vapid|hoba|mutual)\s+)?)(?!(?<=\s)--?[A-Za-z])((?:(?!\\+(?:[rnt]|[\"']|u00(?:26|22|27|20|3[ce]|0[ad]|09)))[^\s\"'&,;|])+)")


# an auth scheme and its credential anywhere (field digest, 2026-12-10: "Authorization: Basic <credential>" kept it)
_SCHEME = re.compile(r"(?i)(\b(?:basic|bearer)\s+)([A-Za-z0-9+/._~-]{12,}=*)")


_AKID = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")


# an Authorization header with any scheme word (field digest v6: "Authorization: ApiKey <credential>" kept it), and
# a long token right after a mask, whatever masked the word before it
_AUTHZ = re.compile(r"(?i)(\bauthorization[\"']?\s*[=:]\s*[\"']?[A-Za-z][\w-]*\s+)([A-Za-z0-9+/._~-]{12,}=*)")


_AFTER_MASK = re.compile(r"(\*{4}\s+)(?![A-Za-z0-9_.-]+[=:])([A-Za-z0-9+/._~-]{16,}=*)")


# a secret joined to the account in a user field, "username":"<account>:<secret>" (field digest 23 kept it)
# stops at escaped line breaks (\r, \n, \t), escaped quotes (\"), JSON \u00xx delimiters, backticks, and JSON/code brackets
_USER_SECRET = re.compile(r"(?i)(\b(?:user(?:_?name)?|login|account)[\"']?\s*[=:]\s*[\"']?"
                          r"(?:(?!\\+(?:[rnt]|[\"']|u00(?:26|22|27|20|3[ce]|0[ad]|09)))[^\s\"'`&,;|:{}\[\]()<>])+?:)"
                          r"(?!\*{4})((?:(?!\\+(?:[rnt]|[\"']|u00(?:26|22|27|20|3[ce]|0[ad]|09)))[^\s\"'&,;|])+)")


_REQUEST = re.compile(r"\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|PROPFIND|CONNECT|TRACE) \S.*? HTTP/\d(?:\.\d)?")


# Necessary literals for the option, URL, key, ticket, field, scheme and already-masked rules below.
# Only after field protection and display decoding; Unicode always takes the full case-insensitive path.
_MARKERS = ('-----begin', '-u', '://', '$krb5', 'pass', 'pwd', 'secret', 'token', 'apikey', 'api_key',
            'api-key', 'accesskey', 'access-key', 'access_key', 'authorization', 'basic', 'bearer', '****', 'akia', 'asia')


def mask(text):
    """I4: credentials in clear and private key material masked; the key or name and its separator stay."""
    from voyager import pivot_graph
    from voyager.analyzers.incident import fields

    text = pivot_graph.mask_secret_options(text, "****")
    text = fields.protect(text, _SECRET)
    if text.isascii():
        low = text.lower()
        if not any(marker in low for marker in _MARKERS) and ('-' not in low or not pivot_graph._SECRET_HINT.search(text)):
            # No option can exempt a span without -u. The account:secret rule still applies.
            return _USER_SECRET.sub(lambda m: m.group(1) + "****", text) if ':' in text else text
    text = pivot_graph.mask_user_options(text, "****")
    text = pivot_graph.redact(text)
    text = _KEY.sub(lambda m: f"{m.group(1)} [key material removed] {m.group(3)}".rstrip(), text)
    text = _KRB5_HASH.sub(lambda m: f"{m.group(1)}[ticket hash removed]", text)
    text = _AUTHZ.sub(lambda m: m.group(1) + "****", text)
    text = _SECRET.sub(lambda m: m.group(1) + "****", text)
    text = _SCHEME.sub(lambda m: m.group(1) + "****", text)
    text = _AFTER_MASK.sub(lambda m: m.group(1) + "****", text)
    exempt = pivot_graph.user_option_exempt_spans(text)
    if exempt:
        pos_ex = [0]

        def _sub_user_secret(m):
            s2, e2 = m.start(2), m.end(2)
            i = pos_ex[0]
            while i < len(exempt) and exempt[i][1] <= s2:
                i += 1
            pos_ex[0] = i
            if i < len(exempt) and exempt[i][0] <= s2 and e2 <= exempt[i][1]:
                return m.group(0)
            return m.group(1) + "****"

        text = _USER_SECRET.sub(_sub_user_secret, text)
    else:
        text = _USER_SECRET.sub(lambda m: m.group(1) + "****", text)
    return _AKID.sub(lambda m: m.group(1)[:4] + "****", text)


def _record(raw):
    """The record an event carries: a whole record stored Base64-wrapped (base64:..., data:...;base64,...) read as
    the record it wraps, the way the rules read it (#83: it was shown as "base64:[encoded text]"); else the event
    itself (a URL-encoded record is display_text's)."""
    from voyager.analyzers.anomalies import encoded

    raw = str(raw or "")
    if not (encoded.record_wrapper(raw) and raw.lstrip()[:1] in "BbDd"):
        return raw
    views = encoded.views(raw, records_only=True)
    next(views)
    return next(views, raw)


def _event_text(raw):
    from voyager.analyzers.anomalies import rules
    from voyager.analyzers.incident import fields

    from voyager import pivot_graph

    raw = pivot_graph.mask_secret_options(_record(raw), "****")
    return mask(rules.display_text(fields.protect(raw, _SECRET)))


def isolate(raw, rule):
    """(payload, where) of an event the rule matched: in a web request, the decoded value of the parameter that
    matched (or the path); elsewhere, what the rule matched with its context (excerpt). Masked."""
    from voyager import families
    from voyager.analyzers.anomalies import encoded, rules
    from voyager.analyzers.incident import fields
    r = rules.BY_ID.get(rule)
    raw = _record(raw)

    def matched(s):
        normal = encoded.url_text(s)
        if r is None or r.rx is None or r.rx.search(normal):
            return rules.display_text(s)
        return next((encoded.redact_blobs(text) for text in encoded.views(s) if r.rx.search(text)), None)
    got = None
    m = _REQUEST.search(raw)
    if m:
        method, target = m.group(0).split(" ", 1)[0], m.group(0).split(" ", 1)[1].rsplit(" HTTP/", 1)[0]
    else:
        # a request logged as a structured record (method and uri fields, no request line; field digest v9)
        _, got = families.read({"_raw": raw})
        got = got or {}
        method, target = got.get("method"), got.get("uri") or got.get("url")
        if not (method and target):
            method = target = None
    if target:
        path, _, query = target.partition("?")
        dpath = rules.display_text(path)
        for part in encoded.query_parts(query):
            field = next(fields.sensitive_fields(part, _SECRET, query=True), None)
            if field and field.start == 0 and matched(part) is not None:
                return "****", f"in parameter {field.key} of {mask(dpath)}"
            k, eq, v = part.partition("=")
            key = encoded.query_key(k)
            value = v if eq else k
            hit = matched(value)
            if hit is None and (not eq or (matched(key + eq + v) is None and matched(part) is None)):
                continue
            payload = hit if hit is not None else rules.display_text(value)
            if eq:
                # Credential masks need the field name. Strip it only after masking the pair.
                return mask(key + eq + payload).partition(eq)[2], f"in parameter {mask(key)} of {mask(dpath)}"
            return mask(payload), f"in the query of {mask(dpath)}"
        hit = matched(path)
        if hit is not None:
            return mask(hit), "in the path"
        hit = matched(target)
        if hit is not None:
            return mask(hit), "in the request"
    if not target:
        # a process record (an audit EXECVE, a process creation event): the command line it ran, as its family
        # parser reads it, is the payload, not the shell path the rule matched (field digest v6).
        # A sudo approval record alone does not confirm the command ran as a process.
        cmd = (got or {}).get("command") or (got or {}).get("command_line")
        if cmd:
            from voyager import pivot_graph
            from voyager.families import base as fam_base, unix as unix_fam
            ev_obj = None
            for cand in (raw, *fam_base.decoded_records(raw)):
                ev_obj, _ = unix_fam._audit_json_obj(cand)
                if ev_obj is not None:
                    break
            if ev_obj is not None:
                execve, title = ev_obj.get("EXECVE"), ev_obj.get("PROCTITLE")
                argv = (execve.get("ARGV") if isinstance(execve, dict) and execve.get("ARGV") else None) or (
                    title.get("ARGV") if isinstance(title, dict) and title.get("ARGV") else None)
                if isinstance(argv, list) and argv:
                    cmd = " ".join(pivot_graph.mask_secret_argv(argv, "****"))
            where = ("requested via sudo"
                     if rule == "unix.sudo" or str((got or {}).get("program") or "").lower() == "sudo"
                     else "run as a process")
            return mask(_ESCAPED_BREAK.sub(" ", rules.matching_text(str(cmd), rule)).strip()), where
    # not a request, or the match is outside its URL (a body, another field): what matched, and the request that
    # carried it (a command carried by a request is not one that ran)
    return excerpt(rules.matching_text(fields.protect(raw, _SECRET), rule), rule), (
        f"outside the URL of {method} {mask(dpath)}" if target else "")


def pattern(payload):
    """A payload with its numbers as N: payloads that differ only by numbers (ids, delays, offsets) share one."""
    return re.sub(r"\d+", "N", payload)


def patterns(payloads):
    """{(payload, where): [count, first, hosts]} as patterns in time order: [{pattern, where, count, first, items,
    hosts_of}], items being (payload, count, first) in time order and hosts_of each payload's hosts. Every payload
    stays in its pattern."""
    out = {}
    for (p, where), (c, t, *hs) in payloads.items():
        g = out.setdefault((pattern(p), where), {"pattern": pattern(p), "where": where, "count": 0, "first": None,
                                                 "items": [], "hosts_of": {}})
        g["count"] += c
        g["items"].append((p, c, t))
        if hs:
            g["hosts_of"][p] = sorted(set(g["hosts_of"].get(p, ())) | set(hs[0]))
        if t is not None and (g["first"] is None or t < g["first"]):
            g["first"] = t
    key = (lambda t: (t is None, t or 0))
    for g in out.values():
        g["items"].sort(key=lambda x: (*key(x[2]), _natural(x[0])))
    return sorted(out.values(), key=lambda g: (*key(g["first"]), g["pattern"]))


CONTEXT = 40    # characters kept on each side of what a rule matched, out to the nearest whole word


# a line break escaped once or more (JSON inside JSON: \n, \\n), read as a space; not when a lowercase letter or digit
# follows, so Windows paths (C:\new\tools) keep their backslashes
_ESCAPED_BREAK = re.compile(r"\\+[nrt](?![a-z0-9])")


_ESCAPES = re.compile(r"\\{2,}")                 # a backslash escaped once per level of nesting (field digest v12)


def excerpt(text, rule):
    """The evidence of an event that is not a web request: what its rule matched, from where the match starts (the
    payload starts there: the command, the key, the header) to CONTEXT characters after it, cut at a whole word,
    masked. The whole event stays in the report's appendix (owner, 2026-12-10: a step showed
    every event in full, not the relevant part)."""
    from voyager.analyzers.anomalies import rules
    text = _ESCAPES.sub(r"\\", _ESCAPED_BREAK.sub(" ", text))
    r = rules.BY_ID.get(rule)
    m = r.rx.search(text) if r is not None and r.rx is not None else None
    if m is None:
        return mask(text.strip())
    a, b = m.start(), min(len(text), m.end() + CONTEXT)
    if b < len(text):
        sp = [x.start() for x in re.finditer(r"\s", text[m.end():b])]
        b = m.end() + sp[-1] if sp else b                # one long token after the match: cut it at CONTEXT
    return ("… " if a > 0 else "") + mask(text[a:b].strip()) + (" …" if b < len(text) else "")


def _channel(where):
    """How a record showed its evidence: run as a process, in a request's URL, elsewhere in a request, in a log."""
    if where == "run as a process":
        return "ran"
    if where.startswith("outside the URL"):
        return "body"
    return "url" if where.startswith("in ") else "log"


def _step_channel(s):
    return _channel((s["patterns"][0].get("where") or "") if s["patterns"] else "")


def _bare(excerpt):
    """An excerpt without the marks of the event text cut around it."""
    return excerpt.removeprefix("… ").removesuffix(" …")


def _hider(steps):
    """text -> text with each credential value the detections hold named by its row ("password of jdoe (K1)"): a
    value isolated as a payload (a URL parameter's value) carries no name mask() could see; in clear only in
    Credentials found."""
    names = {}
    for s in steps:
        for r in s.get("creds") or []:
            if len(r["value"]) >= 4:
                acc = (r.get("account") or "").strip()
                names.setdefault(r["value"], f"password of {acc} ({r['n']})" if acc else f"password {r['n']}")
    if not names:
        return lambda text: text
    parts = []
    for v in sorted(names, key=len, reverse=True):
        left = r"(?<![A-Za-z0-9_./-])" if v[0].isalnum() else ""
        right = r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])" if v[-1].isalnum() else ""
        parts.append(f"{left}{re.escape(v)}{right}")
    rx = re.compile("|".join(parts))
    return lambda text: rx.sub(lambda m: names[m.group(0)], text) if text else text
