"""Module 2, DNS & Network Flows (docs/modules/dns.md): a typed module (4i) over the resolver and flow records the
pull already reads (the network family). It answers, per DNS source and client: which name resolved to which address,
and whether that client then attempted or reached the answered address within the answer's TTL, or was denied by
policy, and how much traffic went each way. A DNS answer, a policy allow or a SYN is never told as more than it is.
Semantics are the pinned upstreams': ocsf/ocsf-schema 8f2d17b events/network/{dns_activity,network_activity}.json
(query/response, answers as owner, type, rdata and TTL; a policy verdict apart from the connection's lifecycle),
zeek/zeek 8cef11e scripts/base/protocols/{conn,dns}/main.zeek (conn_state, the answers and TTLs vectors, ts + rtt as
the answer's time), elastic/integrations 3b8ed43 packages/zeek/data_stream/{dns,connection} and packages/netflow
ingest pipelines (grouped dns.answers; orig_ip_bytes/resp_ip_bytes as source.bytes/destination.bytes)."""
import ipaddress
import json
import re
from urllib.parse import unquote

from voyager.analyzers.base import Analyzer, record_key, record_text

# a TTL is followed at most this long (the join window); an answer that logs no TTL is followed this long, and says so
JOIN_WINDOW = 3600.0
UNKNOWN_TTL = 60.0
# policy verdicts (the source's own action word), apart from the lifecycle
POLICY = {"allow": "allow", "allowed": "allow", "accept": "allow", "accepted": "allow", "permit": "allow",
          "pass": "allow", "deny": "deny", "denied": "deny", "drop": "deny", "dropped": "deny", "reject": "deny",
          "rejected": "deny", "block": "deny", "blocked": "deny"}
# Zeek conn_state (conn/main.zeek): established (SF, S1-S3, RSTO, RSTR), a SYN with no reply (S0, SH, RSTOS0), a SYN
# the responder rejected (REJ); any other state does not say what happened
STATE = {"SF": "reached", "S1": "reached", "S2": "reached", "S3": "reached", "RSTO": "reached", "RSTR": "reached",
         "S0": "attempted", "SH": "attempted", "RSTOS0": "attempted", "REJ": "refused"}
OUTCOMES = ("reached", "attempted", "refused", "allowed", "denied", "unclear")
_NOERROR = ("noerror", "0")

# The record shape (#49): structured keys as keys (a JSON key, key=value, an XML element), never a bare word; each
# alternative is checked on its own anywhere in the text, so key order, line breaks and indentation never matter. Every
# alternative starts at a key's own punctuation (a key-closing quote, "=", "<") and checks the spelling behind it, so a
# line of prose is passed over at the speed of a character scan; a dotted prefix (dns.question.type) is allowed.
_DNS_LEAVES = ("qt", "qtype_name", "rcode_name", "response_code", "dns_question_type", "dns_response_code",
               "question", "question.type")
_SRC_LEAVES = ("src_ip", "src", "source_ip", "srcip", "src_addr", "saddr", "orig_h", "source-address", "source",
               "source.ip")
_FLOW_LEAVES = ("action", "act", "disposition", "deviceaction", "conn_state", "bytes", "bytes_total", "orig_ip_bytes",
                "resp_ip_bytes", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "packets")


def _behind(keys, end):
    return "(?:" + "|".join(f"(?<={re.escape(k + end)})" for k in keys) + ")"


def _element(keys):
    return r"(?:[\w.-]++:)?(?:" + "|".join(re.escape(k) for k in sorted(keys, key=len, reverse=True)) + r")[\s/>]"


def _anywhere(keys):
    return rf'[\s\S]*?(?:"(?=\s*:){_behind(keys, chr(34))}|={_behind(keys, "=")}|<{_element(keys)})'


def _shape():
    """One alternative per key syntax: a DNS key alone, or a source-address key with a policy, lifecycle or traffic
    key anywhere before or after it; and the Zeek dns/conn TSV layout (ts, uid, the four endpoint columns and the
    transport), which no family reads."""
    d, s, f = _DNS_LEAVES, _SRC_LEAVES, _FLOW_LEAVES
    out = []
    for lead, behind in (('"(?=\\s*:)', lambda k: _behind(k, chr(34))), ("=", lambda k: _behind(k, "=")),
                         ("<", _element)):
        out.append(f"{lead}(?:{behind(d)}|{behind(s)}(?={_anywhere(f)})|{behind(f)}(?={_anywhere(s)}))")
    out.append(r"\t[^\t\n]+\t[0-9a-f.:]+\t\d{1,5}\t[0-9a-f.:]+\t\d{1,5}\t(?:udp|tcp|icmp)\t")
    return "(?i)" + "|".join(out)


SHAPE = _shape()
_DNS_KEYS = frozenset(_DNS_LEAVES)
_SRC_KEYS = frozenset(_SRC_LEAVES)
_FLOW_KEYS = frozenset(_FLOW_LEAVES)
_FLOW_FIELDS = ("action", "conn_state", "bytes", "src_bytes", "dest_bytes", "src_payload_bytes", "dest_payload_bytes",
                "src_packets", "dest_packets")


def _plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _address(v):
    """An IP address in one spelling (IPv6 compressed); anything else is None and takes no part in a claim."""
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return None


def _name(v):
    """(canonical, shown) of a DNS name: compared case-insensitively, without the root dot and in its IDNA (ASCII)
    form, shown as the source spelled it (its transport quoting undone, the root dot left out); None for a name
    that does not encode."""
    shown = str(v or "").strip()
    if "%" in shown:
        shown = unquote(shown, errors="strict") if _quoted_ok(shown) else ""
    shown = shown.rstrip(".")
    if not shown or any(c.isspace() for c in shown):
        return None
    try:
        canon = shown.lower().encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return canon, shown


def _quoted_ok(s):
    try:
        unquote(s, errors="strict")
        return True
    except UnicodeDecodeError:
        return False


def _leaf(key):
    """The key as written in the text: the last part of a JSON path or a dotted key."""
    return str(key or "").rsplit(".", 1)[-1].lower()


def _keyed(r, field, leaves):
    """The reading's `field` came from a structured key the record shape names (never a word read from text): its
    last part as written, or for a nested path (dns.question.type, source.ip) the parent key the text holds."""
    key = str(r["src"].get(field) or "").lower()
    if key.startswith("text:"):
        return False
    return _leaf(key) in leaves or any(key == k or key.endswith("." + k) for k in leaves if "." in k)


def _int(v):
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _json(text):
    """The record's JSON object, or None."""
    i = text.find("{")
    if i < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[i:])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _path(obj, *names):
    """obj["a"]["b"] or obj["a.b"]: nested or flat keys alike."""
    for i in range(len(names), 0, -1):
        head = ".".join(names[:i])
        if head in obj:
            v = obj[head]
            return v if i == len(names) else (_path(v, *names[i:]) if isinstance(v, dict) else None)
    return None


def _ttl(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        t = float(v)
    except (TypeError, ValueError):
        return None
    return t if t >= 0 else None


def _answers(obj, question):
    """[(address, ttl or None, via names or None when the chain is not shown)] the response maps the question to:
    grouped answers (owner, type, data, ttl) through explicit CNAME owner->target edges, cycle-checked, to a
    terminal A/AAAA, the TTL the least along the chain; or Zeek's answers and TTLs vectors, whose addresses answer
    the question with the chain not shown when names are among them, so the TTL is the least of the whole vector. A
    value that is not an IP address takes no part."""
    grouped = _path(obj, "dns", "answers")
    if isinstance(grouped, list):
        edges, ends = {}, {}
        for a in grouped:
            if not isinstance(a, dict):
                continue
            owner = _name(a.get("name"))
            kind = str(a.get("type") or "").upper()
            if owner is None:
                continue
            if kind == "CNAME" and (target := _name(a.get("data"))):
                edges.setdefault(owner[0], []).append((target, _ttl(a.get("ttl"))))
            elif kind in ("A", "AAAA") and (ip := _address(a.get("data"))):
                if (ipaddress.ip_address(ip).version == 4) == (kind == "A"):
                    ends.setdefault(owner[0], []).append((ip, _ttl(a.get("ttl"))))
        out, at, ttls, via, seen = [], question, [], [], set()
        while True:
            seen.add(at)
            out = [(ip, _least(ttls + [t]), list(via)) for ip, t in ends.get(at, ())]
            nxt = edges.get(at, ())
            if out or len(nxt) != 1 or nxt[0][0][0] in seen:      # several targets, or a cycle: no single chain
                return out
            (target, shown), t = nxt[0]
            at, via, ttls = target, via + [shown], ttls + [t]
    values, ttls = obj.get("answers"), obj.get("TTLs")
    if isinstance(values, list):
        ttls = ttls if isinstance(ttls, list) and len(ttls) == len(values) else [None] * len(values)
        names = any(_address(v) is None for v in values)
        least = _least([_ttl(t) for t in ttls])
        return [(ip, least if names else _ttl(t), None if names else []) for v, t in zip(values, ttls)
                if (ip := _address(v))]
    return []


def _least(ttls):
    """The least TTL along a chain; unknown when any link's is unknown."""
    return None if any(t is None for t in ttls) else min(ttls)


class Dns(Analyzer):
    name = "dns"
    title = "DNS & Network Flows"
    description = "names resolved and the flows that followed"
    listed = False
    consumes = {"network": None}
    keeps = ("dns_answer", "flow")
    prefilter = SHAPE
    unread_hint = SHAPE
    lacking = "without the client, time, answer or address pair the module needs"

    @staticmethod
    def _typed(r):
        """"dns" (a query or response, by its own DNS keys; a bare domain is not one), "flow" (a policy, lifecycle or
        traffic key beside a source address key), or None."""
        f = r["fields"]
        if any(k in f and _keyed(r, k, _DNS_KEYS) for k in ("dns_type", "dns_rcode")):
            return "dns"
        if "src_ip" in f and _keyed(r, "src_ip", _SRC_KEYS) and any(k in f and _keyed(r, k, _FLOW_KEYS)
                                                                    for k in _FLOW_FIELDS):
            return "flow"
        return None

    def wants(self, r):
        return super().wants(r) and self._typed(r) is not None

    def observe(self, con, run, r):
        return self._dns(con, run, r) if self._typed(r) == "dns" else self._flow(con, run, r)

    def _dns(self, con, run, r):
        f = r["fields"]
        client, name = _address(f.get("src_ip")), _name(f.get("domain"))
        if client is None or name is None or r["t"] is None:
            return "lacking"
        rcode = str(f.get("dns_rcode") or "").strip().lower()
        if rcode and rcode not in _NOERROR:
            return False                                      # an error answers with no address
        obj = _json(record_text(r)) or {}
        answers = _answers(obj, name[0])
        if not answers:
            # an empty positive reply (NODATA) is told; a query with no reply logged is not
            return False if rcode or isinstance(_path(obj, "dns", "answers"), list) or "answers" in obj else "lacking"
        t = r["t"]
        if isinstance(obj.get("answers"), list):              # Zeek: ts is the query's; the answer's is ts + rtt
            rtt = _ttl(obj.get("rtt"))
            if rtt is None:
                return "lacking"
            t += rtt
        body = {"client": client, "name": name[0], "shown": name[1], "answered": t,
                "answers": [list(a) for a in answers], "idx": r["idx"], "st": r["st"], "rec": record_key(r)}
        self.keep(con, run, r, "dns_answer", body, {"principal": client})
        return True

    def _flow(self, con, run, r):
        f = r["fields"]
        client, dest = _address(f.get("src_ip")), _address(f.get("dest_ip"))
        if client is None or dest is None or r["t"] is None:
            return "lacking"
        out, inn = _int(f.get("src_bytes")), _int(f.get("dest_bytes"))
        if out is None and inn is None:
            out, inn = _int(f.get("src_payload_bytes")), _int(f.get("dest_payload_bytes"))
        total = _int(f.get("bytes")) if out is None and inn is None else None
        body = {"client": client, "dest": dest, "outcome": _outcome(f, inn), "out": out, "in": inn, "total": total,
                "idx": r["idx"], "st": r["st"], "rec": record_key(r)}
        self.keep(con, run, r, "flow", body, {"principal": client})
        return True

    def _seen(self, entities_dir):
        """The kept observations once per record: a plain and a decoded copy of one record are one; two are two."""
        out = {}
        for o in self.observations(entities_dir):
            b = o["body"]
            out.setdefault((b["idx"], b["st"], o["kind"], o["t"], b["rec"]), o)
        return sorted(out.values(), key=lambda o: (o["t"], o["kind"], json.dumps(o["body"], sort_keys=True)))

    def findings(self, entities_dir):
        seen = self._seen(entities_dir)
        answers = [a for o in seen if o["kind"] == "dns_answer" for a in _Answer.each(o)]
        groups = {}
        for o in seen:
            if o["kind"] != "flow":
                continue
            key, item = self._join(o, answers)
            if key is not None:
                groups.setdefault(key, []).append((item, o))
        return [self._finding(k, rows) for k, rows in sorted(groups.items())]

    @staticmethod
    def _join(o, answers):
        """(group, item) of one flow: (DNS source, client) and either ("name", canonical) when exactly one name this
        client's own answers gave for the address strictly before the flow and within its TTL, or ("alt", address,
        why) when answers exist but none may be claimed; (None, None) when no answer touches the address."""
        b, t = o["body"], o["t"]
        mine = [a for a in answers if a.ip == b["dest"] and a.client == b["client"]]
        valid = [a for a in mine if a.t < t < a.until]
        names = sorted({a.name for a in valid})
        if len(names) == 1:
            a = max(valid, key=lambda a: (a.t, a.idx, a.st))
            return (a.idx, a.st, b["client"]), ("name", names[0], tuple(sorted(set(valid), key=_Answer.order)))
        if names:
            shown = sorted({a.shown_of(valid) for a in valid})
            a = min(valid, key=_Answer.order)
            return (a.idx, a.st, b["client"]), ("alt", b["dest"], f"answered for {_and(shown)} within their TTL")
        same = [a for a in mine if a.t == t]
        old = [a for a in mine if a.t < t]
        other = [a for a in answers if a.ip == b["dest"] and a.client != b["client"] and a.t < t < a.until]
        for rows, why in ((same, lambda s, _: f"answered for {_and(s)} at the same instant, not before"),
                          (old, lambda s, rows: f"the answer for {_and(s)} had expired ({_ttls(rows)})"),
                          (other, lambda s, rows: f"answered for {_and(s)} to "
                                                  f"{_and(sorted({a.client for a in rows}))}, not to this client")):
            if rows:
                a = min(rows, key=_Answer.order)
                shown = sorted({x.shown for x in rows})
                return (a.idx, a.st, b["client"]), ("alt", b["dest"], why(shown, rows))
        return None, None

    def _finding(self, key, rows):
        idx, st, client = key
        named = {}
        alts = {}
        for item, o in rows:
            if item[0] == "name":
                named.setdefault(item[1], ([], set()))
                named[item[1]][0].append(o)
                named[item[1]][1].update(item[2])
            else:
                alts.setdefault((item[1], item[2]), []).append(o)
        parts = []
        for name, (flows, used) in sorted(named.items()):
            used = sorted(used, key=_Answer.order)
            shown = min(a.shown for a in used)
            for ip in sorted({o["body"]["dest"] for o in flows}):
                mine = [o for o in flows if o["body"]["dest"] == ip]
                via = sorted({v for a in used if a.ip == ip and a.via for v in a.via})
                hidden = any(a.via is None for a in used if a.ip == ip)
                how = ([f"via {_and(via)}"] if via else []) + (["chain not shown"] if hidden else []) + \
                      [_ttls([a for a in used if a.ip == ip])]
                parts.append(f"{shown} → {ip} ({', '.join(how)}): {_outcomes(mine)}")
        for (ip, why), flows in sorted(alts.items()):
            parts.append(f"{ip}: {why}: {_outcomes(flows)}")
        flows = [o for _, o in rows]
        used = {a for item, _ in rows if item[0] == "name" for a in item[2]}
        t0 = min([o["t"] for o in flows] + [a.t for a in used])
        if named:
            best = next(k for k in OUTCOMES if any(o["body"]["outcome"] == k for item, o in rows if item[0] == "name"))
            what = (min(a.shown for a in used if a.name == next(iter(named))) if len(named) == 1
                    else f"{len(named):,} resolved names")
            title = f"{client} " + {"reached": f"reached {what} after resolving it",
                                    "attempted": f"tried to reach {what} after resolving it",
                                    "refused": f"tried to reach {what} after resolving it",
                                    "allowed": f"had a policy allow to {what} after resolving it, no reply seen",
                                    "denied": f"was denied going to {what} after resolving it",
                                    "unclear": f"had flow records to {what} after resolving it"}[best]
            denied = any(o["body"]["outcome"] == "denied" for item, o in rows if item[0] == "name")
            rule, sev = "dns.resolved_flow", "medium" if denied else "low"
            why = "a client's flow to an address its own DNS answer gave, strictly after the answer and within its TTL"
        else:
            title = f"Flows from {client} to answered addresses not tied to one name"
            rule, sev = "dns.unattributed_flow", "low"
            why = ("flows to addresses DNS answered, without one name this client's own answer gave strictly before "
                   "them and within its TTL")
        return {"rule": rule, "severity": sev, "title": title, "t0": t0, "t1": max(o["t"] for o in flows),
                "count": len(flows) + len({(a.idx, a.st, a.rec, a.t) for a in used}), "accounts": [],
                "addresses": list(dict.fromkeys([client] + sorted({o["body"]["dest"] for o in flows}))),
                "criterion": why, "detail": "; ".join(parts), "idx": idx, "st": st}

    def analyze(self, events, out_dir, options):
        return ""


class _Answer:
    """One address one kept answer gave one client for one name, with the interval it may be followed in."""
    __slots__ = ("client", "name", "shown", "ip", "ttl", "via", "t", "until", "idx", "st", "rec")

    def __init__(self, o, ip, ttl, via):
        b = o["body"]
        self.client, self.name, self.shown, self.ip, self.ttl, self.via = (b["client"], b["name"], b["shown"], ip,
                                                                           ttl, via)
        self.t, self.idx, self.st, self.rec = b["answered"], b["idx"], b["st"], b["rec"]
        span = UNKNOWN_TTL if ttl is None else min(ttl, JOIN_WINDOW)
        self.until = self.t + span if span > 0 else self.t       # TTL 0: no interval

    @classmethod
    def each(cls, o):
        return [cls(o, ip, ttl, None if via is None else tuple(via)) for ip, ttl, via in o["body"]["answers"]]

    def order(self):
        return (self.t, self.idx, self.st, self.name, self.ip, self.rec)

    def shown_of(self, rows):
        return min(a.shown for a in rows if a.name == self.name)

    def __hash__(self):
        return hash((self.rec, self.ip, self.name, self.client))

    def __eq__(self, other):
        return isinstance(other, _Answer) and (self.rec, self.ip, self.name, self.client, self.t) == \
            (other.rec, other.ip, other.name, other.client, other.t)


def _ttls(answers):
    known = sorted({int(a.ttl) for a in answers if a.ttl is not None})
    unknown = any(a.ttl is None for a in answers)
    if not known:
        return f"TTL not logged, {int(UNKNOWN_TTL)} s assumed"
    span = f"TTL {known[0]} s" if len(known) == 1 else f"TTL {known[0]}-{known[-1]} s"
    return span + (f", or not logged ({int(UNKNOWN_TTL)} s assumed)" if unknown else "")


def _outcome(f, inn):
    """What the flow record shows: the policy's denial first, then the connection's lifecycle (Zeek conn_state),
    then traffic back from the destination, then the policy's allow; never more than the record says."""
    policy = POLICY.get(str(f.get("action") or "").strip().lower())
    if policy == "deny":
        return "denied"
    state = STATE.get(str(f.get("conn_state") or "").strip().upper())
    if state:
        return state
    if f.get("conn_state"):
        return "unclear"
    back = inn if inn is not None else _int(f.get("dest_packets"))
    if back:
        return "reached"
    return "allowed" if policy == "allow" else "unclear"


def _outcomes(flows):
    """Counts per outcome in a fixed order, with the bytes each way of the flows that reached the address."""
    out = []
    for k in OUTCOMES:
        rows = [o["body"] for o in flows if o["body"]["outcome"] == k]
        if not rows:
            continue
        n = _plural(len(rows), "time")
        if k == "reached":
            out.append(f"reached {n}{_volume(rows)}")
        else:
            out.append({"attempted": f"attempted {n} with no reply", "refused": f"refused by the destination {n}",
                        "allowed": f"allowed by policy {n}, no reply seen", "denied": f"denied by policy {n}",
                        "unclear": f"{_plural(len(rows), 'flow record')} without an outcome"}[k])
    return "; ".join(out)


def _volume(rows):
    sent = [b["out"] for b in rows if b["out"] is not None]
    got = [b["in"] for b in rows if b["in"] is not None]
    total = [b["total"] for b in rows if b["total"] is not None]
    parts = []
    if sent or got:
        parts.append(f"{sum(sent):,} bytes sent and {sum(got):,} received" if sent and got else
                     f"{sum(sent):,} bytes sent" if sent else f"{sum(got):,} bytes received")
    if total:
        parts.append(f"{sum(total):,} bytes in total, direction not logged")
    return (", " + ", ".join(parts)) if parts else ", volume not logged"


ANALYZER = Dns()
