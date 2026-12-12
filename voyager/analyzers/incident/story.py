"""The helpers the episode report shares (spec R6 retired this module's own linker and renderer: the one
linker is episodes.build, the one renderer is the report's): a change's words, the entities of a
detection, and the key entity's role in a change's events.

Generic: no wording of a particular source or attack."""
import re


def _key(typ, v):
    return (typ, str(v).lower())


def _step_ents(s, keys):
    out = {_key(typ, v): str(v) for (typ, v) in s["ents"] if str(v).lower() not in keys}
    for h in s["hosts"]:
        if str(h).lower() not in keys:
            out.setdefault(_key("host", h), str(h))
    return out


def _who(f):
    """The key entities a change is about (spec R1: drift is per key entity); an older stored result names none."""
    vals = [v for v in str(f.get("value") or "").split(" | ") if v]
    if not vals:
        return "the key entities"
    return vals[0] if len(vals) == 1 else ", ".join(vals[:-1]) + " and " + vals[-1]


def _onset_what(f):
    who = _who(f)
    if f["rule"] == "timeline.new":
        return f"first events of {who} in this source" + (", with a spike" if "spike" in f["title"].lower() else "")
    return {"timeline.back": f"{who} back in this source after a silence",
            "timeline.busy": f"a busy window of {who} in this source",
            "timeline.offhours": f"{who} active here at hours of the day never used before",
            "timeline.volume": "a volume spike in this source",
            "timeline.http": f"a burst of HTTP errors of {who} in this source",
            "timeline.secret": f"a spike of the secret reads of {who} in this source",
            "timeline.size": f"responses far larger than usual for {who} in this source"}.get(f["rule"], f"a spike of the events of {who} in "
                                                                               "this source")


_ROLE = re.compile(r'([A-Za-z_][\w.-]*)"?\s*(?:[=:]\s*"?|\s+)<key>')
_NOT_A_NAME = {"for", "from", "to", "by", "of", "on", "in", "at", "as", "with", "via", "and", "or", "the", "a", "an",
               "is", "was", "sudo", "su"}


def role(sig):
    """The name the message gives the key entity: a field before = or : ("user=<key>", "client": "<key>"), or a
    noun right before it ("user <key>"); "" when a preposition or a command stands there ("for <key>")."""
    m = _ROLE.search(sig)
    if not m or m.group(1).lower() in _NOT_A_NAME:
        return ""
    return m.group(1)


def roles_text(i):
    """The key entity's role in a change's events: as what it is named, by events, most first."""
    if not isinstance(i.get("kinds"), list) or not i["kinds"]:
        return ""
    by = {}
    for k in i["kinds"]:
        r = k.get("role") or role(k["sig"])          # spec R2: the field naming it; the words only without one
        n, c = by.get(r, (0, 0))
        by[r] = (n + k["n"], c + 1)
    parts, rest = [], ""
    for r, (n, c) in sorted(by.items(), key=lambda kv: (-kv[1][0], kv[0])):
        ev = f"{n:,} event{'' if n == 1 else 's'}" + (f" ({c} kinds)" if c > 1 else "")
        if r:
            parts.append(f"as {r} in {ev}")
        else:
            rest = f"and in {ev} by no field"
    # no field names it anywhere: nothing to say (the kinds below show where it sits)
    return "the key entity is named " + ", ".join(parts + [rest] if rest else parts) if parts else ""


OLD_PULL = ("the kinds of its events were not counted: the investigation was pulled before they were (Release 14); "
            "pull it again to see them")
