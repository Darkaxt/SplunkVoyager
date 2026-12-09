"""
Transforms (one search from an entity to new facts) and machines (transforms chained over the new entities).

Built-ins are in builtin.json; JSON files in the `transforms_dir` setting add to them or override one by name.
A transform's `spl` template takes the entity values only through placeholders, each value quoted with
`pivot_graph.spl_quote`, so a value can never become SPL syntax:

    {terms}        every value and its encodings (pivot_graph.variants), OR'd: ("a" OR "a%2F")
    {field:NAME}   NAME="value" for every value, OR'd: (host="a" OR host="b")
"""
import json
import re
from pathlib import Path

from voyager import pivot_graph
from voyager.graph.entities import KINDS

HERE = Path(__file__).resolve().parent
_PLACEHOLDER = re.compile(r"\{(terms|field:([A-Za-z_][A-Za-z0-9_.]*))\}")


def _or(terms):
    return terms[0] if len(terms) == 1 else "(" + " OR ".join(terms) + ")"


def _valid_kinds(kinds):
    return isinstance(kinds, list) and kinds and all(k == "*" or k in KINDS for k in kinds)


class Registry:
    def __init__(self, transforms, machines, errors=()):
        self.transforms, self.machines, self.errors = transforms, machines, list(errors)

    @staticmethod
    def _takes(item, kind):
        return "*" in item["kinds"] or kind in item["kinds"]

    def for_kind(self, kind):
        pick = lambda d: [{k: v for k, v in x.items() if k != "spl"} for x in d.values() if self._takes(x, kind)]
        return {"transforms": pick(self.transforms), "machines": pick(self.machines)}

    def spl(self, name, kind, values):
        t = self.transforms[name]                       # KeyError: unknown transform
        if not self._takes(t, kind):
            raise KeyError(f"{name} doesn't take {kind}")
        values = [str(v) for v in values if str(v)]
        if not values:
            raise ValueError("no values")

        def fill(m):
            if m.group(1) == "terms":
                seen, terms = set(), []
                for v in values:
                    for _, var in pivot_graph.variants(v):
                        if var not in seen:
                            seen.add(var)
                            terms.append(pivot_graph.spl_quote(var))
                return _or(terms)
            return _or([f"{m.group(2)}={pivot_graph.spl_quote(v)}" for v in values])
        return _PLACEHOLDER.sub(fill, t["spl"])

    def machine(self, name):
        return self.machines[name]


def _check_transform(t):
    if not isinstance(t.get("name"), str) or not t["name"] or not isinstance(t.get("spl"), str):
        return "needs a name and an spl template"
    if not _valid_kinds(t.get("kinds")):
        return "kinds must be a list of entity kinds or [\"*\"]"
    rest = _PLACEHOLDER.sub("", t["spl"])
    if "{" in rest or "}" in rest:
        return "unknown placeholder in spl (use {terms} or {field:NAME})"
    if rest == t["spl"]:
        return "spl has no {terms} or {field:NAME}: it would ignore the entity"
    return None


def _check_machine(m, transforms):
    if not isinstance(m.get("name"), str) or not m["name"] or not _valid_kinds(m.get("kinds")):
        return "needs a name and kinds"
    steps = m.get("steps")
    if not isinstance(steps, list) or not steps:
        return "needs steps"
    for s in steps:
        if not isinstance(s, dict) or s.get("transform") not in transforms or not _valid_kinds(s.get("kinds")):
            return f"step {s!r}: unknown transform or bad kinds"
    if not isinstance(m.get("depth", len(steps)), int) or m.get("depth", len(steps)) < 1:
        return "depth must be a positive number"
    return None


def load(transforms_dir=None):
    """The built-ins plus the in-house folder (`transforms_dir`, default: the setting). Broken files or entries are
    skipped and listed in `Registry.errors`, so one bad file can't take the others down."""
    if transforms_dir is None:
        from voyager import voyager_settings
        transforms_dir = voyager_settings.load().get("transforms_dir") or ""
    files = [HERE / "builtin.json"]
    if transforms_dir and Path(transforms_dir).is_dir():
        files += sorted(Path(transforms_dir).glob("*.json"))
    transforms, machines, errors, raw_machines = {}, {}, [], []
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            errors.append(f"{f.name}: {e}")
            continue
        for t in doc.get("transforms") or []:
            err = _check_transform(t) if isinstance(t, dict) else "not an object"
            if err:
                errors.append(f"{f.name}: transform {t.get('name') if isinstance(t, dict) else t!r}: {err}")
                continue
            transforms[t["name"]] = {"name": t["name"], "label": str(t.get("label") or t["name"]),
                                     "kinds": list(t["kinds"]), "spl": t["spl"], "source": f.name}
        raw_machines += [(f.name, m) for m in doc.get("machines") or []]
    for fname, m in raw_machines:                      # after all transforms, so a machine may use any of them
        err = _check_machine(m, transforms) if isinstance(m, dict) else "not an object"
        if err:
            errors.append(f"{fname}: machine {m.get('name') if isinstance(m, dict) else m!r}: {err}")
            continue
        machines[m["name"]] = {"name": m["name"], "label": str(m.get("label") or m["name"]), "kinds": list(m["kinds"]),
                               "steps": [{"transform": s["transform"], "kinds": list(s["kinds"])} for s in m["steps"]],
                               "depth": int(m.get("depth", len(m["steps"]))), "source": fname}
    return Registry(transforms, machines, errors)
