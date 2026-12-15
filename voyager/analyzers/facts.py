"""The facts an analyzer hands to the shared graph: entities and the relations between them (P1). A relation's first
and last time are null when none of its events had a readable time."""
from pathlib import Path

from voyager import common

VERSION = 1
ENTITY_KEYS = {"kind": str, "id": str, "attributes": dict}
RELATION_KEYS = {"source": str, "target": str, "kind": str, "first": (int, float, type(None)),
                 "last": (int, float, type(None)),
                 "count": int, "evidence": str}


def _check(item, keys, what, i):
    if not isinstance(item, dict):
        raise ValueError(f"{what} {i} is not an object")
    for k, typ in keys.items():
        if k not in item:
            raise ValueError(f"{what} {i} has no {k}")
        v = item[k]
        if isinstance(v, bool) or not isinstance(v, typ):
            raise ValueError(f"{what} {i}: {k} has the wrong type")


def validate(doc):
    """Raise ValueError unless doc has the facts shape."""
    if not isinstance(doc, dict):
        raise ValueError("facts are not an object")
    if doc.get("version") != VERSION:
        raise ValueError(f"facts version must be {VERSION}")
    if not isinstance(doc.get("analyzer"), str) or not doc["analyzer"]:
        raise ValueError("facts have no analyzer")
    for key, keys, what in (("entities", ENTITY_KEYS, "entity"), ("relations", RELATION_KEYS, "relation")):
        items = doc.get(key)
        if not isinstance(items, list):
            raise ValueError(f"facts have no {key} list")
        for i, item in enumerate(items):
            _check(item, keys, what, i)
    return doc


def write_facts(out_dir, name, entities, relations, coverage=None):
    """Write <name>_facts.json in out_dir and return its path."""
    payload = {"version": VERSION, "analyzer": name, "entities": list(entities),
               "relations": list(relations)}
    if coverage is not None:
        payload["coverage"] = coverage
    doc = validate(payload)
    path = Path(out_dir) / f"{name}_facts.json"
    common.write_json_atomic(path, doc)
    return path
