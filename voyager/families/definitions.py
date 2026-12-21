"""Declarative family definition loader and schema validator (Issue #180).

Definitions are pure data (JSON): no code execution, strict schema allowlists,
regexes compiled with a length safety guard, and code-only behaviors referenced
by name from a fixed engine registry.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable

from voyager.families.base import Family
from voyager.families.base import cached_token as token

DEFAULT_DEFS_DIR = Path(__file__).resolve().parent / "defs"
MAX_REGEX_LEN = 2048
_IP_TOKENS = frozenset({"<ipv4>", "<ipv6>"})

_TOP_REQUIRED = frozenset({"id", "version", "family", "layer", "fields", "recognised"})
_TOP_ALLOWED = _TOP_REQUIRED | frozenset({
    "priority",
    "signatures",
    "ignore_keys",
    "identity_fields",
    "aliases",
    "text_labels",
    "text_readers",
    "post_parse_helpers",
    "facts",
    "analyzer_status",
    "analyzer_note",
})
_SIG_ALLOWED = frozenset({"pattern"})
_READER_ALLOWED = frozenset({
    "label",
    "formats",
    "guard_substring",
    "pattern",
    "match_mode",
    "require_ip",
    "split_query",
    "helper",
    "stop_on_match",
})
_RECOGNISED_ALLOWED = frozenset({"all_of", "any_of", "matches", "any_of_matches"})
_FACT_REQUIRED = frozenset({"subject_kind", "subject_field", "relation", "object_kind", "object_field"})
_FACT_ALLOWED = _FACT_REQUIRED | frozenset({"subject_lower", "object_lower"})
_VALID_LAYERS = frozenset({"baseline", "environment"})
_VALID_MATCH_MODES = frozenset({"match", "search"})
_VALID_ANALYZER_STATUS = frozenset({"required", "not_yet"})


class DefinitionError(ValueError):
    """Raised when a family definition file is invalid or violates the schema."""


def _text_helpers() -> dict[str, Callable]:
    from voyager.families.http import (
        http_combined_reader,
        http_pipe_access_reader,
        http_tabular_access_reader,
    )
    return {
        "http_combined": http_combined_reader,
        "http_pipe_access": http_pipe_access_reader,
        "http_tabular_access": http_tabular_access_reader,
    }


_TEXT_HELPER_FIELDS = {
    "http_combined": frozenset({
        "method", "uri", "query", "time", "status", "bytes_out",
        "client_ip", "user", "host", "referrer", "user_agent",
    }),
    "http_pipe_access": frozenset({"method", "uri", "query", "client_ip", "status"}),
    "http_tabular_access": frozenset({"method", "uri", "query", "time", "client_ip", "status", "bytes_out"}),
}


def _post_parse_helpers() -> dict[str, Callable]:
    from voyager.families.http import (
        http_json_request_params_post_parse,
        http_response_status_post_parse,
    )
    return {
        "http_response_status": http_response_status_post_parse,
        "http_json_request_params": http_json_request_params_post_parse,
    }


_POST_PARSE_HELPER_FIELDS = {
    "http_response_status": frozenset({"status"}),
    "http_json_request_params": frozenset({"method", "uri", "query"}),
}


def _compile_regex(pattern: str, context: str) -> re.Pattern:
    if not isinstance(pattern, str) or not pattern:
        raise DefinitionError(f"{context}: regex pattern must be a non-empty string")
    if len(pattern) > MAX_REGEX_LEN:
        raise DefinitionError(f"{context}: regex length {len(pattern)} exceeds guard {MAX_REGEX_LEN}")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise DefinitionError(f"{context}: invalid regex: {exc}") from exc


def _check_keys(obj: dict, allowed: frozenset[str], context: str, required: frozenset[str] = frozenset()) -> None:
    if not isinstance(obj, dict):
        raise DefinitionError(f"{context}: expected object")
    unknown = set(obj) - allowed
    if unknown:
        raise DefinitionError(f"{context}: unknown fields: {sorted(unknown)}")
    missing = required - set(obj)
    if missing:
        raise DefinitionError(f"{context}: missing required fields: {sorted(missing)}")


def _str_list(val, context: str) -> tuple[str, ...]:
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise DefinitionError(f"{context}: expected list of strings")
    return tuple(val)


def _compile_reader(spec: dict, idx: int, helpers: dict[str, Callable], field_set: frozenset[str]) -> dict:
    ctx = f"text_readers[{idx}]"
    _check_keys(spec, _READER_ALLOWED, ctx, required=frozenset({"label"}))
    label = spec["label"]
    if not isinstance(label, str) or not label:
        raise DefinitionError(f"{ctx}.label: must be a non-empty string")
    has_pattern = "pattern" in spec
    has_helper = "helper" in spec
    if has_pattern == has_helper:
        raise DefinitionError(f"{ctx}: specify exactly one of 'pattern' or 'helper'")
    formats = frozenset(_str_list(spec["formats"], f"{ctx}.formats")) if "formats" in spec else None
    guard = spec.get("guard_substring")
    if guard is not None and not isinstance(guard, str):
        raise DefinitionError(f"{ctx}.guard_substring: expected string")
    stop = spec.get("stop_on_match", True)
    if not isinstance(stop, bool):
        raise DefinitionError(f"{ctx}.stop_on_match: expected boolean")
    if has_helper:
        hname = spec["helper"]
        if not isinstance(hname, str) or hname not in helpers:
            raise DefinitionError(f"{ctx}.helper: unknown helper {hname!r}")
        missing = _TEXT_HELPER_FIELDS[hname] - field_set
        if missing:
            raise DefinitionError(f"{ctx}.helper: helper {hname!r} emits undeclared fields: {sorted(missing)}")
        return {
            "label": label,
            "formats": formats,
            "guard": guard,
            "helper": helpers[hname],
            "stop": stop,
        }
    match_mode = spec.get("match_mode", "match")
    if match_mode not in _VALID_MATCH_MODES:
        raise DefinitionError(f"{ctx}.match_mode: must be 'match' or 'search'")
    compiled = _compile_regex(spec["pattern"], f"{ctx}.pattern")
    undeclared_groups = set(compiled.groupindex) - field_set
    if undeclared_groups:
        raise DefinitionError(f"{ctx}.pattern: undeclared capture fields: {sorted(undeclared_groups)}")
    require_ip = _str_list(spec["require_ip"], f"{ctx}.require_ip") if "require_ip" in spec else ()
    for k in require_ip:
        if k not in field_set or k not in compiled.groupindex:
            raise DefinitionError(f"{ctx}.require_ip: field {k!r} must be a declared capture group")
    split_query = spec.get("split_query")
    if split_query is not None:
        if not isinstance(split_query, str):
            raise DefinitionError(f"{ctx}.split_query: expected string")
        if split_query not in field_set or split_query not in compiled.groupindex:
            raise DefinitionError(f"{ctx}.split_query: field {split_query!r} must be a declared capture group")
        if "query" not in field_set:
            raise DefinitionError(f"{ctx}.split_query: 'query' must be a declared field")
    return {
        "label": label,
        "formats": formats,
        "guard": guard,
        "regex": compiled,
        "match_mode": match_mode,
        "require_ip": require_ip,
        "split_query": split_query,
        "stop": stop,
    }


def _compile_recognised(spec: dict, field_set: frozenset[str]) -> dict:
    ctx = "recognised"
    _check_keys(spec, _RECOGNISED_ALLOWED, ctx)
    if not spec:
        raise DefinitionError(f"{ctx}: must specify at least one condition")
    out: dict = {}
    for key in ("all_of", "any_of"):
        if key in spec:
            names = _str_list(spec[key], f"{ctx}.{key}")
            if not names:
                raise DefinitionError(f"{ctx}.{key}: expected non-empty list")
            undeclared = set(names) - field_set
            if undeclared:
                raise DefinitionError(f"{ctx}.{key}: undeclared fields: {sorted(undeclared)}")
            out[key] = names
    for key in ("matches", "any_of_matches"):
        if key in spec:
            m = spec[key]
            if not isinstance(m, dict) or not m:
                raise DefinitionError(f"{ctx}.{key}: expected non-empty object")
            undeclared = set(m) - field_set
            if undeclared:
                raise DefinitionError(f"{ctx}.{key}: undeclared fields: {sorted(undeclared)}")
            out[key] = tuple((k, _compile_regex(v, f"{ctx}.{key}.{k}")) for k, v in m.items())
    return out


def _compile_facts(specs: list, field_set: frozenset[str]) -> tuple[dict, ...]:
    if not isinstance(specs, list):
        raise DefinitionError("facts: expected list")
    out = []
    for idx, item in enumerate(specs):
        ctx = f"facts[{idx}]"
        _check_keys(item, _FACT_ALLOWED, ctx, required=_FACT_REQUIRED)
        for k in _FACT_REQUIRED:
            if not isinstance(item[k], str) or not item[k]:
                raise DefinitionError(f"{ctx}.{k}: must be a non-empty string")
        for k in ("subject_field", "object_field"):
            if item[k] not in field_set:
                raise DefinitionError(f"{ctx}.{k}: undeclared field {item[k]!r}")
        for k in ("subject_lower", "object_lower"):
            if k in item and not isinstance(item[k], bool):
                raise DefinitionError(f"{ctx}.{k}: expected boolean")
        out.append({
            "subject_kind": item["subject_kind"],
            "subject_field": item["subject_field"],
            "relation": item["relation"],
            "object_kind": item["object_kind"],
            "object_field": item["object_field"],
            "subject_lower": item.get("subject_lower", False),
            "object_lower": item.get("object_lower", False),
        })
    return tuple(out)


class DefinedFamily(Family):
    """A Family instance built from a validated declarative JSON definition."""

    def __init__(self, spec: dict):
        _check_keys(spec, _TOP_ALLOWED, "definition", required=_TOP_REQUIRED)
        if not isinstance(spec["id"], str) or not spec["id"]:
            raise DefinitionError("id: must be a non-empty string")
        if not isinstance(spec["version"], int) or isinstance(spec["version"], bool) or spec["version"] < 1:
            raise DefinitionError("version: must be a positive integer")
        if not isinstance(spec["family"], str) or not spec["family"]:
            raise DefinitionError("family: must be a non-empty string")
        if spec["layer"] not in _VALID_LAYERS:
            raise DefinitionError(f"layer: must be one of {sorted(_VALID_LAYERS)}")
        priority = spec.get("priority", 0)
        if not isinstance(priority, int) or isinstance(priority, bool):
            raise DefinitionError("priority: must be an integer")

        sigs = []
        raw_sigs = spec.get("signatures", [])
        if not isinstance(raw_sigs, list):
            raise DefinitionError("signatures: expected list")
        for idx, item in enumerate(raw_sigs):
            _check_keys(item, _SIG_ALLOWED, f"signatures[{idx}]", required=frozenset({"pattern"}))
            _compile_regex(item["pattern"], f"signatures[{idx}].pattern")
            sigs.append(item["pattern"])

        fields = _str_list(spec["fields"], "fields")
        if not fields or any(not f for f in fields):
            raise DefinitionError("fields: expected non-empty list of non-empty strings")
        field_set = frozenset(fields)
        identity_fields = _str_list(spec.get("identity_fields", []), "identity_fields")
        undeclared_id = set(identity_fields) - field_set
        if undeclared_id:
            raise DefinitionError(f"identity_fields: undeclared fields: {sorted(undeclared_id)}")
        ignore_keys = frozenset(k.lower() for k in _str_list(spec.get("ignore_keys", []), "ignore_keys"))

        raw_aliases = spec.get("aliases", {})
        if not isinstance(raw_aliases, dict):
            raise DefinitionError("aliases: expected object")
        aliases = {}
        for canon, names in raw_aliases.items():
            if not isinstance(canon, str):
                raise DefinitionError("aliases: keys must be strings")
            if canon not in field_set:
                raise DefinitionError(f"aliases.{canon}: undeclared field {canon!r}")
            aliases[canon] = list(_str_list(names, f"aliases.{canon}"))

        t_helpers = _text_helpers()
        raw_readers = spec.get("text_readers", [])
        if not isinstance(raw_readers, list):
            raise DefinitionError("text_readers: expected list")
        readers = tuple(_compile_reader(r, i, t_helpers, field_set) for i, r in enumerate(raw_readers))

        p_helpers = _post_parse_helpers()
        post_names = _str_list(spec.get("post_parse_helpers", []), "post_parse_helpers")
        post_funcs = []
        for hname in post_names:
            if hname not in p_helpers:
                raise DefinitionError(f"post_parse_helpers: unknown helper {hname!r}")
            missing = _POST_PARSE_HELPER_FIELDS[hname] - field_set
            if missing:
                raise DefinitionError(f"post_parse_helpers: helper {hname!r} emits undeclared fields: {sorted(missing)}")
            post_funcs.append(p_helpers[hname])

        recognised_spec = _compile_recognised(spec["recognised"], field_set)
        facts_spec = _compile_facts(spec.get("facts", []), field_set)

        analyzer_status = spec.get("analyzer_status", "required")
        if analyzer_status not in _VALID_ANALYZER_STATUS:
            raise DefinitionError(f"analyzer_status: must be one of {sorted(_VALID_ANALYZER_STATUS)}")
        analyzer_note = spec.get("analyzer_note", "")
        if not isinstance(analyzer_note, str):
            raise DefinitionError("analyzer_note: expected string")

        extra_labels = _str_list(spec.get("text_labels", []), "text_labels")
        reader_labels = tuple(r["label"] for r in readers)

        self.def_id = spec["id"]
        self.layer = spec["layer"]
        self.priority = priority
        self.name = spec["family"]
        self.version = spec["version"]
        self.signature = tuple(sigs)
        self.fields = fields
        self.identity_fields = identity_fields
        self.aliases = aliases
        self.text_labels = frozenset(extra_labels) | frozenset(reader_labels)
        self.analyzer_status = analyzer_status
        self.analyzer_note = analyzer_note

        self._ignore_keys = ignore_keys
        self._readers = readers
        self._post_parse = tuple(post_funcs)
        self._recognised = recognised_spec
        self._facts = facts_spec
        super().__init__()

    def map_key(self, key: str):
        if key.lower() in self._ignore_keys:
            return None
        return super().map_key(key)

    def parse(self, raw: str, fmt: str, pairs):
        f, src, unmapped = super().parse(raw, fmt, pairs)
        for fn in self._post_parse:
            fn(raw, fmt, pairs, f, src)
        return f, src, unmapped

    def text_fields(self, raw: str, fmt: str):
        s = raw.strip()
        for r in self._readers:
            if r["formats"] is not None and fmt not in r["formats"]:
                continue
            if r["guard"] is not None and r["guard"] not in s:
                continue
            if "helper" in r:
                emitted = False
                for item in r["helper"](raw, fmt):
                    emitted = True
                    yield item
                if emitted and r["stop"]:
                    return
                continue
            m = r["regex"].match(s) if r["match_mode"] == "match" else r["regex"].search(s)
            if not m:
                continue
            groups = m.groupdict()
            if r["require_ip"] and any(token(groups.get(k) or "") not in _IP_TOKENS for k in r["require_ip"]):
                continue
            label = r["label"]
            split_q = r["split_query"]
            for canon, val in groups.items():
                if val is None:
                    continue
                if canon == split_q:
                    path, _, query = val.partition("?")
                    yield label, canon, path
                    if query:
                        yield label, "query", query
                else:
                    yield label, canon, val
            if r["stop"]:
                return

    def recognised(self, f: dict) -> bool:
        spec = self._recognised
        if "all_of" in spec and not all(k in f for k in spec["all_of"]):
            return False
        if "any_of" in spec and not any(k in f for k in spec["any_of"]):
            return False
        if "matches" in spec and not all(
            k in f and bool(rx.fullmatch(f[k])) for k, rx in spec["matches"]
        ):
            return False
        if "any_of_matches" in spec and not any(
            k in f and bool(rx.fullmatch(f[k])) for k, rx in spec["any_of_matches"]
        ):
            return False
        return True

    def facts(self, f: dict) -> list:
        out = []
        for spec in self._facts:
            sv = f.get(spec["subject_field"])
            ov = f.get(spec["object_field"])
            if sv and ov:
                if spec["subject_lower"]:
                    sv = sv.lower()
                if spec["object_lower"]:
                    ov = ov.lower()
                out.append((spec["subject_kind"], sv, spec["relation"], spec["object_kind"], ov))
        return out


def build_family(spec: dict) -> DefinedFamily:
    """Validate a definition dict and build a Family instance."""
    return DefinedFamily(spec)


def load_definition(path: Path) -> DefinedFamily:
    """Load and validate a single JSON definition file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DefinitionError(f"{path}: failed to read JSON: {exc}") from exc
    return build_family(data)


def load_definitions(
    base_dir: Path | None = DEFAULT_DEFS_DIR,
    extra_dir: Path | None = None,
) -> dict[str, DefinedFamily]:
    """Load baseline definitions from base_dir, then optional overrides/additions from extra_dir."""
    loaded: dict[str, DefinedFamily] = {}
    for directory in (base_dir, extra_dir):
        if directory is None:
            continue
        d = Path(directory)
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.json")):
            fam = load_definition(p)
            loaded[fam.name] = fam
    return loaded
