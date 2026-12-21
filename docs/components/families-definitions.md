# Declarative Family Definitions

Family parsers can be expressed as JSON data files loaded by `voyager/families/definitions.py` into standard `base.Family` instances. Definitions are data only: unknown fields are rejected at load time, no code is executed, and every regular expression is compiled with a length safety guard (`MAX_REGEX_LEN`).

## Format

A definition JSON object specifies:

- **Metadata**: `id`, `version` (monotonic integer), `family` (canonical family name), `layer` (`"baseline"` or `"environment"`), and optional `priority`.
- **Pre-selection**: `signatures` — list of `{"pattern": "..."}` regexes used for Splunk-side signature counts.
- **Fields and mapping**: `fields` (canonical report order), `identity_fields`, `ignore_keys` (keys never mapped), and `aliases` (`canonical -> [source keys]`).
- **Text readers**: `text_readers` — ordered list of non-keyed readers, each with a `label`, optional `formats` filter, optional `guard_substring`, and either a declarative `pattern` (named capture groups, optional `match_mode`, `require_ip`, `split_query`) or a `helper` name from the engine's fixed helper registry.
- **Post-parse helpers**: `post_parse_helpers` — optional list of named engine helpers run after key and text extraction.
- **Recognition and facts**: `recognised` (`all_of`, `any_of`, `matches`, `any_of_matches`) and `facts` (declarative subject/relation/object templates).

## Baseline vs Extra Directory

- **Baseline definitions** live in the package under `voyager/families/defs/` (for example `http.json`) and cover standard formats.
- **Extra directory** (`extra_dir` argument to `load_definitions`, default `None`) is loaded after the baseline so an environment-specific repository can add new definitions or override baseline ones without modifying the engine. No remote fetch or download is performed by the loader.

## What Stays Code

The engine keeps core parsing, envelope unwrapping, streaming decoding, and stateful or positional-free helpers that cannot be expressed cleanly as static regexes (for example backward relay-prefix IP scanning in combined access logs, positional-free pipe-delimited row scanning, multi-column tabular access parsing, and JSON array parameter reconstruction). Definitions reference these helpers strictly by name from a fixed registry.
