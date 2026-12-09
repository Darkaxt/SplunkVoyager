"""Q7: the raw events an investigation already holds.

Only entity-mapper pulls keep raw events (`entities/seeds/*/raw/*`, `entities/groups/*/raw/*`, each a folder
with node.json and the exporter's part files). Network analysis jobs keep Splunk `stats` rows (no `_raw`), so
they are reported as skipped. Nothing here writes to the investigation.
"""
from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pivot_graph  # noqa: E402


def raw_folders(inv_dir) -> list[Path]:
    e = Path(inv_dir) / "entities"
    metas = sorted(glob.glob(str(e / "seeds" / "*" / "raw" / "*" / "node.json")))
    metas += sorted(glob.glob(str(e / "groups" / "*" / "raw" / "*" / "node.json")))
    return [Path(m).parent for m in metas]


def saved_events(inv_dir, errors=None):
    """Every saved raw event (streamed), with index and sourcetype filled from its folder's node.json when the
    event lacks them. A folder that cannot be read is skipped and named in `errors` when a list is given. Only an
    earlier version's pulls saved their events (part files); a Stage 4.3 pull keeps none."""
    for folder in raw_folders(inv_dir):
        try:
            meta = json.loads((folder / "node.json").read_text(encoding="utf-8"))
            for _, _, ev in pivot_graph.read_parts_ref(folder):
                if isinstance(ev.get("result"), dict):
                    ev = ev["result"]                         # the exporter's json wrapping
                ev.setdefault("index", meta.get("index") or "")
                ev.setdefault("sourcetype", meta.get("sourcetype") or "")
                yield ev
        except (OSError, ValueError) as e:
            if errors is not None:
                errors.append((folder.name, type(e).__name__))


def skipped_jobs(inv_dir) -> list[str]:
    """Network analysis job folders: aggregated rows, no raw events to profile."""
    nd = Path(inv_dir) / "network"
    return sorted(p.name for p in nd.iterdir() if p.is_dir()) if nd.is_dir() else []
