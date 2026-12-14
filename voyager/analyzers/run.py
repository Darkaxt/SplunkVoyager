"""Run one installed analyzer over an investigation's entity-mapper store (P3).

    python -m voyager.analyzers.run <name> <investigation folder> [-o OUT_DIR] [--title T]

An earlier version's raw pull folders are read into the store first (U1). The outputs go to OUT_DIR (default: the
investigation's entities folder); a short summary goes to stderr.
"""
import argparse
import sys
from pathlib import Path

from voyager import progress


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("name", help="the analyzer's name")
    ap.add_argument("case", help="investigation folder (or its entities folder)")
    ap.add_argument("-o", "--output", help="output folder (default: the entities folder)")
    ap.add_argument("--title", help="report title (default: the analyzer's title)")
    a = ap.parse_args(argv)
    from voyager import analyzers
    from voyager import mapper_store as ms
    an = analyzers.installed().get(a.name)
    if an is None:
        raise SystemExit(f"No analyzer named {a.name!r} is installed")
    if an.broken:
        raise SystemExit(f"The analyzer {a.name!r} cannot run: {an.error}")
    root = Path(a.case)
    automatic = getattr(an, "automatic", False)
    if (root / "entities").is_dir():
        ed = root / "entities"
    elif automatic and (root / "investigation.json").is_file():
        ed = root / "entities"           # K5: an investigation with no mapped values still gets the report
        ed.mkdir(exist_ok=True)
    else:
        ed = root
    log = lambda m: print(m, file=sys.stderr, flush=True)    # noqa: E731
    if ms.has_pulls(ed):
        progress.stage("Analyzer: reading earlier pulls")
        n = ms.ingest_legacy(ed, log=log)
        if n:
            log(f"{n} earlier pull(s) read now")
    elif not automatic:
        raise SystemExit(f"No raw folders under {ed / 'seeds'} or {ed / 'groups'}")
    out = Path(a.output) if a.output else ed
    out.mkdir(parents=True, exist_ok=True)
    progress.stage(f"Analyzer: {an.title}")
    summary = an.analyze(an.events(ed), out, {"title": a.title or an.title, "entities_dir": str(ed), "log": log})
    log(f"{an.title}: {summary}")


if __name__ == "__main__":
    main()
