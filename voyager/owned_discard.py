"""Inventory and resume discarding only files owned by a saved search."""
import errno
import re
import stat
import zipfile
from pathlib import Path

from voyager import jobrun

PART = re.compile(r"part-\d+\.(?:jsonl|csv)(?:\.(?:zip|gz))?\Z")
EXPORT = {"manifest.json", "manifest.json.tmp"}


def export_file(p):
    if p.name in EXPORT:
        return True
    if not (p.name == "export.zip" or PART.fullmatch(p.name)):
        return False
    st = p.lstat()
    if linked(st) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Not an owned regular file: {p.name}")
    if not p.name.endswith(".zip"):
        return True
    try:
        with zipfile.ZipFile(p) as z:
            entries = z.namelist()
    except zipfile.BadZipFile:
        return False
    names = {p.name[:-4]} if p.name != "export.zip" else {
        n for n in entries if PART.fullmatch(n) and n.endswith((".csv", ".jsonl"))}
    owned = sum(n in names for n in entries)
    if owned and owned != len(entries):
        raise RuntimeError(f"{p.name} mixes saved results with unrecognised archive members")
    return bool(owned)


def linked(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def checked(root, rel):
    """Never traverse a link, junction or escaped path, including during resume."""
    rel = Path(rel)
    if rel.is_absolute() or rel.drive or not rel.parts or ".." in rel.parts:
        raise RuntimeError("Invalid discard path")
    p = root
    for part in rel.parts:
        p = p / part
        try:
            if linked(p.lstat()):
                raise RuntimeError(f"Refusing a linked discard path: {rel.as_posix()}")
        except FileNotFoundError:
            pass
    return p


def search_files(folder):
    """Owned file names are valid only in the stage-1 and raw source pull layout."""
    found = []
    stage1 = folder / "stage1"
    raw = folder / "raw"
    dirs = [stage1]
    if raw.is_dir() and not linked(raw.lstat()):
        dirs += [p for p in raw.iterdir() if p.is_dir() and not linked(p.lstat())]
    for sub in dirs:
        if sub.is_dir() and not linked(sub.lstat()):
            found.extend(p for p in sub.iterdir() if p.name == "node.json" or export_file(p))
    return found


def inventory(root, files):
    seen, entries = set(), []
    for p in sorted(files):
        rel = p.relative_to(root).as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        p = checked(root, rel)
        try:
            st = p.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Not an owned regular file: {rel}")
        entries.append([rel, identity(st)])
    return entries


def identity(st):
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns]


def discard_file(p):
    p.unlink()


def finish(root, entries, checkpoint, transaction, remove=discard_file):
    """Persist the deleted prefix after each unlink; absence closes the unlink/checkpoint crash gap."""
    cursor = jobrun.optional(checkpoint)
    done = cursor.get("deleted", 0) if cursor.get("transaction") == transaction else 0
    for index in range(done, len(entries)):
        rel, expected = entries[index]
        p = checked(root, rel)
        try:
            st = p.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(st.st_mode) or identity(st) != expected:
                raise RuntimeError(f"An inventoried result was replaced: {rel}")
            remove(p)
        jobrun.write(checkpoint, {"transaction": transaction, "deleted": index + 1})


def empty_dirs(root, dirs):
    for rel in sorted(set(dirs), key=lambda s: (-len(Path(s).parts), s)):
        p = checked(root, rel)
        try:
            p.rmdir()
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                raise


def unknown_files(root, directory, owned):
    """List retained paths without reading their content or descending into links."""
    stack, result = [directory], []
    while stack:
        p = stack.pop()
        try:
            st = p.lstat()
        except FileNotFoundError:
            continue
        rel = p.relative_to(root).as_posix()
        if stat.S_ISDIR(st.st_mode) and not linked(st):
            stack.extend(p.iterdir())
        elif rel not in owned:
            result.append(rel)
    return sorted(result)
