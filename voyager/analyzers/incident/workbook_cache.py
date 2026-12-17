"""Reuse only complete, self-contained logon sheets from this case's last published workbook."""
import hashlib
import json
import os
import sqlite3
import zipfile
import zlib

from voyager import published, xlsx
from voyager.analyzers.incident.workspace import store

# Bump when changing event display, decoding, masking, auth row semantics or XLSX encoding.
LOGON_FORMAT = 1
SHEET = 'Logon events'


class InvalidPart(Exception):
    pass


class LogonParts:
    def __init__(self, ed, revision, header, log):
        self.key = [LOGON_FORMAT, revision, header, xlsx.MAX_ROWS, xlsx.MAX_CELL]
        self.source = published.path(ed, 'incident_events.xlsx')
        self.log = log
        self.previous = self._previous(ed)
        self.result = None

    def _previous(self, ed):
        try:
            if not self.source.is_file() or self.source.is_symlink():
                return None
            con = store._connect_ro(ed, timeout=0.1)
            if con is None:
                return None
            try:
                row = con.execute("SELECT v FROM ws_snapshot WHERE k='logon_parts'").fetchone()
            finally:
                con.close()
            entry = json.loads(row[0]) if row else None
            if (isinstance(entry, dict) and entry.get('key') == self.key
                    and entry.get('file') == store._file_id(self.source.stat())):
                return entry
        except (OSError, sqlite3.Error, ValueError, TypeError):
            pass
        return None

    def write(self, book, name, header, rows):
        if name != SHEET:
            return xlsx._sheet(book, name, header, rows)
        first = len(book.names) + 1
        if self.previous:
            parts, count = self._copy(book)
        else:
            before = book.long_n
            parts = []
            book.digests = parts
            try:
                count = xlsx._sheet(book, name, header, rows)
            finally:
                book.digests = None
            if book.long_n != before:  # L# references depend on other sheets; rebuild rather than mislink them.
                return count
        self.result = dict(key=self.key, first=first, parts=parts, count=count)
        return count

    def _copy(self, book):
        from voyager.progress import checkpoint
        assert self.previous is not None
        self.log.emit('Reusing masked logon sheets', stage='Incident report: workbook · Logon events')
        try:
            first, count, parts = (self.previous[k] for k in ('first', 'count', 'parts'))
            if not parts or len(parts) != max(1, (count + xlsx.MAX_ROWS - 2) // (xlsx.MAX_ROWS - 1)):
                raise InvalidPart
            with self.source.open('rb') as fh, zipfile.ZipFile(fh) as old:
                if store._file_id(os.fstat(fh.fileno())) != self.previous['file']:
                    raise InvalidPart
                for i, expected in enumerate(parts):
                    book.names.append(book.name(SHEET if not i else f'{SHEET} ({i + 1})'))
                    dest = f'xl/worksheets/sheet{len(book.names)}.xml'
                    digest = hashlib.sha256()
                    with old.open(f'xl/worksheets/sheet{first + i}.xml') as src, book.z.open(dest, 'w', force_zip64=True) as out:
                        while block := src.read(1 << 20):
                            checkpoint()
                            digest.update(block)
                            out.write(block)
                    if digest.hexdigest() != expected:
                        raise InvalidPart
                    n = min(count, (i + 1) * (xlsx.MAX_ROWS - 1))
                    self.log.emit(f'Reused {n:,} rows', stage=f'Incident report: workbook · Logon events ({n:,} rows)')
            return parts, count
        except (KeyError, TypeError, ValueError, EOFError, zlib.error, zipfile.BadZipFile) as exc:
            raise InvalidPart from exc
