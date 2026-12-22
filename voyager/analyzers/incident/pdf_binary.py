"""Release 18.28: Direct binary PDF generation for SplunkVoyager Executive Reports.

Replaces the flaky interactive browser Print Preview dialog (`window.print()`) with deterministic
server-side `.pdf` generation:

  1. Primary engine — installed system Chromium/Edge (`msedge.exe` / `chrome.exe`) invoked silently
     with `--headless --print-to-pdf` and `CREATE_NO_WINDOW`, rendering the exact HTML/SVG/CSS report
     (Cover, Index, Executive Cards, synced Vector SVG Graph, Multi-Lane Timeline, Spike Charts,
     Attack Chain, Credentials, Logons, Key Events, HTTP & Scope) into a crisp native PDF.
  2. Automatic fallback engine — zero-dependency pure-Python PDF 1.4 writer (`zlib` + built-in Type1
     Helvetica/Courier fonts) so PDF downloads still succeed even if no Chromium/Edge binary is
     available or headless rendering is blocked by endpoint policy.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path


def _browser_candidates() -> list[str]:
    """Return ordered list of installed system Chromium/Edge binaries (AppLocker-safe system paths first)."""
    seen, out = set(), []

    def add(p):
        if p and os.path.isfile(p):
            key = os.path.normcase(os.path.realpath(p))
            if key not in seen:
                seen.add(key)
                out.append(p)

    from voyager.voyager_settings import env
    env_browser = (env("VOYAGER_PDF_BROWSER") or "").strip()
    if env_browser:
        add(env_browser)

    if os.name == "nt":
        pf86 = env("PROGRAMFILES(X86)")
        pf = env("PROGRAMFILES")
        lad = env("LOCALAPPDATA") or ""
        for p in (
            os.path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(lad, "Microsoft", "Edge", "Application", "msedge.exe") if lad else "",
            os.path.join(lad, "Google", "Chrome", "Application", "chrome.exe") if lad else "",
            os.path.join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
            os.path.join(lad, "BraveSoftware", "Brave-Browser", "Application", "brave.exe") if lad else "",
        ):
            add(p)
    else:
        for p in (
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/usr/bin/microsoft-edge",
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
        ):
            add(p)

    for name in ("msedge", "microsoft-edge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        add(shutil.which(name))
    return out


def _read_complete_pdf(pdf_path: Path) -> bytes:
    """Return PDF bytes only once the file starts with %PDF- and contains %%EOF."""
    if not pdf_path.is_file():
        return b""
    try:
        data = pdf_path.read_bytes()
    except OSError:
        return b""
    if len(data) >= 64 and data.startswith(b"%PDF-") and b"%%EOF" in data[-128:]:
        return data
    return b""


def _safe_rmtree(path: Path) -> None:
    """Best-effort cleanup that never raises WinError 32 if Edge's background worker releases a lock late."""
    for delay in (0.0, 0.15, 0.35):
        if delay:
            time.sleep(delay)
        if not path.exists():
            return
        shutil.rmtree(path, ignore_errors=True)


def html_to_pdf_bytes(html_text: str, timeout_s: float = 45.0, browser: str | None = None) -> tuple[bytes, str]:
    """Render `html_text` to binary PDF via installed Edge/Chrome headless mode.
    Returns `(pdf_bytes, engine_name)` or `(b"", "")` if unavailable or failed."""
    cands = [browser] if (browser and os.path.isfile(browser)) else _browser_candidates()
    if not cands:
        return b"", ""

    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    overall_deadline = time.monotonic() + timeout_s
    for exe in cands:
        remaining = overall_deadline - time.monotonic()
        if remaining <= 1.0:
            break
        td = Path(tempfile.mkdtemp(prefix="voyager-pdf-"))
        try:
            html_path = td / "report.html"
            pdf_path = td / "report.pdf"
            prof_dir = td / "profile"
            html_path.write_text(html_text, encoding="utf-8")

            cmd = [
                exe,
                "--headless",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-component-update",
                "--metrics-recording-only",
                f"--user-data-dir={prof_dir}",
                "--no-pdf-header-footer",
                "--print-to-pdf-no-header",
                "--virtual-time-budget=8000",
                f"--print-to-pdf={pdf_path}",
                html_path.as_uri(),
            ]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                continue

            # On Windows, Edge's launcher stub can return immediately while its headless worker finishes
            # writing report.pdf asynchronously. Wait until %PDF-...%%EOF is present and size stabilizes,
            # but bail out promptly if the browser exited with an error or never created the file.
            exit_at = time.monotonic()
            no_file_limit = 0.5 if proc.returncode else 5.0
            last_size, stable_hits, data = -1, 0, b""
            while time.monotonic() < overall_deadline:
                cand = _read_complete_pdf(pdf_path)
                if cand:
                    if len(cand) == last_size:
                        stable_hits += 1
                        if stable_hits >= 1:
                            data = cand
                            break
                    else:
                        last_size = len(cand)
                        stable_hits = 0
                elif not pdf_path.exists() and (time.monotonic() - exit_at) >= no_file_limit:
                    break
                time.sleep(0.12)
            if data:
                return data, Path(exe).stem.lower()
        except OSError:
            continue
        finally:
            _safe_rmtree(td)
    return b"", ""


# ── Pure-Python Zero-Dependency PDF 1.4 Fallback Engine ────────────────────────

_PAGE_W = 595.28   # A4 width (pt)
_PAGE_H = 841.89   # A4 height (pt)
_MARGIN_L = 42.0
_MARGIN_R = 42.0
_MARGIN_T = 46.0
_MARGIN_B = 46.0
_CONTENT_W = _PAGE_W - _MARGIN_L - _MARGIN_R


def _pdf_escape(text: str) -> str:
    """Encode Unicode text safely into WinAnsi/Latin-1 PDF string literal."""
    s = str(text or "")
    s = (s.replace("\u2014", "--").replace("\u2013", "-").replace("\u2192", "->")
          .replace("\u2194", "<->").replace("\u00b7", "|").replace("\u2022", "*")
          .replace("\u2026", "...").replace("\u201c", '"').replace("\u201d", '"')
          .replace("\u2018", "'").replace("\u2019", "'"))
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", s)
    b = s.encode("latin-1", "replace").decode("latin-1")
    return b.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _utc_str(ts) -> str:
    if ts is None:
        return "-"
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (OSError, TypeError, ValueError):
        return "-"


class _SimplePDF:
    """Minimal pure-Python PDF 1.4 document builder (A4 portrait, Helvetica/Courier, FlateDecode)."""

    def __init__(self, title: str):
        self.title = title
        self.pages: list[list[str]] = []
        self.y = _PAGE_H - _MARGIN_T
        self.new_page()

    def new_page(self) -> None:
        self.pages.append([])
        self.y = _PAGE_H - _MARGIN_T

    @property
    def cur(self) -> list[str]:
        return self.pages[-1]

    def ensure(self, need_h: float) -> None:
        if self.y - need_h < _MARGIN_B:
            self.new_page()

    def rect(self, x: float, y: float, w: float, h: float,
             fill: tuple[float, float, float] | None = None,
             stroke: tuple[float, float, float] | None = None, lw: float = 0.6) -> None:
        ops = ["q"]
        if fill is not None:
            ops.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg")
        if stroke is not None:
            ops.append(f"{stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG {lw:.2f} w")
        op = "B" if (fill is not None and stroke is not None) else ("f" if fill is not None else "S")
        ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re {op} Q")
        self.cur.append(" ".join(ops))

    def text_line(self, x: float, y: float, text: str, font: str = "F1", size: float = 9.5,
                  color: tuple[float, float, float] = (0.09, 0.11, 0.16)) -> None:
        self.cur.append(
            f"BT {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg /{font} {size:.1f} Tf "
            f"{x:.2f} {y:.2f} Td ({_pdf_escape(text)}) Tj ET"
        )

    def heading(self, title: str, kicker: str = "") -> None:
        self.ensure(42)
        if kicker:
            self.text_line(_MARGIN_L, self.y, kicker.upper(), font="F2", size=7.5, color=(0.06, 0.36, 0.68))
            self.y -= 11
        self.text_line(_MARGIN_L, self.y, title, font="F2", size=14.0, color=(0.06, 0.09, 0.16))
        self.y -= 5
        self.rect(_MARGIN_L, self.y, _CONTENT_W, 1.2, fill=(0.15, 0.39, 0.92))
        self.y -= 14

    def subheading(self, title: str) -> None:
        self.ensure(24)
        self.text_line(_MARGIN_L, self.y, title, font="F2", size=10.8, color=(0.12, 0.16, 0.23))
        self.y -= 14

    def paragraph(self, text: str, font: str = "F1", size: float = 9.2,
                  color: tuple[float, float, float] = (0.15, 0.18, 0.24), indent: float = 0.0) -> None:
        if not text:
            return
        max_chars = max(24, int((_CONTENT_W - indent) / (size * (0.60 if font == "F3" else 0.51))))
        lines = []
        for para in str(text).splitlines():
            lines.extend(textwrap.wrap(para, width=max_chars) or [""])
        lead = size + 3.2
        for ln in lines:
            self.ensure(lead + 2)
            self.text_line(_MARGIN_L + indent, self.y, ln, font=font, size=size, color=color)
            self.y -= lead
        self.y -= 3

    def bullet(self, label: str, detail: str = "") -> None:
        txt = f"- {label}: {detail}" if detail else f"- {label}"
        self.paragraph(txt, size=9.0, indent=8.0)

    def kv_row(self, cells: list[tuple[str, str]]) -> None:
        n = max(1, len(cells))
        gap = 8.0
        cw = (_CONTENT_W - gap * (n - 1)) / n
        box_h = 38.0
        self.ensure(box_h + 10)
        y0 = self.y - box_h
        for i, (val, lbl) in enumerate(cells):
            x = _MARGIN_L + i * (cw + gap)
            self.rect(x, y0, cw, box_h, fill=(0.96, 0.97, 0.99), stroke=(0.82, 0.85, 0.90))
            self.text_line(x + 8, y0 + 21, str(val)[:18], font="F2", size=13.0, color=(0.08, 0.14, 0.28))
            self.text_line(x + 8, y0 + 8, str(lbl)[:24], font="F1", size=7.6, color=(0.38, 0.43, 0.50))
        self.y = y0 - 12

    def table(self, headers: list[str], rows: list[list[str]], col_weights: list[float]) -> None:
        tot = sum(col_weights) or 1.0
        widths = [_CONTENT_W * (w / tot) for w in col_weights]

        def draw_header():
            self.ensure(22)
            y0 = self.y - 16
            self.rect(_MARGIN_L, y0, _CONTENT_W, 16, fill=(0.93, 0.95, 0.98), stroke=(0.80, 0.84, 0.89))
            cx = _MARGIN_L
            for h, w in zip(headers, widths):
                self.text_line(cx + 4, y0 + 5, str(h)[:max(4, int(w / 5.0))], font="F2", size=8.0, color=(0.15, 0.20, 0.30))
                cx += w
            self.y = y0

        draw_header()
        page_lines = int((_PAGE_H - _MARGIN_T - _MARGIN_B - 27.0) / 10.5)
        for r_idx, row in enumerate(rows):
            # every line of every cell; a row taller than the room left goes on, under the header, on the next page
            wrapped = [textwrap.wrap(str(val or "-"), width=max(6, int((w - 8) / 4.8))) or ["-"]
                       for val, w in zip(row, widths)]
            total = max(len(x) for x in wrapped)
            start = 0
            while start < total:
                room = int((self.y - _MARGIN_B - 5.0) / 10.5)
                if room < 1 or (start == 0 and room < total <= page_lines):     # a row that fits a page stays whole
                    self.new_page()
                    draw_header()
                    continue
                n = min(room, total - start)
                y0 = self.y - max(15.0, n * 10.5 + 5.0)
                bg = (0.99, 0.995, 1.0) if (r_idx % 2 == 1) else (1.0, 1.0, 1.0)
                self.rect(_MARGIN_L, y0, _CONTENT_W, self.y - y0, fill=bg, stroke=(0.87, 0.89, 0.93), lw=0.4)
                cx = _MARGIN_L
                for wlines, w in zip(wrapped, widths):
                    ty = self.y - 11.0
                    for ln in wlines[start:start + n]:
                        self.text_line(cx + 4, ty, ln, font="F1", size=7.8, color=(0.12, 0.15, 0.22))
                        ty -= 10.5
                    cx += w
                self.y = y0
                start += n
        self.y -= 10

    def to_bytes(self) -> bytes:
        total = len(self.pages)
        # Stamp consistent header/footer on every page
        for idx, ops in enumerate(self.pages, 1):
            ops.append(
                f"BT 0.45 0.50 0.58 rg /F1 7.5 Tf {_MARGIN_L:.2f} 22.00 Td "
                f"({_pdf_escape(self.title[:70])} | SplunkVoyager Executive Report) Tj ET"
            )
            ops.append(
                f"BT 0.45 0.50 0.58 rg /F1 7.5 Tf {_PAGE_W - _MARGIN_R - 58:.2f} 22.00 Td "
                f"(Page {idx} of {total}) Tj ET"
            )

        # Objects: 1=Catalog, 2=Pages, 3=Helvetica, 4=Helvetica-Bold, 5=Courier, then pairs (Page, Content)
        objs: list[bytes] = []
        page_ids = []
        first_page_obj = 6
        for i in range(total):
            page_ids.append(first_page_obj + i * 2)

        objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {total} >>".encode("ascii"))
        objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        for i, ops in enumerate(self.pages):
            pid = first_page_obj + i * 2
            cid = pid + 1
            stream = zlib.compress("\n".join(ops).encode("latin-1", "replace"))
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W:.2f} {_PAGE_H:.2f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {cid} 0 R >>"
            ).encode("ascii")
            content_obj = (
                f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + stream + b"\nendstream"
            )
            objs.append(page_dict)
            objs.append(content_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for idx, body in enumerate(objs, 1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def build_pure_python_pdf(title: str, snap: dict, creds=None, marked=None,
                          mask_creds: bool = False, include_base: bool = False, report_version=None) -> bytes:
    """Zero-dependency pure-Python PDF 1.4 fallback generator preserving Y2/L2 credential isolation
    (clear credential values appear ONLY in Section 3: Credentials found)."""
    from voyager.analyzers.incident import pdf_report
    if report_version is None:
        from voyager.analyzers import incident as _inc
        report_version = _inc.REPORT_VERSION
    scrub = pdf_report._make_scrubber(creds, snap=snap)
    marked_set = set(marked or [])
    # the same checks and the same "only what was found" choice as the HTML report
    check_rows = pdf_report.checks(snap, pdf_report.section_counts(snap, creds, marked_set, include_base))
    doc = _SimplePDF(str(title or "Incident Report"))
    kpis = snap.get("kpis") or {}
    p0, p1 = (snap.get("period") or [None, None])[:2]

    # Cover banner
    doc.rect(_MARGIN_L, doc.y - 62, _CONTENT_W, 66, fill=(0.06, 0.11, 0.22))
    doc.text_line(_MARGIN_L + 14, doc.y - 16, "SPLUNKVOYAGER  |  SECURITY INCIDENT INVESTIGATION REPORT",
                  font="F2", size=8.2, color=(0.56, 0.78, 1.0))
    doc.text_line(_MARGIN_L + 14, doc.y - 36, str(title or "Incident Report")[:64],
                  font="F2", size=16.5, color=(1.0, 1.0, 1.0))
    doc.text_line(_MARGIN_L + 14, doc.y - 52, f"Investigation period: {_utc_str(p0)} -> {_utc_str(p1)}",
                  font="F1", size=8.6, color=(0.82, 0.88, 0.96))
    doc.y -= 78
    doc.paragraph(f"Report generated: {_utc_str(snap.get('written'))}  |  Report version {int(report_version)}", size=8.6)

    doc.subheading("Checks performed")
    doc.table(["Check", "State", "Detail"],
              [[label, pdf_report.CHECK_STATES[state][0], detail] for _k, label, _a, state, detail in check_rows],
              [2.6, 1.0, 4.4])

    if any(kpis.get(k) for k in ("episodes_signal", "high_sev_count", "clear_creds_count", "logons_total")):
        doc.kv_row([
            (f"{int(kpis.get('episodes_signal') or 0):,}", "Signal Episodes"),
            (f"{int(kpis.get('high_sev_count') or 0):,}", "High Severity"),
            (f"{int(kpis.get('clear_creds_count') or 0):,}", "Clear Credentials"),
            (f"{int(kpis.get('logons_total') or 0):,}", "Logon Events"),
        ])

    keys = [scrub(x) for x in (snap.get("keys") or [])]
    if keys:
        doc.paragraph("Mapped Key Entities: " + ", ".join(keys), size=8.8)
    if snap.get("how_it_started"):
        doc.subheading("How It Started")
        doc.paragraph(scrub(snap["how_it_started"]))

    # Executive Summary & Compromise Triage, when something was found (owner: an empty section is pointless)
    c_rows = list(creds or [])
    sec_num = 1
    exec_relevant = pdf_report._exec_relevant(snap, check_rows)
    if exec_relevant:
        doc.new_page()
        doc.heading(f"{sec_num}. Executive Summary & Compromise Triage", kicker=f"Section {sec_num}")
        sec_num += 1
    for ans in pdf_report._filter_exec_answers(snap.get("answers"), creds=c_rows) if exec_relevant else []:
        doc.bullet(scrub(ans.get("title") or ans.get("key") or "Summary"), scrub(ans.get("headline") or ""))

    assess = (snap.get("assessment") or {}) if exec_relevant else {}
    asum = assess.get("summary") or {}
    if asum:
        doc.subheading("Compromise vs. Passive Log Leaks")
        doc.kv_row([
            (str(asum.get("compromise_count", 0)), "Likely Compromise"),
            (str(asum.get("at_risk_count", 0)), "At Risk (Verify)"),
            (str(asum.get("log_leak_count", 0)), "Log Leaks (Hygiene)"),
            (str(asum.get("non_secret_creds", 0)), "Non-Secret Checks"),
        ])
    blast = assess.get("blast_radius") or []
    if blast:
        doc.subheading("Blast Radius (Affected Assets)")
        doc.table(
            ["Tier", "Asset", "Chain", "Evidence"],
            [[b.get("tier_label") or b.get("tier") or "-",
              f"{b.get('kind', '')} {scrub(b.get('asset', ''))}".strip(),
              b.get("chain_label") or "-",
              scrub("; ".join(b.get("reasons") or ([b["reason"]] if b.get("reason") else [])))] for b in blast],
            [1.3, 2.0, 1.5, 3.2],
        )
    blind = assess.get("blind_spots") or []
    if blind:
        doc.subheading("Verification Blind Spots")
        for bs in blind:
            doc.bullet(scrub(bs))

    # Attack Chain & Signal Episodes, when there are any
    eps = [e for e in (snap.get("episodes") or []) if include_base or (e.get("state") != "base" and e.get("id") not in marked_set)]
    if eps:
        doc.new_page()
        doc.heading(f"{sec_num}. Attack Chain & Signal Episodes", kicker=f"Section {sec_num}")
        sec_num += 1
        doc.table(
            ["Ref", "When (UTC)", "Sev", "Summary", "Hosts"],
            [[e.get("id") or "-", _utc_str(e.get("t0")), (e.get("sev") or "low").upper(),
              scrub(e.get("headline") or e.get("title") or ""),
              ", ".join(scrub(h) for h in (e.get("hosts") or [])) or "-"] for e in eps],
            [0.7, 1.5, 0.7, 3.8, 1.5],
        )

    # Credentials Found (ONLY section allowed to display clear values!)
    if c_rows:
        doc.new_page()
        doc.heading(f"{sec_num}. Credentials found", kicker=f"Section {sec_num}")
        sec_num += 1
        trows = []
        for c in c_rows:
            is_clear = c.get("verdict") == "in clear"
            val_txt = (f"[REDACTED - {c.get('ref')}]" if (mask_creds and is_clear) else str(c.get("value") or "-"))
            typ_q = str(c.get("cred_type") or "Credential")
            if c.get("quality_label"):
                typ_q += f" ({c['quality_label']})"
            trows.append([
                c.get("ref") or "-",
                typ_q,
                c.get("tier_label") or c.get("verdict") or "-",
                c.get("account") or "not named",
                val_txt[:60],
                ", ".join(c.get("hosts") or [])[:30] or "-",
            ])
        doc.table(["Ref", "Type / Quality", "Assessment", "Account", "Value", "Hosts"],
                  trows, [0.6, 1.4, 1.4, 1.3, 2.1, 1.2])

    # Next Section: Logons & Scope
    profs = [p for p in ((snap.get("logons") or {}).get("accounts") or []) if p.get("compromise_reasons")]
    if profs:
        doc.new_page()
        doc.heading(f"{sec_num}. Suspicious Logon & Account Activity", kicker=f"Section {sec_num}")
        sec_num += 1
        doc.table(
            ["Account", "OK", "Failed", "Locked", "Reasons"],
            [[scrub(p.get("account") or "-"), str(p.get("ok") or 0), str(p.get("bad") or 0),
              str(p.get("locked") or 0), ", ".join(p.get("compromise_reasons") or []) or "-"] for p in profs],
            [1.8, 0.8, 0.8, 0.8, 3.8],
        )

    # E(h): every claim and what bears on it, the same rows as the workbook's Claims sheet
    from voyager.analyzers.incident import claims as cl
    if snap.get("claims"):
        doc.new_page()
        doc.heading(f"{sec_num}. Claims and their evidence", kicker=f"Section {sec_num}")
        by_claim = {}                               # one pass of the shared rows (audit B2)
        for r in cl.xref(snap["claims"], snap.get("witnesses"), snap.get("gaps"), snap.get("contradictions")):
            by_claim.setdefault(r[0], []).append(r)
        for c in snap["claims"]:                    # the claim once, then each thing that bears on it in full
            doc.paragraph(scrub(f"{c.get('id') or ''} ({c.get('status') or '-'}): {c.get('text') or ''}"),
                          font="F2", size=9.6)
            xrows = by_claim.pop(c.get("id") or "", None)
            if xrows:
                doc.table(["Relation", "Ref", "Observation", "Source", "Time (UTC)", "Proof or state", "Why"],
                          [[r[4], r[5], scrub(r[6]), scrub(r[7]), r[8], scrub(r[10]), scrub(r[11])] for r in xrows],
                          [0.8, 0.5, 1.2, 1.1, 1.3, 1.2, 2.0])
            else:
                doc.paragraph("No observation recorded for or against it.", size=8.6)

    return doc.to_bytes()


def generate_pdf_report(title: str, snap: dict, creds=None, marked=None, slug: str = "",
                        report_version: int = 41, positions=None, options=None,
                        allow_browser: bool = True) -> tuple[bytes, str]:
    """Generate a real binary `.pdf` executive report.
    Uses installed Chromium/Edge headless printing over the rich HTML+SVG report when available,
    falling back seamlessly to the zero-dependency pure-Python PDF 1.4 writer."""
    opts = options or {}
    if allow_browser:
        try:
            from voyager.analyzers.incident import pdf_report
            html_page = pdf_report.render_pdf_report(
                title, snap, creds=creds, marked=marked, slug=slug,
                report_version=report_version, positions=positions, options=opts,
            )
            data, engine = html_to_pdf_bytes(html_page)
            if data:
                return data, engine
        except Exception:  # noqa: BLE001 - fall back to pure-Python PDF writer
            pass
    data = build_pure_python_pdf(
        title, snap, creds=creds, marked=marked,
        mask_creds=bool(opts.get("mask_creds")),
        include_base=bool(opts.get("include_base")),
        report_version=report_version,
    )
    return data, "pure-python"
