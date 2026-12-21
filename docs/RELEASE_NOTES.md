# Release notes

## Archive index

Older release notes were moved verbatim into docs/release-notes/:

- [2026-12-13.md](release-notes/2026-12-13.md) — 15 releases
- [2026-12-12.md](release-notes/2026-12-12.md) — 26 releases
- [2026-12-11.md](release-notes/2026-12-11.md) — 17 releases
- [2026-12-10.md](release-notes/2026-12-10.md) — 28 releases
- [2026-12-09.md](release-notes/2026-12-09.md) — 16 releases
- [2026-12-08.md](release-notes/2026-12-08.md) — 4 releases

## Release 18.32 (2026-12-14): Fix `KeyError: 'n'` When Folding Recurring Daily Drift Spikes

- **Fixed Incident Report Crash (`voyager/analyzers/incident/episodes.py`, `incident/__init__.py`):**
  - Assigned the kept baseline episode's `E#` ID onto every folded recurring drift duplicate in `model["context"]` so `actions(model)` / `_nums()` never raises `KeyError: 'n'` during report generation.

## Release 18.31 (2026-12-14): Scrub Vendor/Sourcetype Terms, Documentation-Only Fixture IPs & Criterion-Based Selection

- **Public-Repo Hygiene & Generic Nomenclature (`workspace.py`, `workspace.js`, `creds.py`, `pdf_report.py`, `tests/`, `RELEASE_NOTES.md`):**
  - Replaced all cloud-vendor, product, sourcetype, and field-example terms across code, tests, comments, and release notes with generic cloud/audit/database wording and strictly invented `example.org` / `corp` fixtures.
  - Replaced non-documentation fixture IPs with RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- **Removed Fixed Numeric Caps (`incident/__init__.py`, `workspace.py`, `pdf_report.py`, `pdf_binary.py`, `digest.py`, `cred_seeds.py`):**
  - Replaced fixed list slices (`ordered_creds[:10]`, `answers[:10]`, `leaks[:10]`, `asrcs[:10]`, `co[:10]`, digest/workspace caps) with criterion-based selection (showing all clear credentials on episode cards and summarizing non-clear rows by verdict).
  - Replaced the fixed `MAX_CRED_EVENTS` count in `cred_seeds.py` with a relative outlier criterion (`> 100x` the largest non-credential key entity's Stage-1 volume in the same investigation).
  - Bumped `REPORT_VERSION = 43`.

## Release 18.30 (2026-12-14): Digest Field-Audit Hardening, Daily-Spike Baseline Folding & Triage Precision

- **Digest Masking & Entity Sanitiser Hardening (`voyager/sources/digest.py`, `voyager/pivot_graph.py`):**
  - Masked quoted command arguments and `%0a`/URL-encoded JSON/data bodies in `Answers > Commands` and incident report lines through `masker.template()`, and extended `withhold()` to inspect URL-decoded payloads so percent-encoded values can never leak.
  - Added `_valid_host()` in `pivot_graph.extract()` and strict `len >= 3`, non-numeric filtering in `_Masker.values()` so 1–2 char tokens and bare numbers (`"s"`, `"10"`, `"X"`) are never extracted as hosts or substituted into `(s)`, `10 alerts`, or `X-Amz-*`.
  - Bumped digest `VERSION = 29`.
- **Triage Section & Readability Fixes (`voyager/sources/digest.py`, `voyager/analyzers/incident/workspace.py`, `voyager/analyzers/incident/__init__.py`):**
  - Fixed `Main anchor` printing a raw Python dict in the digest (now prints the sanitized anchor entity label cleanly).
  - Synced final reconciled tiers/likelihoods onto `chains["paths"]`, populated Blast Radius `reasons` (plural) in the digest, and excluded unverifiable `Likely Compromise` rows whose chains are `weak`/`unlinked` without direct abuse.
  - Kept ephemeral tokens/JWTs/session tokens (`verdict == "token"`) out of `At Risk — Verify` on host-proximity alone (only escalated on direct account abuse or active exploit) and summarized passive token rows cleanly in the digest.
  - Capped inline episode `credentials:` lists to clear credentials driving the episode (summarizing non-clear verification rows by verdict).
- **Attack-First Scenario Logic & High-Volume Password Seed Guard (`voyager/analyzers/incident/episodes.py`, `voyager/analyzers/incident/creds.py`, `voyager/cred_seeds.py`):**
  - Applied `_same_pattern` to drift changes as well as detections, folded periodic/daily recurring drift spikes (`≥ 3` occurrences spanning `≥` half the period or repeating on a ~24h rhythm) into ONE baseline episode, and ranked linked scenario groups by real attack/high-severity detections ahead of pure drift groups so SQLi/CMD/RCE chains always open `Most likely scenario` and `How it started`.
  - Classified 16+ char hex trace/span IDs as `TOKEN`, excluded lowercase `Word+Digits` (`identifier_like`) strings from automatic Splunk seed pivoting, and auto-pruned extreme volume-outlier credential seeds.
  - Bumped `REPORT_VERSION = 42`.

## Release 18.29 (2026-12-14): Fix `"leaked password"` Scrubber Infecting Endpoints, Hostnames & Usernames

- **Root Cause Fixed (`voyager/analyzers/incident/pdf_report.py`, `pdf_binary.py`):**
  - `_make_scrubber()` previously ran a sequential `.replace()` loop with **no minimum length** and **no token boundaries**, replacing every `in clear` credential value (including short log noise like `"1"`, `"id"`, `"api"`, `"dev"`, `"server1"`) with `"leaked password"` right inside URLs (`/api/v1/...`), hostnames (`server1.corp`), usernames (`svc_dev`), and even cascading into prior `"leaked password"` replacements!
  - Replaced with a **single-pass, boundary-aware compiled regex** (`(?<![A-Za-z0-9_./-])...(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])`), minimum length `>= 4`, automatic protection of all known accounts/hosts/IPs/domains/URLs/sources in `snap`, clean `[redacted password]` / `password (<account>)` labels (zero `"leaked"` word injection), and zero scrubbing of non-credential graph node labels.
- **Hardened Token Boundaries in Upstream Maskers (`voyager/analyzers/incident/__init__.py`, `voyager/cred_seeds.py`):**
  - Added matching identifier/token boundaries to `_hider()` and `cred_seeds.masker()` so short clear passwords cannot corrupt substrings inside URL paths, hostnames, or usernames across reports.

## Release 18.28 (2026-12-14): Direct Binary PDF Report Generation & Download (No Browser Print Dialog)

- **Server-Side Binary PDF Generator (`voyager/analyzers/incident/pdf_binary.py`):**
  - Replaced reliance on the flaky interactive browser Print Preview dialog (`window.print()`) with direct server-side `.pdf` generation.
  - **Primary engine:** Silently invokes installed system Chromium/Edge (`msedge.exe` / `chrome.exe` with `CREATE_NO_WINDOW`, isolated temp profile, `--headless --print-to-pdf --no-pdf-header-footer`) to render the full HTML/SVG/CSS Executive Report (Cover, Index, Executive Cards, synced Vector SVG Graph, Multi-Lane Timeline, Spike Charts, Attack Chain, Credentials, Logons, Key Events, HTTP & Scope) directly to a crisp native `.pdf`.
  - **Automatic zero-dependency fallback:** Built-in pure-Python PDF 1.4 generator (`zlib` + standard Helvetica/Courier fonts) automatically takes over if no Chromium/Edge binary is found or headless printing is restricted, guaranteeing PDF generation never fails.
- **Direct Download Endpoint & Workspace Layout Sync (`app/routes/workbench.py`, `pdf_report.py`, `workspace.html`, `workspace.js`):**
  - Added `GET` & `POST /api/inv/<slug>/workspace/export?what=pdf-file` returning `application/pdf` with `Content-Disposition: attachment; filename="<slug>-executive-report.pdf"`.
  - Rewired the **`PDF Report`** button in the Workspace toolbar to POST the user's exact live canvas node coordinates (`positions`) and baseline toggle (`S.showBase`) directly to `?what=pdf-file`, display `"Generating PDF…"` feedback, and immediately offer the browser Save/Download dialog for the finished `.pdf` file.
  - Kept `?what=pdf` / `?what=print` available as an HTML preview and added a **`Download .PDF`** button directly on its toolbar as well.

