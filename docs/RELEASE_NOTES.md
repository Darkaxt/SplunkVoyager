# Release notes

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

## Release 18.27 (2026-12-13): Password Quality (`Word+Digits`) Assessment & Clean Sanitized Investigation Reporting

- **Password Quality & `<word><digits>` Assessment (`voyager/analyzers/incident/creds.py`, `workspace.py`, `workspace.js`, `pdf_report.py`):**
  - Added `password_quality()` to classify every clear-text password candidate into **`Strong`**, **`Moderate`**, **`Weak`**, or **`Word+Digits`** (`identifier_like`, matching lowercase `<word><digits>` strings like `server1`, `node02`, `test123`).
  - Integrated `Word+Digits` into `_assess_exposure_and_compromise()`: lowercase `<word><digits>` entries with no active attack/network exposure are demoted to **`Log Leak (Hygiene)`** with an explicit mitigating note (`"Lowercase word + digits pattern — verify whether real password or non-secret identifier"`), while entries corroborated by direct abuse or a strong time-consistent chain still escalate properly.
  - Added **Password Quality badges** (`Strong`, `Moderate`, `Weak`, `Word+Digits`) and quick **`Real Passwords`** / **`Word+Digits`** filter pills to the Workspace **Credentials** tab and **PDF Section 4 (`Credentials found`)**.
  - Bumped `REPORT_VERSION = 41`.
- **Rewired Sanitized Investigation Reporting for LLM Evaluation (`voyager/sources/digest.py`, `voyager/sources/github.py`):**
  - Upgraded the sanitized investigation digest (`VERSION = 28`) to include a compact, strictly leak-checked **`Workspace Triage & Compromise Assessment`** section (Exposure vs. Compromise counts, Clear Password Quality distribution, Credential Triage table with `SECRET_N` placeholders, Time-Consistent Compromise Chains, Blast Radius, and Verification Blind Spots).
  - Updated `publish_investigation()` to publish `Workspace Triage & Compromise Assessment`, `What happened`, and `Credentials found` (shapes/quality/verdicts only, zero clear values) in ONE clean issue body — and gracefully fall back to inline single-issue publishing when the GitHub token lacks `Contents: write` (fixing silent `403` failures without ever flooding continuation comments).
  - Updated `post_pending()` so closed/archived legacy investigation issues (such as the retired `#153` with 1,467 legacy comments) are automatically forgotten and replaced with a fresh, clean investigation issue on the next sync.

## Release 18.26 (2026-12-13): Highlight full path to the Main Entity on node click

- **Clicked Node → Main Entity Path Highlighting (`app/static/js/workspace.js`):**
  - Clicking any node on the Maltego canvas now automatically highlights **both the clicked node and its full path back to the Main Entity / Anchor** (keeping the anchor, every intermediate node, and every connecting link bright while unrelated nodes fade out).
  - Prefers the **time-consistent forward compromise chain** (drawn with glowing rose/amber numbered step arrows `1, 2, ...` and `⛓ XX% · Nh` pill); if no forward-in-time path exists, displays the shortest structural path in dashed cyan (`↔ Nh · out of order`) so the analyst sees both *how* the node connects and whether the timing is causal.
  - Added a clickable **`Path from Main Entity (<anchor>)`** hop-by-hop section inside the Right Node Inspector.

## Release 18.25 (2026-12-13): Two-way Compromise ↔ Chain reconciliation (eliminates `Likely Compromise` + `Out of time order`/`Weak` conflicts) & overlap-aware time windows

- **Eliminated conflicting `Likely Compromise` + `Out of time order` / `Weak` badges (`workspace.py`, `workspace.js`, `pdf_report.py`):**
  - Separated **direct independent account abuse** (logon after lockout/failure, external-IP logon) from host-proximity signals (e.g., generic Suricata `curl` alerts or detections on the same host are now rated **`At Risk`** until corroborated by a time-consistent chain, rather than auto-stamping every secret ever seen on that host as `Likely Compromise`).
  - Added **two-way reconciliation** in `_compute_compromise_chains()`:
    - Any `compromise` credential/asset with **no direct account abuse** whose time-consistent chain from the Main Anchor is **`Out of time order`**, **`Unlinked`**, or **`Weak (< 35%)`** is cleanly demoted to **`Log Leak (Hygiene)`** (if out of time order or debug/automation/ephemeral) or **`At Risk — Verify`** — guaranteeing zero `Likely Compromise` + `Out of time order` / `Weak` contradictions!
    - Any credential/account with **direct independent abuse** (lockout/failure/external IP) that didn't come via the Main Anchor keeps `Likely Compromise` and is explicitly labeled **`⚡ Independent abuse (not via <anchor>)`**.
  - Rebuilt graph `relations` from final reconciled assessment tiers so graph link colors, Blast Radius, Credentials, and Executive KPIs agree 100%.
- **Fixed overlap-aware temporal gap in Compromise Chains (`workspace.py` & `workspace.js`):**
  - Tracked full arrival activity windows `(t_min, t_max)` instead of a single start timestamp `t_min`, so a continuous multi-day session `[day 1..day 10]` on a host overlapping a day-5 credential leak on that same host scores **`dt = 0`** (instead of falsely applying a `> 72h` decay penalty that crushed valid chains down to `Weak`).
  - Bumped `REPORT_VERSION = 40`.

## Release 18.24 (2026-12-13): Time-Consistent Chained Compromise Paths & Link-Strength Scoring

- **Strictly Time-Consistent Attack-Chain Path Engine (`voyager/analyzers/incident/workspace.py`):**
  - Added `_compute_compromise_chains()` running a Pareto-pruned, forward-in-time max-strength path search (`_CHAIN_MAX_HOPS = 4`, 5-minute clock-skew tolerance) from the **Main Anchor** (primary investigated account / earliest compromised account / first key entity) to every compromised or at-risk account, credential, and host.
  - Strictly enforces **temporal causality**: hops that ended before the anchor/arrival timestamp (`t1 < t_arr - 300s`) are rejected and explicitly labeled **`Out of time order (ended before <anchor>)`** (never allowing backward-in-time causal links!).
  - Weights each hop by forensic evidence strength (`user_cred`, `ids_cmd`, HTTP `exploitation/extraction`, logon after lockout/failure, credential exposure, shared host/IP), tight temporal proximity (`≤ 15m` boost vs. multi-day decay), hop decay (`× 0.88`), and noisy hub penalties (`> 6` accounts on one host).
  - Feeds chain strength directly back into Compromise vs. Log-Leak triage: strong forward-in-time chains (`≥ 65%`) promote at-risk accounts/credentials to **Likely Compromise** with the exact hop trail as evidence, while unlinked / out-of-time-order credentials are flagged as likely unrelated log leaks.
  - Strictly preserves security invariant `Y2/L2`: `cred_key` bridges are collapsed into clean `account ↔ host` edges so clear-text passwords never enter `snap["assessment"]["chains"]`.
- **Interactive Workspace & PDF Graph Chain Overlay (`workspace.js`, `workspace.css`, `pdf_report.py`):**
  - Added a glowing directional **Compromise Chain Overlay** on both the live Maltego `<canvas>` (toggleable via `Filters → Compromise chains`) and the **PDF Vector SVG** (`Light` & `Dark`), marking the **`★ MAIN ANCHOR`**, numbered step circles (`1`, `2`, ...), and compact **`⛓ XX% · Nh`** likelihood pills on reached targets.
  - Added a **`Main Anchor:` dropdown** in the Attack Chain Triage panel plus **right-click node → `⛓ Set as Main Anchor (Recompute Chains)`** so analysts can pivot the starting account live in the browser, and click any Blast-Radius row to isolate its exact hop-by-hop chain on the canvas.
  - Added the **`Chain from <anchor>`** column (badge + time-stamped hop trail) to Workspace Attack Chain / Credentials and PDF Sections 1.1 & 4.
  - Bumped `REPORT_VERSION = 39`.

## Release 18.23 (2026-12-13): Compromise vs. Passive Log Leaks Triage & Blast-Radius Assessment

- **Exposure & Compromise Triage Engine (`voyager/analyzers/incident/workspace.py`):**
  - Added `_assess_exposure_and_compromise()` to classify every credential/secret disclosure into **Likely Compromise**, **At Risk — Verify**, **Log Leak (Hygiene)**, or **Verification Only** using explicit, auditable cross-log evidence (logon after lockout/failure, external-IP logons, post-exposure new targets, HTTP exploitation/extraction, host attack detections, correlated Suricata/IDS alerts, network vs. internal-only exposure vector, `DEBUG` log / automation-script / ephemeral-token mitigating context).
  - Built a concrete **Blast-Radius Ledger ("What Could Have Been Compromised")** listing compromised/at-risk accounts, hosts, and services alongside their exposure vector, post-exposure usage, touched targets/cross-log actions, and clickable `E##` episodes — plus an explicit **Verification Blind Spots** list flagging unpulled auth/identity sources or unnamed secret accounts.
  - Refined `_account_profiles()` so pure passive log-hygiene leaks are no longer falsely stamped `is_compromised`, and demoted pure `log_leak` credential links on the Maltego graph to `low` / background so red links reflect actual compromise / at-risk exposure.
  - Strictly preserved security invariant `Y2/L2`: `snap["assessment"]` never contains clear-text credential values.
- **Workspace & PDF Report Integration (`workspace.js`, `workspace.css`, `pdf_report.py`):**
  - Added lead Executive Answer card **`Compromise vs. Log Leaks`** and an interactive **Exposure & Blast-Radius Triage** panel (with 1-click jump buttons to filter the Credentials tab by `Likely Compromise` / `At Risk` / `Log Leaks`) in the **Attack Chain** tab and **PDF Section 1.1**.
  - Added an **Assessment** column (badge + exposure vector + top reason) and quick tier filter pills (`Likely Compromise`, `At Risk`, `Log Leaks`) to both the Workspace **Credentials** tab and **PDF Section 4 (`Credentials found`)**.
  - Bumped `REPORT_VERSION = 38`.

## Release 18.22 (2026-12-13): Cloud OCSF `ExecuteCommand` parsing & session secret masking/extraction + compact graphs with shaded Log Source Areas

- **Cloud session credential extraction & masking (`voyager/analyzers/incident/__init__.py`, `creds.py`, issue #1):**
  - Broadened `_SECRET` multi-prefix matching (`(?:[a-z0-9]+[_-]){0,3}`) and `_AKID` (`AKIA|ASIA`) so multi-prefix access keys, secret keys, and temporary session tokens embedded inside shell commands or JSON payloads are all extracted into the Credentials ledger (classified cleanly as `API Key ID`, `API Key`, and `Session Token`) and masked everywhere outside `Credentials found`.
- **Cloud API / OCSF `ExecuteCommand` interpreter (`workspace.py`, `workspace.js`, `pdf_report.py`, issue #1):**
  - Upgraded the cloud API JSON event interpreter to parse **both complete and truncated** OCSF / cloud audit events, unwrap double-encoded `api.request.data` / `requestParameters` JSON, extract `command` (masked), `container`, `cluster`, `operation`, `service`, and federated SSO issuer user (`unmapped["userIdentity.sessionContext.sessionIssuer.userName"]`), and auto-heal cached snapshots on the fly in both the Workspace Key Events tab and PDF Section 6.
- **Compact Graph Framing & Shaded Log Source Areas (Web Maltego Canvas + PDF Vector SVG, issue #1):**
  - Added automatic **disconnected-component docking** (`_compact_components_py` and `compactComponentsJS`) so stray isolated islands never force 70% empty whitespace margins into the graph `viewBox` — keeping the entire graph tightly zoomed and crisp even when syncing older saved `localStorage` positions.
  - Added shaded **Log Source Areas** (smooth padded convex-hull zones with soft color fills, dashed borders, and compact monospace source label pills behind edges & nodes) plus gentle same-source layout cohesion in **both** the PDF Vector SVG (`Light` & `Dark`) and the live Web Maltego Canvas (toggleable via `Filters → Log source areas`).
  - Bumped `REPORT_VERSION = 37`.

## Release 18.21 (2026-12-13): Aggregate identical events & correlations, dig into / filter unexplained activity spikes, and compact giant debug token-ID blobs

- **Aggregated identical correlation badges & repeated Key Events (Workspace + PDF, issue #1):**
  - Identical Command ↔ Suricata correlation matches (e.g., 9 `curl` episodes hitting the exact same target URL/path) now group into **one compact badge** (`⚡ 9× curl (URL path ..., target ...)`) carrying all clickable `E##` jump links side-by-side instead of repeating 9 full-width rows.
  - Identical repeated rows in **Key Interpreted Events** (same episode, host, summary, and command) now aggregate into one row with an explicit **`N×`** count badge and `first → last` UTC span in both the Workspace and PDF report.
- **Explained Activity Spikes & omitted bare volume drifts from primary PDF (issue #1):**
  - Upgraded `_ep_summary()` in `workspace.py` to dig into spikes by surfacing `logons_in` (successful/failed logons in that window), humanizing Windows Event IDs (`Event 4769 Kerberos service ticket requested (N×)`), prioritizing HTTP `method/uri/status` over cache `action=MISS`/`bytes_in`, and stripping synthetic `password K##` phrasing.
  - Pure low-context volume/source drift episodes (`kind == "change"`) with no detections, no logon breakdown, no correlated alerts, and no meaningful parsed activity are automatically moved out of the primary PDF Spike Breakdown & Attack Chain into the optional `Include baseline` drawer.
- **Prevented giant `DEBUG` / LLM token-ID blobs (`E127`) from sprawling across pages (issue #1):**
  - `_ep_summary()` and `pdf_report.py` now compact long numeric arrays (`prompt_token_ids=[...]`) to `[…numeric array…]` and cap multi-KB `message=` debug fields in episode summaries while keeping real `curl` / `EXECVE` commands and raw records intact.
  - Bumped `REPORT_VERSION = 36`.

## Release 18.20 (2026-12-13): Eliminate all `K##` references from Web & PDF graphs and sync PDF graph 1-to-1 with the Web Maltego graph

- **Eliminated `K##` references from BOTH the Web and PDF graphs permanently:**
  - `workspace.py` (`_is_k_placeholder()`, `_build_relations()`, `snapshot()`) and `workspace.js` (`buildGraph()`) now block any unresolved `"password of X (K##)"`, `"password K##"`, or bare `K##` placeholder from entering graph keys, entities, or relation labels.
  - `pdf_report.py` (`_make_scrubber()`, `_build_pdf_graph_data()`) no longer emits `K# · password (...)` on the graph or before `<h2>Credentials found</h2>` (using clean `password (<account>)` labels when scrubbing clear secrets before Section 4; `K##` stays strictly in the `Credentials found` table's `Ref` column).
- **Replaced the PDF's old 3-column static SVG with the exact Web Maltego Force-Directed graph:**
  - `pdf_report.py` now constructs the exact same nodes/edges/IDs (`key:`, `ent:`, `src:`) as `workspace.js:buildGraph()` and lays them out with the same component-aware **Force-Directed** algorithm (`_layout_force_py`), AND syncs directly with the user's saved Web node positions (`voyager-ws-pos-v3-<slug>`) when opened in the browser (persisted automatically on **PDF Report** click in `workspace.js`).
  - Added a 1-click **`Graph: Vector Light / Vector Dark / Live Canvas PNG`** cycle button in the PDF print toolbar (keeping the live canvas capture available across refreshes).
  - Bumped `REPORT_VERSION = 35`.

## Release 18.19 (2026-12-13): Fix structured auditd multi-line `EXECVE` command rebuilding (no `SYSCALL.ARGV` pointers / no `PROCTITLE` truncation) & direct Command ↔ Suricata Alert correlation

- **Fixed structured auditd command rebuilding across `unix.py`, `workspace.py`, `workspace.js`, and `pdf_report.py` (issue #1):**
  - Enabled relaxed JSON parsing (`strict=False` in Python; control-char escaping inside JSON strings in JS) so multi-line payloads such as `curl -d "{\n ... }"` parse cleanly instead of falling back to regex.
  - Always prefer **`EXECVE.ARGV`** (complete command with all arguments) over **`PROCTITLE.ARGV`** (kernel-truncated at ~128 bytes) and guard against **`SYSCALL.ARGV`** register pointer arrays (`0x55bf...`) so raw memory pointers are never mistaken for commands.
  - Surfaced human auditd usernames (`AUID`/`UID`, e.g. `svc_ops`) and parent scripts (`SPAWNED_BY.comm`, e.g. `deploy.sh`) alongside the rebuilt command, and upgraded `E##` change-episode summaries (`_ep_summary`) + PDF Key Events to auto-heal stale pointer/truncated entries on the fly.
- **Direct Process-Command ↔ Suricata Alert correlation in both Workspace & PDF (issue #1):**
  - Enriched `rules.ids_alert()` to extract Suricata EVE `http.hostname`, `http.url`, `http.http_method`, `http.http_user_agent`, `tls.sni`, `dns.rrname`, and `dest_port`, and added a Suricata EVE interpreter to Key Events.
  - Added `_correlate_commands_and_ids()` in `workspace.py` matching process commands (`curl`, `wget`, etc.) to Suricata alerts via shared URI path, destination host/domain/IP, User-Agent + tight time overlap, or shared host/IP within 15 minutes.
  - Surfaced direct **`Command ↔ Suricata Alerts`** links (`cat="ids_cmd"`) on the Maltego graph, **`Correlated with Suricata`** / **`Matched process commands`** bullets on executive cards, clickable **`⚡ Suricata E##`** / **`⚡ Command E##`** badges in the Workspace (Attack Chain, Key Events, Inspector), and clickable internal **`E##`** hyperlinks in the PDF report (Spike cards, Attack Chain, Key Events).
  - Bumped `REPORT_VERSION = 34`.

## Release 18.18 (2026-12-13): PDF Cover & Index, per-section page breaks, hyperlinked uncollapsed `E##` badges, and full `curl` / `EXECVE` command & raw rendering

- **PDF Report polish (`voyager/analyzers/incident/pdf_report.py`):**
  - Added a dedicated **Cover Page** (title, investigation period, generated timestamp, mapped key entities, executive KPI tiles) and a dedicated **Table of Contents / Index** with clickable section anchors and live counts.
  - Enforced a clean **page break before every new section** (`Index` and `Sections 1–8`).
  - Removed `E##` collapsing (`+N more`) across the PDF and turned every `E##` reference (Executive cards, Priority Actions, Spike cards, Attack Chain links, Credentials `Where Seen`, Key Events, and Signal Indicators) into a clickable internal hyperlink (`href="#ep-E##"`) jumping straight to the corresponding episode card (auto-revealing baseline episodes when clicked).
  - Removed arbitrary truncation on raw event records (`_trunc(..., 240/220/200/180)`) in Key Events, Credentials samples, Account Activity samples, and HTTP/Network patterns so full evidence wraps cleanly without clipping.
- **Full `curl` / `EXECVE` / `PROCTITLE` command reconstruction with all arguments (`workspace.py` & `workspace.js`):**
  - Fixed Linux auditd JSON command extraction to read `EXECVE.ARGV`, `PROCTITLE.ARGV`, `ARGV_STR`, `argv`, `args`, `a0..aN` (including chunked `a0[0]` and list-wrapped dicts) and stopped truncating reconstructed commands at 150 characters.
  - Surfaced the complete executed command (`fields.command`) in a dedicated monospace command block in both the PDF **Key Interpreted Events** section and the live Workspace **Key Events** tab (including on-the-fly re-interpretation for existing snapshots).
  - Bumped `REPORT_VERSION = 33`.

## Release 18.17 (2026-12-13): Workspace-powered Executive & Technical PDF Report with Vector/Live Visuals, Spike Mini-Charts & Prioritized Sections

- **Replaced the old monolithic text-blurb PDF export (`?what=pdf`) with a structured, multi-section executive & technical report built directly from the Workspace data (`voyager/analyzers/incident/pdf_report.py`):**
  - **1. Executive Summary (Attack Chain cards as protagonist):** 6 KPI tiles, structured executive answer cards (`How it started`, `Commands`, `Credentials in clear`, `Logons`, `Data taken out`, `IDS alerts`), and numbered priority response actions.
  - **2. Forest to Trees (Visuals & Focused Spike Analysis):**
    - **Entity & Attack Relationship Map:** razor-sharp print-friendly Vector SVG topology of key entities and severity-colored semantic links, PLUS automatic **Live Workspace Canvas screenshot handoff** when clicked from the live Workspace (with a 1-click `Vector SVG / Live Canvas` toggle in the print toolbar).
    - **Multi-Lane Activity Timeline SVG:** mirrors the NLE timeline tracks sorted by severity with log-scaled activity bars and `E#` episode bands.
    - **Focused Spike & Sudden-Source Breakdown:** dedicated zoomed-in SVG sparkline/bar mini-charts beside each spike/change episode explaining what spiked, peak vs baseline, driver entities (`NEW` badges), and linked detections.
  - **3. Attack Chain & Signal Episodes:** structured chronological cards with analyst baseline marks preserved (`Include baseline` toggle).
  - **4. Credentials found (Prioritized by Type):** cleanly split into **4.1 Clear-Text Passwords (Immediate Rotation Priority)**, **4.2 API Keys, Session Tokens, JWTs & Private Keys**, and **4.3 Password Hashes, Redacted & Placeholders**, with a 1-click **`Redact clear creds`** executive toggle in the toolbar (and strict scrubbing so no clear secret ever appears before `<h2>Credentials found</h2>`).
  - **5. Suspicious Logon & Compromised Account Activity:** consolidated per-account forensic cards showing cross-log actions/objects accessed, targets logged into, programs/auth/failure codes, co-occurring entities, and busiest UTC hours.
  - **6–8. Key Interpreted Events, HTTP & Network Payload Analysis, Signal Indicators & Investigation Scope:** complete technical appendix with toggleable raw log excerpts (`Raw excerpts` checkbox).

## Release 18.16 (2026-12-13): Compromised Account Activity & Logon Drilldown ("What did this account check?")

- **Consolidated per-account forensic profiles across auth & non-auth logs (`voyager/analyzers/incident/workspace.py`, `voyager/analyzers/incident/__init__.py`):**
  - Updated `incident.prepare()` to include listener `connections`, `outbound` failures, `alert_logons`, and per-account hourly counts (`acct_hourly`) alongside logon events (while keeping `auth_report.py` golden output unchanged).
  - Added `_account_profiles()` and `_query_account_activity()` to merge every target/host for the same account into ONE unified profile enriched with:
    - **What the account checked / accessed across logs (`mapper.db`):** parsed `kind` / `kind_fam` actions (prioritizing non-logon actions such as DB `SELECT`/`ALTER`/`GRANT`, Windows `4672`/`4688`/`4663`/`5140`, HTTP requests, auditd syscalls, with extracted objects & masked sample raw logs), every log source mentioning the account with sample logs, and top co-occurring hosts/IPs/URLs/domains.
    - **Targets & Services logged into:** per-`(host, target/DB/domain)` OK/Fail/Lock breakdown, sources, programs, OS users, auth/via/privileges, failure codes, and expandable grouped raw logon samples.
    - **Rate & hourly profile:** active hours, average logons/hr vs peak hour (distinguishing steady background polling from acute bursts) + correlated listener connections.
  - Upgraded the **`Logons` executive summary card** to highlight **`What <account> accessed`** (targets, sources, client programs, peak vs avg rate) and **`Cross-log activity`**.
- **Interactive Account Drilldown in `Entities → Accounts & Logons` and Account Node Inspector (`app/static/js/workspace.js`):**
  - Grouped the Logons table by unique account (no longer scattering the same account across duplicate rows) with live search filtering, `⚠` compromise badges, and an inline expandable forensic drilldown drawer showing cross-log actions, targets/services with raw samples, listener connections, and busiest UTC hours.
  - Clicking an account node on the Maltego canvas now shows its **Account Logon & Access Profile** in the right-hand Inspector with a 1-click **`Inspect Full Account Activity →`** jump.
  - Bumped `REPORT_VERSION = 32` so existing investigations automatically rebuild with full per-account activity profiles.

## Release 18.15 (2026-12-13): filter wildcard/glob patterns (`hvs.*``) & deduplicate Logons lockouts with forensic drilldown

- **Reject wildcard/glob credential patterns (issue #1):**
  - `creds._WILDCARD`, `creds.verdict()`, `creds.is_noise_placeholder()`, and `creds._clean_value()` now strip backticks (`` ` ``) and classify regex/glob patterns such as `hvs.*``, `hvs\..*`, `AKIA*`, and `pass*` as `placeholder` noise (never `in clear`, never auto-pivoted) while preserving real mixed-character passwords that happen to end in `*` or `?` (e.g., `Winter2026*`).
  - Bumped `REPORT_VERSION = 31` so existing investigations automatically clean up these seeds and rebuild the Logons card.
- **Deduplicated Logons executive card & enriched Logons forensic drilldown (issue #1):**
  - Fixed the `Logons` structured executive card repeating the same locked account once per target host (`X, X, X, X`): locked accounts are now deduplicated (`1 locked account`), showing the total lockout event count + affected hosts, any `Succeeded after failure` events, and the **Top failure targets** (`account@host: N failed [code]`).
  - Added direct **`Inspect Logons Table →`** and **`Open Credentials Tab →`** buttons to the executive answer cards in `workspace.js`.
  - Upgraded the **`Entities → Logons`** table to sort highest-risk rows first (`after_lock`, `locked`, `bad`, `ok`), badge failures/lockouts (`· OK after`), and display **`Via`** and **`Failure Codes`** alongside **`Sources`**.

## Release 18.14 (2026-12-13): self-heal group resumption after member removal (fix `IndexError` & `manifest.json` query mismatch)

- **Fixed `pivot_graph.run_group()` crash & query-mismatch error when a noisy member is removed from an already-started group:**
  - Fixed `members[i]` (`IndexError: list index out of range` when `gi` indices are sparse after removing a member from a shared group) by indexing via `by_gi = {sd["gi"]: sd for sd in members}`.
  - Added `_manifest_state()` and `_reset_export_dir()` in `voyager/pivot_graph.py`: completed Stage-1 and completed raw pulls are reused directly without hitting `"manifest.json belongs to a different query"`, while any *unfinished* Stage-1 or raw pull whose stored query hash no longer matches the cleaned group membership is automatically reset and re-run cleanly for only the remaining valid values.

## Release 18.13 (2026-12-13): scannable structured executive summary cards & Linux auditd / cloud audit / JSON event interpreter

- **Replaced walls of prose in Attack Chain & Overview Inspector with scannable structured cards:**
  - `workspace._structured_answers()` and `workspace.js` now render **`How it started`**, **`Commands`**, **`Credentials in clear`**, **`Logons`**, and **`IDS alerts`** as crisp cards with a **1-line bold headline**, **metric pills** (e.g. `239 executed`, `34 in HTTP requests`, `117 in logs`), **short bullet lines**, and **clickable episode chips**.
- **Human-readable interpretation for Linux auditd JSON, cloud API audit JSON & generic JSON logs in Key Events:**
  - Both backend `_interpret_event()` (`workspace.py`) and browser `clientInterpretEvent()` (`workspace.js`) now decode **Linux auditd JSON** (`SYSCALL`/`EXECVE`/hex `PROCTITLE`/`CWD`, mapping syscall numbers such as `59` → `execve`, reconstructing `a0..aN` into the actual command line, and surfacing `exe`, `uid`, `auid`, `pid`, `ppid`, `cwd` chips — even when truncated), **Cloud API / OCSF audit JSON**, and **generic structured JSON logs** instead of dumping raw `{"ID":...,"SYSCALL":...` into the event summary.
  - Bumped `REPORT_VERSION = 30` so existing investigations automatically rebuild with structured cards and interpreted JSON events.

## Release 18.12 (2026-12-12): reject cloud resource URI splits, code subscripts (`os.environ[`), & signed-request `Credential=` headers

- **Fixed three remaining false-positive credential extractions (issue #1):**
  - `_USER_SECRET` and `creds.verdict()` no longer split colon-delimited cloud resource URIs (`https://...`, `urn:...`, etc.) on the first `:` as `user:password`.
  - Code-expression and bracket checks now reject subscript indexing (`os.environ[`, `config[`, `params[`) in addition to function calls (`os.getenv(`).
  - Expanded `_SIGNED_HDR_CRED` to reject any `Credential=...`, `SignedHeaders=...`, or signed-request header parameter (including URL-encoded `%2F` and truncated forms).
  - Bumped `REPORT_VERSION = 29` so existing investigations automatically stop/prune these three seeds on update.

## Release 18.11 (2026-12-12): Credential `Type` column, JSON `\u0026` boundaries, ephemeral session tokens & code/constant noise filtering

- **New `Type` column & filters in the Workspace `Credentials` tab:**
  - Every row in `creds_clear` now carries a semantic `cred_type` (`Password`, `API Key`, `API Key ID`, `Session Token`, `JWT`, `Token`, `Private Key`, `Password Hash`, `UUID / ID`, `Redacted`, `Placeholder`) rendered as a color-coded **`Type`** column alongside new **`Passwords`** and **`Tokens & Keys`** filter pills.
- **Stop swallowing JSON-escaped URLs & classify ephemeral cloud session tokens as `Session Token`:**
  - `_SECRET`, `_USER_SECRET`, and `_USER_FIELD` now stop cleanly at JSON `\u00xx` delimiters (`\u0026`, `\u0022`, `\u0027`, `\u0020`, `\u003c`, `\u003e`, `\u000a`, `\u000d`, `\u0009`).
  - Ephemeral cloud session tokens, presigned URLs, and >80-character non-whitespace blobs are classified as **`token`** / **`Session Token`** (never `in clear`, never auto-pivoted).
- **Reject framework constants & code calls (`NOT_LOGGING_PARAMETER`, `os.getenv`):**
  - Pure `UPPER_SNAKE_CASE` symbolic constants (`NOT_LOGGING_PARAMETER`, `DO_NOT_LOG`, `VALUE_REDACTED`) and code expressions/function calls (`os.getenv(...)`, `process.env.*`, `self.*`, `this.*`) are rejected from both credentials and extracted accounts.
  - Broadened `_USER_FIELD` to associate structured enterprise identity fields (`TargetUserName`, `SubjectUserName`, `principalId`, `upn`, `actor`, `email`) so real user-associated leaks don't show up as `not named`.
  - Bumped `REPORT_VERSION = 28` so existing investigations automatically clean up these false positives and populate the `Type` column.

## Release 18.10 (2026-12-12): fast, lock-resilient Parser Coverage tab (`/coverage`)

- **Fixed `/coverage` stalling or failing during active runs:**
  - `voyager/sources/coverage.py` now caches per-database coverage summaries by `(path, mtime_ns, size)`, uses a fast `kind_fam`-driven join + short `1.0s` read-only SQLite timeout so an investigation currently writing to `mapper.db` never hangs the page, and normalizes `graph.db` URI paths with `.as_posix()` on Windows.
  - `coverage_page()` in `app/routes/workbench.py` now degrades gracefully if `sources.db` is temporarily busy or unavailable instead of raising a 500 error.

## Release 18.9 (2026-12-12): auto-stop active Splunk searches on newly-invalidated credential noise & clean shared groups

- **Immediately halt searches burning Splunk time on invalid auto-added seeds:**
  - When an update rules an already-mapped auto-added credential seed unconditionally invalid (such as signed-request auth schemes, bare hex/Base64 hashes, UUIDs, or plain words), `refresh_report()` and live investigation polling (`GET /api/inv/<slug>`) now **automatically stop the active `entities` job**, cancel its running Splunk SIDs on the Splunk server (`stop_job`), remove & blacklist the invalid seed(s), and immediately rebuild + resume only the valid remaining seeds.
- **Cleanly detach valid peers from poisoned unfinished groups:**
  - When deleting or pruning an invalid seed that shared an unfinished combined Splunk group (`groups/g##_...`) with valid entities, `delete_entities()` and `cred_seeds.prune()` now detach the remaining valid peers and delete the poisoned group folder so the invalid term is completely removed from the combined Splunk OR query on resume (while preserving completed groups that already have `done` peers).

## Release 18.8 (2026-12-12): inline log validation samples in Credentials tab & bare hash/UUID classification

- **Validate any credential directly inside the Workspace `Credentials` tab:**
  - `workspace.creds_payload()` now includes up to 5 real timestamped sample log excerpts (`samples`) centered on each matched credential value (stored solely in the isolated `creds_clear` table, never in `ws-snap`).
  - Every row in the **`Credentials`** tab now has a **`Logs (N) ▸`** toggle showing the surrounding log lines (`UTC · host · source` + raw excerpt) right inline, plus a **`✕`** remove/blacklist button beside **`🔑 Mapped`** so false positives can be verified and cleared in one place.
- **Stop bare hashes & UUIDs from auto-pivoting across millions of events:**
  - `creds.verdict()` now classifies bare 32/40/64/128-character hex digests (MD5/SHA-1/SHA-256/SHA-512), padded Base64 MD5/SHA-1/SHA-256/SHA-512 digests (`22==`, `27=`, `43=`, `86==`), and `$P$`/`$H$` crypt hashes as **`hashed`**, and standard UUIDs (`8-4-4-4-12`) as **`token`** (never auto-searched as clear passwords).
  - Bumped `REPORT_VERSION = 27` so existing investigations automatically populate inline log samples and prune reclassified hash seeds.

## Release 18.7 (2026-12-12): ignore signed-request & standard auth-scheme/algorithm identifiers

- **No more false credential detections on signed-request or standard auth schemes:**
  - Added signed-request auth schemes (`*-HMAC-SHA256`, `HMAC-SHA*`, `SCRAM-SHA-*`, `DPoP`, `VAPID`, `HOBA`, `Mutual`) and `Credential=<key>/<date>/<region>/<service>/...` header parameters to the auth-scheme skip list in `_SECRET` and noise placeholder classifier in `creds.py`.
  - Bumped `REPORT_VERSION = 26` so existing investigations automatically drop auth-scheme tokens from `Credentials found` and prune them if previously auto-mapped.

## Release 18.6 (2026-12-12): SplunkVoyager-managed Splunk keep-alive tab (survives SSO & Splunk Web links)

- **No more manual `#voyager` URL fragments:**
  - SplunkVoyager now opens and manages a dedicated Splunk keep-alive tab directly via `window.open(url, 'splunkvoyager-keepalive')` pointing at `/{locale}/app/launcher/home?voyager_keepalive=1#voyager`.
  - Upgraded the browser session userscript (`voyager.user.js` **v0.8**) to detect keep-alive via **`window.name === 'splunkvoyager-keepalive'`** (which browsers preserve across every HTTP 302 redirect, SAML/OIDC SSO bounce, Splunk Web link click, and `location.reload()`), as well as `?voyager_keepalive=1`, `#voyager` (including `hashchange`), and a **clickable bottom-right indicator dot** on any Splunk tab to toggle keep-alive on/off directly.
  - Still appends `#voyager` on the direct `/app/launcher/home` path so even users still on userscript v0.7 benefit immediately without root-redirect stripping.
- **Automatic & one-click launch from SplunkVoyager:**
  - Starting any Splunk search (**`Search and map`**, **`Search N incomplete`**, **`Run network analysis`**, or Maltego **`⚡ Expand`**) automatically opens (or reuses) the single `splunkvoyager-keepalive` tab when no keep-alive tab is currently active (with a 60-second cooldown so rapid clicks never spam focus).
  - Added one-click **`Open Splunk keep-alive tab`** buttons in the top header session dropdown, the **Settings → Browser session bridge** table, and the Investigation page's keep-alive warning banner.

## Release 18.5 (2026-12-12): real password nodes with hard User↔Password links, stable camera, compact layout, deep zoom & timeline node gating

- **Eliminated remaining `password of ... (K##)` / `password K##` graph nodes & restored hard User↔Password links:**
  - `workspace.snapshot()` and `workspace.save()` now resolve the report-safe `password of <user> (K##)` / `password K##` key labels produced by `detect.py` back to the actual mapped password entities on the canvas, linking `Account ══[🔑 password]══▶ <password>` with glowing violet hard links while keeping unmapped secrets and raw log text 100% masked.
  - `creds._clean_account()` now rejects masked `*` tokens such as `pass**`.
  - Bumped `REPORT_VERSION = 25` so existing investigations automatically rebuild their workspace snapshot cleanly on open.
- **No more graph glitching or auto-centering while interacting:**
  - Live polling (`fetchLive()`) now skips re-rendering and camera resets whenever the snapshot data signature is unchanged, updating only the running-job status indicator.
  - Even when new data arrives mid-investigation, existing node coordinates, timeline zoom, and your current camera pan/zoom (`userMovedCam`) are preserved instead of snapping back to `fitGraph()`.
- **Compact component-aware Force layout + deep zoom-out (`0.02`):**
  - Force-directed layout now lays out each connected component tightly and packs components onto balanced 2D shelves (with any isolated nodes neatly aligned underneath instead of being repelled thousands of pixels apart).
  - Lowered minimum zoom-out from `0.14`/`0.18` to **`0.02`** (max `4.0`) across mouse wheel, toolbar buttons, and `Fit`.
- **Timeline-gated node visibility:**
  - Removed the `key` / `hard` bypass in `itemInTime()` and `getVisibleSet()`: while scrubbing, stepping, or playing the NLE timeline, nodes and hard User↔Password links stay hidden until the timeline progress actually reaches their events.

## Release 18.4 (2026-12-12): fully automatic incomplete-entity search & clean deduplicated Credentials table

- **Zero-click automatic completion for incomplete entities:**
  - `cred_seeds.loop()` (which automatically runs right after every `Incident report` step) now checks for any unfinished `incomplete` entities in `case.json` and launches them together with any newly discovered clear passwords in **one combined URL-encoded Splunk search** (`--incomplete` / `--credentials`).
  - Live investigation polling (`GET /api/inv/<slug>`) also automatically kicks off `refresh_report()` as soon as an active job finishes and leaves any `incomplete` entities behind, so you never have to reload or click a manual trigger.
- **No plain-word noise (e.g. `"program"`) or duplicate rows in the Credentials table:**
  - `creds.verdict()` and `creds.is_noise_placeholder()` now classify plain single-case / TitleCase English dictionary words (`program`, `service`, `failed`, `Password`, `EXCEPTION`) as non-credential noise (`PLACEHOLDER`) and exclude them from `Credentials found` and `leak.secret` steps entirely (while preserving plain-word account names like `jdoe` / `console`, verifiable redactions like `********` / `REDACTED`, hashes, key IDs, and variable references).
  - When a real credential appears once with an associated account (`user=jdoe`) and once without (`not named`), `incident.build()` now merges the unnamed duplicate into the named row instead of listing the same secret twice.
  - Bumped `REPORT_VERSION = 24` so existing investigations automatically clean `"program"` and duplicates on open.

## Release 18.3 (2026-12-12): auto-resume incomplete entities in one combined URL-encoded Splunk search

- **Automatic combined search for incomplete entities:** Opening an investigation when no entity job is running now automatically detects any `incomplete` mapped entities (whose Stage-1 search hasn't completed yet) and launches **one combined Splunk search** (`pivot_graph.py seeds --incomplete`) with full URL-encoding / form-encoding / double-encoding variant matching (`pivot_graph.variants`).
- **Automatic merging of zero-progress groups:** `cmd_seeds()` now merges unfinished seeds sitting in separate zero-progress groups (same time range, up to 40 per group) into a single combined Splunk OR search instead of running N sequential searches, while preserving completed Stage-1 windows for groups that already made progress.
- **One-click manual trigger & empty-input fallback:** Added a **`▶ Search N incomplete value(s) together`** button right inside **`MAPPED SO FAR`** whenever incomplete entities exist, and clicking **`Search and map`** with an empty text box now automatically searches all incomplete entities instead of failing with `"no values to map"`.

## Release 18.2 (2026-12-12): ask whether to Clear only or Clear & Blacklist when removing entities

- **Clear only vs. Clear and blacklist prompt:** Deleting any mapped entity (from **`MAPPED SO FAR`** on the investigation page, **`Delete all`**, or right-clicking / inspecting a mapped Key Entity on the Maltego workspace) now asks whether you want to:
  - **Clear only:** Remove its Splunk results now without blacklisting it (skipping immediate re-collection during the delete job, while still allowing it to be collected again later), or
  - **Clear and blacklist:** Remove its Splunk results and add it to the investigation's blacklist (`credentials_unmapped.json`) so auto-collection never adds it again — including for manually mapped passwords.
- **Smart default & manual override:** The dialog defaults to **Clear and blacklist** when removing auto-collected credentials and **Clear only** for ordinary entities. Explicitly re-searching a previously blacklisted value via **Search and map** / **`⚡ Expand`** automatically removes it from the blacklist.
- **Fail fast when an entity job is running & automatic asset cache-busting:** `DELETE /api/inv/<slug>/entities` now checks `_entities_busy()` *before* opening the confirmation dialog (instead of rejecting after typing `"delete"`), `_confirm()` forwards `choice` to the browser, and static JS/CSS links include `?v=<sha>` so browsers load updated scripts immediately after auto-updates.
- **Accurate `MAPPED SO FAR` status (no false `searching…`):** `_page_seed()` now checks whether the seed's Stage-1 manifest actually finished (`0 ev`) and whether an active entity job is actually running a Splunk search step (`--base` / `cred_seeds`). Seeds whose earlier search stopped before Stage-1 completed now show `incomplete` instead of `searching…` when only `Incident report` is running.

## Release 18.1 (2026-12-12): remove K## placeholders from graph & add dedicated Credentials tab

- **No `K##` references on the graph:** Removed all abstract `K##` credential placeholder nodes and `(K#)` suffixes from graph links (`workspace.py` & `workspace.js`). When a leaked password is mapped as a key entity, the hard violet identity link connects `Account ══[🔑 password]══▶ <password>` directly; unmapped clear credentials with a named user link `Host ──[Credential in clear]──▶ Account` without cluttering the canvas with `K##` labels.
- **Dedicated `Credentials` dock tab (User ↔ Password references):** Split `Entities & Creds` into a dedicated top-level **`Credentials`** tab and **`Entities`** (indicators & logons). The **`Credentials`** tab puts **`User / Account`** ↔ **`Password / Secret`** side-by-side with `K#` references, one-click `Copy`, filter pills (`All`, `In clear`, `User ↔ Password`, `Other`), clickable Account/Episode jump buttons, and **`🔑 Mapped`** / **`⚡ Expand`** actions.

## Release 18.0 (2026-12-12): severity-colored event links, User ↔ Password hard links & pure entity graph

- **Detected events are now severity-colored links between affected entities (not extra graph nodes):**
  - The Maltego canvas now shows **only concrete entities as nodes** (Key Entities, affected IPs, Accounts, Hosts, Domains, URLs, and Credentials; Log Sources appear only when they are a direct anomaly endpoint, or on demand via `⧩ Filters → Show all log-source links`). Abstract `E#` episode and `H#` HTTP cluster nodes are gone.
  - **Every detection, HTTP payload attack, exfiltration, credential disclosure, notable logon, and behavior change is rendered as a directed link** between its affected entities, **colored by severity** (Red = High, Amber = Medium, Slate = Low) with crisp horizontal pill labels directly on the canvas so no mental map is required.
  - **Curved parallel arcs & smart bundling:** Multiple distinct events between the same pair of entities fan out into smooth curved Bezier arcs (up to 3 separated arcs; bundled beyond 3 with full sub-link drilldown).
- **Hard User ↔ Password identity link (`🔑 password (K#)`):**
  - Accounts and their disclosed passwords are now connected by a thick, glowing **luminous violet hard identity link** (`Account ══[🔑 password (K#)]══▶ Password`), pointing straight to the mapped password key entity if it was expanded in Splunk (or to the masked `K#` credential node otherwise, keeping unmapped secrets isolated).
- **Clickable links + Link Context Inspector & Timeline Sync:**
  - Click any colored link (or its label pill) to inspect its `From ──▶ To` entity flow, severity, event count, log sources, linked Episodes (with one-click **`⊘ Baseline`** and **`⏱ Zoom Timeline`**), **Interpreted Events** (with collapsible raw logs), and **Decoded HTTP Payloads** in the Right Context Inspector.
  - Clicking an episode on the Timeline, Attack Chain, or Key Events highlights and pans directly to its corresponding link(s) on the graph.

## Release 17.2 (2026-12-12): header version/timestamp badge & prevent duplicate Incident report jobs

- **Running version & last-updated timestamp in the app header:** Every page now displays a compact badge next to `splunk>voyager` (e.g. `v17.2 · <sha> · YYYY-MM-DD HH:MM`, plus `↑N` when updates are waiting) linking straight to Settings, so you can verify at a glance which exact release is running.
- **No duplicate `Incident report` jobs on concurrent reloads:** Serialized `refresh_report()` with `_REFRESH_LOCK`, added an `_entities_busy()` guard inside `_report_job()`, and tagged `delete_entities()`'s follow-up report job with `REPORT_VERSION` so two reports can never start simultaneously.
- **Immediate post-report stale seed pruning (no second page open required):** `cred_seeds.loop()` now calls `cred_seeds.prune()` right after the report step writes `credentials_found.json` (and `refresh_stale_reports()` follows up immediately after a background refresh finishes), removing auto-mapped credential seeds no longer found in clear and rewriting the report in one pass.
- **Immediate cleanup before page render:** `investigation_page()` now runs `refresh_report()` (which unmaps invalid auto-added credential seeds, including legacy `_cred-` slugs) *before* reading `get_investigation()`, so cleaned entities disappear on the very first load once no entity job is running.

## Release 17.1 (2026-12-12): scalable 1000+ node graph & timeline, interpreted Key Events, and strict password seed filtering

- **Scalable Maltego Graph & Timeline (fixes Issue #1 rendering on 1,000+ node / 20+ source cases):**
  - **Relevant & linked nodes only by default:** The graph now enforces a strict forest-to-trees filter at every case size — showing only Key Entities, Log Sources with actual signal/HTTP attacks/clear credentials, Linked/High-Severity Episodes, Bridge Entities (`link.via`, multi-episode/multi-source shared entities, top high/chain drivers), Clear Credentials, and Exploitation/Extraction/Enumeration HTTP payloads. Unlinked network artifacts, non-clear credentials, and noisy probes stay out of the graph (still accessible in the dock tables, via right-click **`+ Expand connected nodes`**, or via **`Show all`**).
  - **Non-overlapping layouts & labels:** `Log Source Hub` scales inner/outer rings proportionally with staggered sub-rings instead of crushing sources into the center; adaptive edge dimming eliminates cobwebs on dense graphs; screen-space collision avoidance prevents mashed node labels.
  - **Improved NLE Timeline:** Wider left track column (`240px`) with middle-preserving `index · sourcetype` truncation and full hover tooltips, tracks sorted by signal severity/episodes first, log-scaled sparklines so 1-event hits and massive peaks are both visible, and translucent multi-day episode bars so acute detections inside them stay clickable.
- **Interpreted log entries in `Key Events`:** Events are parsed through `voyager.families` (e.g., Windows `EventID=4648` renders as `Explicit credential logon (Event 4648) · alice → svc_backup via runas.exe` with canonical field chips) instead of dumping raw `XmlWinEventLog` XML headers. Every row keeps a collapsible **`Raw log ▸`** toggle for forensic verification.
- **Stricter credential & password auto-search filtering (fixes Issue #1 `ApiKey`, `|passin`, `program`, `|ELDAP|ERR|Exception|ENDDEC`):**
  - Auth-scheme words (`ApiKey`, `Bearer`, `Basic`, `OAuth`, etc.) and pipe-delimited log tokens (`|passin`, `|ELDAP|ERR|...`) are rejected in `_SECRET`, `leak.secret`, and `creds.verdict()`.
  - `cred_seeds.is_password()` refuses plain single-case or TitleCase English dictionary words (`program`, `service`, `failed`, `Password`) from auto-pivoting across Splunk, and automatically unmaps previously auto-added garbage seeds when opening an investigation.

## Release 17.0 (2026-12-12): OGI-style pure-Python Maltego workstation, log-source graph, HTTP Payload Analyzer matching & PDF report export

- **OGI-inspired 4-region Maltego workstation (100% pure Python + zero-dependency HTML5 Canvas 2D, AppLocker-safe):**
  - **Left Entity & Log Source Palette:** Draggable SOC entity types (`Account`, `IP`, `Host`, `Domain`, `URL`, `Email`, `Password/Secret`, `Command/Keyword`) to drop & expand directly in Splunk, plus a live searchable **Log Sources (`index · sourcetype`)** list with event volume and severity dots.
  - **Interactive HiDPI Canvas 2D Graph:** Models exact relationships across **Key Entities ↔ Log Sources ↔ Discovered Signal Entities ↔ Attack Episodes ↔ HTTP Payloads ↔ Credentials** with 5 layout presets (`Force-directed`, `Log Source Hub`, `Attack Flow (Layered)`, `Concentric`, `By Entity Type`), floating `Filters` & `Ctrl+F` search overlays, marquee multi-select (`Shift+Drag`), Undo/Redo, persisted node positions, and right-click Maltego context menu (*Search & Expand in Splunk*, *1-hop / 2-hop Focus*, *Pin / Hide*, *Mark Baseline*).
  - **Right Context Inspector:** Shows full properties, clickable **Connections** (pan/focus on click), inline evidence/payload previews, and one-click Splunk expansion for any selected node.
  - **Multi-Tab Bottom Investigation Dock:** Unifies **`Timeline`** (multi-lane NLE video-editor timeline synced live to the graph), **`Attack Chain`** (Forest-to-Trees answers, ordered episodes & actions), **`Key Events`** (searchable raw/episode log table), **`HTTP & Network`** (Payload Analyzer matches), and **`Entities & Creds`** (indicators, logons & clear credentials).
- **HTTP logs matched against Payload Analyzer logic (`voyager/analyzers/incident/http_match.py`):** Automatically parses HTTP log events stored in `mapper.db`, runs SplunkVoyager's pure-Python `payload_assessor` + `payload_analyzer` classification (`exploitation`, `extraction`, `enumeration`, `probing` across SQLi, RCE, LFI, XSS, etc.), merges them with any dedicated `network/*/attack.db` runs, links them to graph nodes & episodes, and surfaces them in the **`HTTP & Network`** tab.
- **PDF-ready Executive Report export (`?what=pdf`):** The printable PDF-like executive report is now a dedicated one-click **`PDF Report`** capability in the workspace toolbar (alongside self-contained offline **`Export HTML`** and **`Workbook`** `.xlsx`).

## Release 16.1 (2026-12-12): proactive background report refresh after updates & per-entity search transparency

- **Proactive background report refresh on startup/update:** Right after an auto-update restarts Voyager, a background
  `report-refresher` thread sequentially regenerates stale investigation reports from local disk (`include_creds=False`,
  no surprise Splunk queries) so investigations open instantaneously when you connect later. Opening `/workspace`
  directly also triggers a fallback refresh if needed.
- **Per-entity Splunk counts in `MAPPED SO FAR`:** Each mapped entity pill now displays its own Stage-1 Splunk event
  and source counts (`N ev · M src`, or `searching…` while running), confirming directly that every newly added entity
  ran its own Splunk search.
- **Multi-entity detection attribution:** `detect.py` now aggregates all pulls (`group_concat(DISTINCT run)`) that
  matched a shared `anom_hit` event instead of attributing it solely to `min(run)` (the earliest mapped entity).

## Release 16.0.2 (2026-12-12): show mapped password entities as their actual strings locally

- **Direct string display for mapped passwords:** Mapped credential seeds now show as their actual string value in
  **MAPPED SO FAR** (with the `Credentials found` row context in the hover tooltip) and as their actual string on the
  Maltego workspace canvas (`KEY · CRED`), instead of opaque `password K56` / `password of ... (K19)` placeholders.
  Dropping a mapped password key entity from the canvas now matches and unmaps it directly.
- **External digests stay anonymized:** GitHub shape digests (`voyager/sources/digest.py`) continue replacing every
  seed and secret with `SEED_N` / `SECRET_N` placeholders.

## Release 16.0.1 (2026-12-12): stop escaped JSON/headers and syntax noise from becoming credential seeds

- **Credential and account extraction hardening** (fixes issue #1): `_SECRET`, `_USER_SECRET`, `_USER_FIELD`,
  `creds.collect`, `creds.verdict`, `leak.secret` and `cred_seeds.is_password` now stop cleanly before JSON-escaped
  line breaks (`\r`, `\n`, `\t`) and escaped quotes (`\"`), strip unbalanced trailing JSON closers, reject
  backslash/punctuation-only escape sequences (`\\\\\\\`), backtick/SQL keywords (`pass\``) and null/boolean literals
  as accounts or clear-text passwords.
- **Automatic cleanup of stale garbage seeds:** Opening an investigation cleans up previously auto-mapped credential
  seeds that fail the hardened password checks (and, once regenerated at `REPORT_VERSION 19`, prunes auto-mapped
  credential seeds no longer present in `Credentials found`). Account labels in `MAPPED SO FAR` are also sanitized
  immediately on read.

## Release 16.0 (2026-12-12): Maltego-style entity canvas, native focused attack report, and interactive offline export

- **Maltego-style entity canvas (left 50%).** Drag or click entity types (`Account`, `IP Address`, `Host`, `Domain`,
  `URL`, `Email`, `Keyword`) from the top palette bar onto the canvas to drop a node and watch it expand live in
  Splunk. Entities render as icon nodes linked via typed semantic edges (`via`, `confirmed`, `driver`, credentials) in
  a balanced radial entity graph, with an **Attack Flow** toggle, smooth node dragging, neighborhood focus, double-click
  Splunk expansion, and right-click triage actions.
- **Native focused attack report (right 50%).** Replaced the Shadow-DOM HTML dump with a native structured report pane
  built directly from the workspace store (`Attack Summary`, `Credentials`, `Logons`, `Indicators & Actions`). Baseline
  and analyst-marked noise are excluded from the storyline, indicators and recommended actions by default (accessible
  under a collapsed drawer). Episode cards present plain-English headlines, contextual summaries, blind-spot callouts,
  expandable semantic event kinds, decoded payloads, and paged raw masked events.
- **Dark NLE video-editor timeline (bottom).** Pinned **Attack Scenario** master track with causal arcs, per-source
  swimlanes, collapsible quiet sources, hover tooltips, `Prev / Play / Next` transport, and live 3-way playhead sync.
- **Unified self-contained offline HTML export.** **Export HTML** writes one offline HTML file containing the full
  interactive 3-pane Maltego workspace, timeline, focused report, and baseline marks (zero external links, XSS-safe
  `json_for_script` embedding, clear-text credentials isolated strictly to the Credentials tab, print-clean PDF view).
- **Fixes.** Change-episode drivers are now included in Indicators, and `ids.alert` falls back to its finding signature
  instead of `(unreadable)`. Stored investigations auto-refresh to `REPORT_VERSION 18` when opened.

## Release 15.5.1 (2026-12-12): a detection on two key entities

When one detection is on two mapped values (a finding they share, or a grouped pull), the workspace now links it to
both key entities; before, neither got the link. Stored reports are written again when opened.

## Release 15.5 (2026-12-12): export, and the old graph retired

The last part of the workspace stage (spec R, stage B3).

- **Export.** The workspace has **Export HTML** and **Workbook** buttons. Export HTML is one self-contained page
  (no server, no external file): the report as the workspace shows it, with the episodes you marked as
  baseline/expected shown as such. Workbook is the incident workbook.
- **Mark a noisy entity.** Right-click an entity that is not a key entity: "Mark its episodes as baseline/expected"
  marks all the episodes it appears in at once, and "Unmark its episodes" undoes it.
- **A key entity's episodes** come from the steps it appears in (their values and accounts), so the canvas links it
  to every episode it is part of.
- **The old graph is retired.** The separate Graph page, its APIs, the graph build of the entity mapper and the
  transforms/machines are gone: the workspace is the one view, and `entities/mapper.db` is the one store. "Expand"
  is "Add as a key entity".
- **The workbook's Entities sheet** comes from the entity mapper's store: type, value, events, first and last seen,
  and the sources each was seen in.
- **Parser coverage** is read from the mapper's store (and an older release's graph, when there is one).
- A parser bug while reading a kind of event no longer loses the pull: the kind stays unread and the pull goes on.
- Stored investigations keep working: their report is written again in the new format when opened. Old jobs that
  named the retired graph build or transforms cannot be re-run; start a new search instead.

## Release 15.4 (2026-12-12): the investigation workspace

The second part of the workspace stage (spec R, stage B2). An investigation page has a **Workspace** button that
opens one page with three synced panes:

- **Signal canvas** (left): the episodes E1..En in rows (the most likely chain first, then the other linked groups,
  then the unlinked ones; baseline on request), in time order, with the entities that link or drive them and the
  links between them labelled with what they share. Drag, pan, zoom, Fit. Right-click an episode to select it,
  mark it as baseline/expected (reversible, kept across analyses) or zoom the timeline to it; right-click a key
  entity to drop it; right-click any other entity to add it as a key entity.
- **Live report** (right): the report itself, as the report file has it (one renderer), with its filters. Selecting
  an episode anywhere highlights and scrolls to it here; its own E links select it everywhere. Episodes marked as
  baseline are dimmed.
- **Timeline** (bottom, full width, resizable): lanes per source with their volume and the episodes on them. Play,
  pause and step through the investigation; cumulative or sliding window (15 min to 7 days); zoom to the selected
  episode's peak; wheel zoom, drag to pan, scrub on the ruler. What lies after the playhead (or outside the window)
  fades in the canvas and the report too.

Adding or dropping a key entity re-runs the mapping and the analysis; the workspace follows while jobs run.
Dropping the last key entity clears the workspace (baseline marks stay). Stored reports are rewritten once
(report version 15).

## Release 15.3 (2026-12-12): the workspace's store; What happened is clickable

The first part of the workspace stage (spec R, stage B1).

- Each analysis keeps one snapshot of what the report is built on in the investigation's store: the key entities,
  the period, each source's series, every episode (time, source, state, its group, entities, detections,
  credentials by reference) and the links between episodes, with the entities that link or drive them (never a value
  steady in its source). The workspace and the export will read only this; it is served at
  /api/inv/<id>/workspace. No credential value is kept.
- An episode can be marked as baseline/expected for this investigation only (POST /api/inv/<id>/workspace/baseline);
  the mark survives a new analysis and can be cleared.
- What happened links every episode and credential it names to its card and its row, as the table and the cards
  already did; each of its lines carries its episode for the workspace's selection.
- Stored investigations rewrite their report once (report format 14).

## Release 15.2 (2026-12-12): one report built on episodes

The third stage of the investigation-workspace refactor (spec R, stage A3). The report is rebuilt on one model:
every change of a key entity's behaviour and every detection is an episode, E1..En in time order (credentials
K1..Kn), and one linker joins them.

- The report reads forest to tree in four levels: What happened (key figures, the most likely scenario one line
  per episode, the other linked groups, one-line answers, what is not linked, a collapsed baseline); Timeline and
  episodes (the drawn timeline and one episode table with filters); one card per episode (why it stood out, its
  drivers, the kinds of its events with an example from inside its window, the detections in it); then the
  evidence (Credentials found, Logons, Indicators, Recommended actions, Scope and limits). The Steps, Anomalous
  activity and Changes sections are gone; the older story linker is retired.
- Links: an episode follows an earlier one through the most specific entity both hold (never through time alone,
  a host only across sources). A change links only through what sets its window apart (its drivers and the values
  first seen in it) and the detections inside it, never through a value steady across its source, such as a
  health checker or the server that writes every event.
- An episode confirmed by another source's episode through a shared entity within an hour says so. An unlinked
  high-severity episode is listed as not linked, never put in the baseline.
- How it started names the scenario's first episode; when that is a change whose window holds an attack detection,
  that detection is named as the probable entry point. The count of later episodes is the scenario's own.
- The episode table tells the scenario from other linked groups ("in another linked group").
- Fixes: the evidence of a credential detection never carries the password; a source the detections came from is
  never reported as not pulled; the digest masks every entity an episode names (a realistic name in a code comment
  no longer counts as report prose); table cells keep backslashes.
- Stored investigations rewrite their report once (report format 13).

## Release 15.1 (2026-12-12): events read through their families; logons with their whole context

The second stage of the investigation-workspace refactor (spec R, stage A2).

- Each kind of event in the map keeps the family that reads it and its canonical fields. The key entity's role in a
  change now comes from the field that holds it ("as target account in 5 events"); the word heuristic is used only
  for events no family reads, and nothing is said when no field names it. Windows events with different event ids
  are no longer one kind.
- New detections read through the families, each with its criterion: explicit-credential logons (4648), special
  privileges (4672), accounts created or added to groups (4720, 4728...), RC4 service tickets (4769), scheduled
  tasks (4698), services installed (7045), a web server process starting a shell, sudo commands, a reverse shell,
  programs run from temporary folders. Over time: bursts of HTTP errors, responses far larger than usual, spikes of
  secret reads. In text: Authorization headers and tokens in clear.
- Each change lists the actions first seen with its key entity inside it.
- Logons keep their context: the Logons table shows how each account logged on (logon type), the OS users, the
  failure codes and a success after a lockout; a logon step says its logon type and failure codes and carries its
  raw events under "Events behind each step"; the workbook's Logon events sheet has the raw event (masked).
- Fixes: a key entity that first shows up late (a leaked password found on day two) is a change again (lost in
  15.0); sudo's working directory (PWD=) is no longer a password; host command records (sudo, process starts) are no
  longer "Command injection"; the sudo user is the one who ran it; prose words after "user" are no longer accounts.

## Release 15.0 (2026-12-11): changes read per key entity

The first stage of the investigation-workspace refactor (spec R, stage A1).

- New sources, returns after a silence, busy windows and spikes are now found for each key entity on its own. A
  source that one key entity used from the start but another reached only later is a change for the second. A change
  several key entities share is one finding naming them all, and the report line says whose change it is.
- Each change lists the hosts, addresses, domains and mail addresses first seen with its key entity inside it; the
  report marks them "first seen with the key entity".
- A source seen for less than a day is read in 15-minute bins (5-minute under six hours), so a short triage window
  finds its peaks. A source active only part of the time (business hours) is compared with its active hours instead
  of being skipped. Each spike states which bins it read.
- New finding: "Active at unusual hours", a key entity with events at an hour of the day it never used on its earlier
  days in that source (criterion stated).

## Release 14.6 (2026-12-11): fixes to 14.3-14.5

- **Examples are back.** 14.4 asked for each kind's example inside its change, but the map kept only a kind's very
  first event, so a kind that began before the change lost its example. The map now keeps each kind's first event
  of every active hour (new pulls); an investigation pulled earlier shows the first event and says it comes from
  before the change.
- **No invented chain.** The timeline's top row joins two items of What happened only where the report shows a
  link (a shared entity), not every item in time order.
- **Roles name a field, not a preposition.** "named as for" or "named as sudo" is gone: only a field (user=,
  "client":) or a noun before the key entity (user jdoe) names its role.

## Release 14.5 (2026-12-11): each change says how the key entity appears in it

- Each change in What happened now says how its events name the key entity, read from the messages themselves
  (the word before it: user=, src=, for, from, ...): for example "the key entity is named as user in 150 events
  (2 kinds), as src in 4 events". An account seen as the source of traffic, or an address seen as a user, shows
  at a glance.

## Release 14.4 (2026-12-11): what belongs to a change is shown, not assumed from time

- **A change holds only its own source.** An anomalous window lists the steps and counts the logons of its own source
  in its own time; the changes in the period name only the steps of their own sources inside their own times. Before,
  anything at the same hour (or anything in the same source, weeks later) was counted as part of it.
- **A change ends when its burst ends.** A new source or a source back after a silence lasted, as a window, until
  the source's last event; it now ends when six hours pass without an event.
- **Episodes.** A detection whose hits are more than six hours apart is reported as separate episodes, each with its
  own time. Episodes of one pattern never explain each other, and a pattern that recurs over half the period is
  background (baseline), not how it started.
- **Every risky logon.** After the first logon that follows failed attempts, each later one from a source that had
  not logged the account on before is a step too (only the first was told).
- **Examples from inside the window.** The example event of each kind under a change is now its first one inside
  the change, never an earlier one from outside it.
- **A byte spike is not data taken out.** A volume spike is a change in the period; "Data taken out" lists only what
  shows data leaving (an upload or dump command).
- **Unproven starts say so.** When nothing links the earliest item to the rest, How it started begins with
  "initial access not established".

## Release 14.3 (2026-12-11): the timeline is drawn in the report

- **One timeline, inside the report.** The Timeline section now draws every source that has a change or an attack
  step as a lane: its events per hour, each change (new source, back after a silence, busy window, spike, volume) as
  a coloured band and each step as a red mark. A row on top joins the items of What happened in order. Every band,
  mark and item opens its card in the report. No separate page, no frame, no script; it prints as it shows.
- Sources with activity and no change are drawn the same way under a folded list.
- The Timeline button on the investigation page is gone (the report holds it). Stored reports are rewritten.

## Release 14.2 (2026-12-11): only leaked passwords are searched on their own

- **No more automatic network pivots.** Release 14 searched every host, address, domain and mail address the scenario
  rested on as a value of its own. That is gone: only passwords found in clear are searched on their own.
- **Opening an investigation cleans it.** Entities earlier releases mapped on their own (those network entities, and
  tokens taken for passwords) are unmapped once with their search results, never searched again, and the graph and
  report are rebuilt without them. The values you mapped stay.
- **Tokens are not passwords.** A long value of letters and digits in an encoding alphabet (base64, hex, a JWT) is
  listed in Credentials found as a token: still a leak and still a step, but not searched as a password.
- **Readable names.** A searched password is named "password of jdoe (K2)" ("password K2" when no account is
  named) on the page, in the graph and in the report, instead of a hash tag and its character classes. Its links to
  its Credentials found row work again.
- Opening an investigation rewrites its report once in the new format.

## Release 14.1 (2026-12-11): application logs with other key names

- Application logs that name the time `ts` or `timestamp_iso`, the message `formattedMessage`, the logger
  `loggerName` and the user `userIdentifier` (also under `mdc`) are read: their events get a time, a message, a
  component and a user. Sources are profiled again with the new parser version.

## Release 14 (2026-12-11): forest to tree, one scenario

- **What happened** opens the report: the changes in the key entities' logs (sources never seen before, spikes) in
  time order, each with what its events say (each message with its values replaced, how many, when), the entities
  it shares with the others and how it follows the item before it. The scenario starts at its first linked item; a
  change before it that shares nothing with it is baseline, never how it started.
- **Expanded**: the entities the scenario rests on (those linking items, and drivers first seen in their change) are
  searched as values of their own, as the passwords found in clear are, until nothing new is found. The job is
  called "Search what the report found".
- **The timeline is its own page**.
- **Published as files, not comments**: an investigation's digest is written to the shapes repository as
  `investigations/<pseudonym>/incident_report.html`, `incident_report.md` and `digest.md`, overwritten each run (the
  repository history keeps every run). The issue body is short: links, What happened and Summary; each changed run
  adds one comment with the links.
- A word of the report's prose is never masked as an account.
- Opening an investigation rewrites its report once in the new format.

## Release 13.3 (2026-12-11): passwords found in clear searched again

- **Where else a leaked password appears**: every password the report lists in clear in Credentials found (6
  characters or more) is searched over the investigation's range as a mapped value, the graph and report are
  written again, and passwords found that way are searched in turn until no new one is found. Mapping values,
  redrawing the graph or writing the report ends with this step; opening an investigation runs it once when a
  password is waiting.
- **Shown in clear in one place only**: such a value is in clear only in the report's Credentials found table. The
  page, the job log, the search folders, the logged searches, the graph, the entity list and the rest of the report
  name it by its tag and shape (for example "cred-1a2b3c4d · 10 characters: lower, digits"), and its Credentials
  found row shows the same tag. Searching it does write it into the search engine's own search history.
- **Unmapping it** from the page works by that name and keeps it from being searched again.
- Opening an investigation rewrites its report once in the new format.

## Release 13.2 (2026-12-11): one Report, one Workbook

- **Two things to open**: the investigation page offers the **Report** and the **Workbook**, next to the Graph tool
  and each network run's attack map. The graph page, the entity list, the anomalies and authentication reports and
  workbooks, and a network run's own report are no longer linked; files earlier releases wrote stay on disk.
- **The Report is one file**: the evolution graph is inside it, not a separate graph.html beside it.
- **The Workbook is one file**: besides findings, events, anomalous windows and logon events, it holds every entity
  of the mapped values (the Entities sheet, every value whole) and every network run's findings: attack sources,
  callbacks, targets and credentials (masked; their values are in the report's Credentials found).
- Opening an investigation rewrites its report and workbook once in the new format.

## Release 13.1 (2026-12-11): credentials the reader can check

- **Credentials found**: a new report section lists every credential value the detections' events hold, as found
  (values in clear included), with a verdict and its reason: in clear, hashed, redacted, placeholder, key ID or
  private key. Each row gives the value's shape, its account, the field or option that carried it, where it was
  disclosed, its sources, hosts, times, events, the steps it appears in, and the workbook rows (or network run) with
  the raw events. Values in clear appear only there; the steps name their rows (K1, K2...).
- **Only values in clear are leaks**: a "Credential in clear" detection whose values are all hashes, masks,
  references or key IDs is no longer an attack step, and the summary's "Credentials in clear" counts only values in
  clear and says how many others were found and what they are.
- **Network runs**: their credentials in request URLs come with their values from the run's credentials.jsonl.
- **The report updates itself**: opening an investigation whose report is missing or was written by an older report
  format queues one "Incident report" job, from the results already on disk (no search, no remap). It happens once
  per report format, and not while an entities job is queued or running.
- **Shapes digest** (version 27): credential values are placeholders (SECRET_n) with their verdict and shape, never
  the value; accounts named with a credential are account placeholders everywhere; times written without "UTC" are
  offsets too.

## Release 13 (2026-12-11): a single report with everything

- **The report writes itself**: every job that changes what it tells (Search and map, a change of the graph options,
  removing mapped values, a network analysis run and its re-analysis) ends with an "Incident report" step. The
  "Incident report" and "Rebuild graph" buttons are gone; the page's toolbar links the report once it exists.
  Changing the time resolution or the source nodes redraws the graph and rewrites the report without searching Splunk.
- **The evolution graph is in the report**: an "Evolution graph" section after the timeline shows it.
- **The network analysis is in the report**: each run's payloads become attack steps, one per attack category and
  stage, with their requests, first and last time, source addresses and target sites. Extraction and exploitation
  payloads are listed in full; probing and enumeration patterns are counted with one example; each step links the
  run's attack map, which holds every payload. Credentials seen in request URLs are one step, their values masked.
  An investigation with network runs and no mapped values gets the report too.
- "Analyse log structure" (the shapes reports) moved into a "Diagnostics" fold.
- After the update, run any job (or change a graph option) once to write the new report.
- The shapes digest (version 26) carries the network steps, run titles and sites replaced by placeholders.

## Release 12 (2026-12-11): one incident report, built on the timeline

- **One report**: the entity mapper offers the incident report alone; it now tells what the anomalies and
  authentication reports told. Their buttons are gone; an investigation's earlier anomalies or authentication files
  stay linked on its page.
- **The timeline is the spine**: every attack step and every anomalous window (new source, back after a silence, busy
  window, event spike, volume spike) in one table in time order, each marked as an attack step or as anomalous
  activity, with why it is anomalous in a few words.
- **What a spike holds**: a new "Anomalous activity" section gives each window its drivers (the addresses, accounts,
  hosts and other values with at least 10 events in it at 3 times their usual rate, or never seen outside it), how
  many other values were in it and how many were first seen there, and the attack steps and logons that fall in it.
- **Logons**: the summary says how many logons succeeded and failed, for how many accounts from how many sources, which
  were locked, and which account logged on after failed attempts. Two new attack steps: "Password guessing" (T1110, a
  source with at least 10 failed logons within 10 minutes) and "Logon after failed attempts" (T1078). A Logons section
  lists every account.
- **One workbook and one facts file**: incident_events.xlsx holds every finding, matched event, logon event and every
  value of every anomalous window; incident_facts.json holds the facts for the shared graph.
- The shapes digest (version 25) carries the one report, its values replaced by placeholders.

## Release 11.26 (2026-12-11): security findings in the OCSF schema

- **Findings in the OCSF schema read as application records (app parser v5)**: the severity id is the level
  (Informational INFO ... Critical CRITICAL), the finding class the component and the finding's title the message when
  it has none. Such a findings export was read by no family.

## Release 11.25 (2026-12-11): application request records read as access

- **An application's per-request JSON record reads as access (http parser v3)**: its request path ("path") is the
  URI, and its parameters given as [{"key": k, "value": v}] are the query, so detections see what was sent in them.
  Such a source read 59% as application audit records and 0% as access.

## Release 11.24 (2026-12-11): where each credential was disclosed

- **Credentials in clear are told by where they were disclosed**, from the record that showed each one: on process
  command lines (held by whoever ran them, visible to other users of the host, kept in audit logs and shell
  history), in request URLs (kept in every server and proxy log on the way), in request bodies or headers (held by
  whoever sent them), or in log records (anyone who can read those logs has them); each with the sources that
  logged it. The same password on a command line and in a request is no longer one line.
- **A secret joined to the account in a user field is masked**: '"username":"<account>:<secret>"' kept the secret.
- Investigation digest version 24.

## Release 11.23 (2026-12-11): every kind of change in the period

- **A known source coming back after a silence is a change**: a source already logging at the period's start that
  falls silent for at least max(24 hours, 10% of the period) and at least 3 times its usual gap, then returns, is
  reported as "Back after a silence". A regular schedule (equal gaps) is not.
- **A known source turning busy without a spike is a change**: a stretch of at least 24 hours with events in at
  least half the hours of every day, while the rest of the period is a third as active or less, is reported as
  "Busy window". A source busy all period, or a burst of a few hours, is not.
- **Changes in the period counts each kind**: "3 changes in 2 bursts (1 source appeared, 1 came back after a
  silence, 1 had a busy window)"; one kind still reads "7 sources appeared in 4 bursts".
- A new source with events every hour reads "events every hour since it appeared".
- Investigation digest version 23.

## Release 11.22 (2026-12-10): actions say what they are about

- **Each recommended action names its steps and hosts** ("Credential access (steps 1, 5 on web-01): Rotate ..."),
  so the reader knows which credentials to rotate and which hosts to inspect.
- **A password field names the account beside it**: 'password":"****","username":"x"' or 'user=x&passwd=****' reads
  "password of x", not a bare "password".
- **Escaped newlines are no longer a host**: a value starting with escaped line breaks (\\n\\n) gave host "n". A share
  path now needs as many backslashes after its host as its escaping puts before it.
- Investigation digest version 22.

## Release 11.21 (2026-12-10): a detection seen all along is not how it started

- **A step seen over at least half the period is background** (scanning, a noisy rule): it is still listed as a
  step, but it is no longer taken as how it started. It comes before and after everything else, so later steps
  sharing its host do not show it led to them. Scope names such steps and the criterion.
- Investigation digest version 21.

## Release 11.20 (2026-12-10): the changes in the period are told as bursts

- **New sources and spikes are told as bursts in time**, not as one count: each burst gives its time, its context
  items and the steps seen in its sources ("7 sources appeared in 4 bursts: ... (C5, C6, where step 2 was seen)").
  Changes less than 12 hours apart are one burst; Scope states the criterion.
- **A new source that stayed busy is named**, with the hours it had events in after it appeared (events in at least
  half of them, and at least 24).
- The new-source finding carries its active hours.
- Investigation digest version 20.

## Release 11.19 (2026-12-10): the report says each thing once

- **A pattern's folded payloads list only the payloads** when they all share one count and first time; the pattern
  line already says both. Payloads that differ keep their own count and time.
- **One criterion line per rule**: a rule reported under two titles (Command injection for requests, Shell command
  for processes) is one line naming both, not the same text twice.
- Investigation digest version 19.

## Release 11.18 (2026-12-10): no accounts or hosts made of words or path pieces

- **Prose about a user names no account**: "the user has two files" gave the accounts has, and, profile. In free text,
  "user X" names an account only as sshd and PAM write it (`invalid user X`, `for user X`) or as an FTP `USER X`;
  `user=`, `login=` and similar fields are unchanged. "Failed password for invalid user X" no longer also gives
  the account "invalid".
- **A path names no host unless it starts a share path**: pieces of JSON-escaped paths (`C:\\Windows\\...`,
  `a\\nt\\x`) gave the hosts windows, nt, 10. A share path (`\\server\share`, escaped or not) still names its
  server.
- **A value with no letter or digit is not an account** (a run of backslashes was one).
- Fewer junk indicators also means fewer false links between steps ("both hold has").
- Investigation digest version 18.

## Release 11.17 (2026-12-10): a command that ran is not called an injection

- **A command step whose evidence is only process records is titled "Shell command"**, not "Command injection":
  a process record shows a command that ran on the host (as the account, or through its shell), not one injected
  through a request. The summary's "How it started" and "Commands" lines use that title. Steps with commands
  carried by requests keep "Command injection".
- Investigation digest version 17.

## Release 11.16 (2026-12-10): each credential with the hosts it appeared on

- **The summary's Credentials line names each credential with the hosts of its own evidence**, not every host of
  the step it was found in: a password given to a command on one host and a database password logged on another
  no longer both read "on" both hosts.
- Investigation digest version 16.

## Release 11.15 (2026-12-10): passwords given to commands are credentials in clear

- **The summary's Credentials line names a password given to a command** (curl -u) wherever it appeared, not only
  in a credential step: a command step that carries one now answers "did it leak the passwords?" too.
- An account named in two cases (CORP and corp) is one credential.
- No "appeared 0 s after the first command" when the password was given to that command.
- Investigation digest version 15.

## Release 11.14 (2026-12-10): the summary's answers reach the digest

- **The digest no longer withholds the summary's Commands and Credentials lines** for a word the report writes
  itself that a value of the case is spelled like; values of the case are still withheld.
- **IDS alerts are not counted as commands**; they keep their own line in the summary.
- **An upload match stops at a line break escaped in a JSON body**, not only at a real one.
- **Evidence shows one backslash where nested JSON escaped it many times.**
- The digest no longer reads the report's own words as entities ("user:password" in a criterion became an account).
- Investigation digest version 14.

## Release 11.13 (2026-12-10): the summary pairs what with where

- **Credentials in clear names each kind with its own hosts**: "db_password on web-01, private key on db-01", not
  kinds and hosts in two lists that read as paired.
- **Data taken out shows what left**: each step's payload (the upload command and its destination), or the amount of
  a volume spike, each with its own hosts and step, instead of the rule's title.
- **Sources read includes every source a detection came from**, not only the profiled ones.
- IDS alert counts read "1 alert"; scope criteria and notes end with a period.
- Investigation digest version 13.

## Release 11.12 (2026-12-10): commands run or only sent

- **The summary tells commands that ran from commands only sent.** "Commands run" is now "Commands", and says how
  many events ran as processes, how many were sent in requests (injected in a parameter or carried in a body: an
  attempt, not shown to have run) and how many were only seen in a log, each with its most common command.
- **A request logged as a structured record names the request that carried a match.** Records with method and uri
  fields and no request line now get "in parameter q of /path" or "outside the URL of POST /path", like a request
  line does.
- **An upload match is one curl command.** The upload-tool rule matched from the first curl of a long field to a
  later command's upload option, and showed the whole span as evidence; it now stops at ; | & a line break or the
  next curl.
- Investigation digest version 12.

## Release 11.11 (2026-12-10): command-line passwords, a shorter incident report

- **A password given to a command is masked and reported.** A `user:password` after a command's `-u` or `--user`
  option (curl, and the same option written in an argument list) kept its password in clear in reports, samples
  and the incident report, and counted only as a command. It is now masked everywhere values are redacted, it
  matches "Credential in clear" (a numeric `uid:gid` does not), and the summary names it as the password of that
  account.
- **A pattern's payloads are folded in the Markdown report.** The pattern line already says how many distinct
  payloads it covers; the list of each payload now sits under a "The N payloads" fold (GitHub renders it), as in
  the HTML report. Every payload stays one click away.
- **The context action is named after the Context table.** "Recommended actions" now says "New sources and spikes"
  instead of "Spread and follow-on activity", and, when an investigation has no attack steps, no longer asks whether
  they were caused by "the steps above".
- "Sources read" in the scope ends with a period like the other lines.
- Investigation digest version 11.

## Release 11.10 (2026-12-10): sign-in audits are read

- **A sign-in service's audit records are read.** Flat JSON records with an event word (under a key ending in event,
  operation, action or category), the peer address (under a remote, client or source key, never a proxy's) and the
  user (a user key that is not a user agent, an e-mail, a login or account name, or a uid) or a description are read
  by the app family, whatever the key names. A successful sign-in links the address to the account; a failed one
  (a failure word in the event or description) does not. The app parser is now version 4, so profiled sources are
  read again.

## Release 11.9 (2026-12-10): alerts in their phase, and no repeated times

- **An IDS alert sits in the phase its signature describes.** A web shell command reads as Persistence, a runtime
  exec or a command (or its output) in HTTP as Execution, and "Remote Code Execution" as Initial access. They read
  "Other network alerts" before.
- **The context table states each time once.** A new source's detail no longer repeats the first-event time the When
  column shows.
- **Report words stay words on every Python version.** 11.8 kept the report's own words out of the digest's
  placeholders only on Python 3.11; from 3.12 words inside formatted text ("which may have used them") were still
  replaced. Digests are now version 10.

### Do this after updating

- Run **Incident report** again on the investigation.

## Release 11.8 (2026-12-10): fixed rules reach earlier investigations, and commands read as commands

- **The current rules judge every investigation.** An investigation pulled before a rule was fixed kept that rule's
  old matches: one still showed 16,590 Windows audit events as "Path traversal" after 11.4 fixed the rule. The
  events each pull kept are now matched again with the current rules whenever the report is made.
- **A process record shows the command it ran.** An audit record of a shell, or a process creation event, now shows
  its command line ("run as a process") instead of the shell path and the record's JSON around it.
- **A credential after any Authorization scheme is masked.** The mask knew Basic and Bearer; a header with another
  scheme word (an API key scheme) kept its credential in the evidence. Any scheme word is now followed by `****`, and
  a long token right after a mask is masked too. If an earlier digest was posted, check it for such headers.
- **The report's own words stay words in the digest.** A word the report writes ("may", "has", "pass", "Windows")
  is no longer replaced by a placeholder when an account or host has the same name. "1 active hour", not "1 active
  hours". Digests are now version 9.

### Do this after updating

- Run **Incident report** again on the investigation.

## Release 11.7 (2026-12-10): evidence without escape noise

- **Escaped line breaks read as spaces.** Evidence from a JSON body inside a JSON event showed `-V\n[2]`; it now
  reads `-V [2]`. Windows paths keep their backslashes. Digests are now version 8.

## Release 11.6 (2026-12-10): one activity told once, and where a command sat

- **Steps that matched the same events say so.** When several rules match the same requests (an IDS alert on a
  request that carries a command and a credential), the later step reads "12 of these events also matched step 13
  (IDS alert)" instead of "most likely led to this step, 0 s later" with a list of addresses.
- **A command carried by a request names that request.** A match outside a request's URL now reads "outside the URL
  of POST /path", in the evidence and in the summary's commands line: a command in a request body was sent, not
  necessarily run.
- **Indicators held by the same steps share one row**, with all their values: hundreds of rows become a few dozen.
  Digests are now version 7.

### Do this after updating

- Run **Incident report** again on the investigation.

## Release 11.5 (2026-12-10): an incident report that answers first

- **The report opens with a summary of answers.** One line each, only for what the detections show, each naming
  its steps: how it started (the probable entry point, or the earliest sign), the commands run (with the most
  common one), the credentials seen in clear (by name: a password field, an Authorization header, an access key ID,
  a private key; and whether they appeared before or after the first command), data possibly taken out, the IDS
  alerts by signature, other attack patterns, and one "not seen" line for what was looked for and not found. An
  investigation that is not about an attack gets no empty answers.
- **A timeline table replaces the chain of phases**: one row per step with its time, phase, what, where and amount.
- **New sources and spikes are context, not steps.** They are listed in a table of their own, so the steps are the
  attack only.
- **A link names the most specific shared indicator** and counts the others ("and 31 other shared indicators");
  every one of them is still in the indicators table with its steps.
- **Less repetition.** A step no longer repeats its indicators, nor its detail when its evidence shows the
  payloads; a single moment shows one time instead of "from 17:20 to 17:20". Digests are now version 6.

### Do this after updating

- Run **Incident report** again on the investigation.

## Release 11.4 (2026-12-10): fixes from reading the first fed-back report

- **A credential after an auth scheme is now masked.** `Authorization: Basic <credential>` and `Bearer <token>`
  masked only the word Basic or Bearer and kept the credential, in the reports and in the digest. Now the scheme
  stays and the credential is masked, wherever it appears.
- **Path traversal no longer fires on Windows process paths.** `c:\windows\system32` counted anywhere, so every
  Windows logon event naming a System32 process was a "path traversal". It now counts only in a request's path or
  query value, or after `../`.
- **Evidence followed by one long token keeps its context.** A match followed by text without spaces (JSON, a
  comma-joined command) showed only the match; it now shows 40 characters after it.
- **A web event whose match is outside the request line shows what matched.** A command in a POST body showed as
  the request path ("/v1/chat/completions in the request"); it now shows the command.
- **The digest's report keeps ordinary words.** Common words the entity map holds as values ("and", "event") and
  Windows path segments ("Windows", "System32") are no longer replaced by placeholders. Digests are now version 5.

### Do this after updating

- Run **Anomalies** and **Incident report** again on the investigation: the path traversal detections change.

## Release 11.3 (2026-12-10): payloads first, and the report in the digest

- **Each step's evidence starts with the payloads.** For a web request it is now the value of the parameter the
  rule matched, decoded, with where it was ("in parameter id of /item.php"), not the whole request line. For other
  events it is the text from where the rule matched onwards, cut at a word.
- **Payloads are grouped by pattern.** Payloads that differ only in their numbers are one row, with the count and
  the pattern (`25x N' AND SLEEP(N)--`); the HTML folds the individual payloads under it, the Markdown lists them.
  Every payload is still there.
- **The investigation digest now carries the incident report as it reads**, sanitised: sources as pseudonyms,
  times as offsets, and every value the entity map read from a key field, every host and every address as a typed
  placeholder such as `{IP_1}` or `{USER_2}`. Payload wording stays readable, so how the report reads can be
  judged and the logic improved. Digests are now version 4, so each investigation gets the new one.

### Do this after updating

- Run **Incident report** again on the investigation to get the new evidence layout.

## Release 11.2 (2026-12-10): incident report evidence shows what matched

- **Each step's evidence is now the part of the event that matched**, not the whole event. For a web request it
  is the request line, as before. For other events it is what the rule matched, with a few words on each side,
  marked with … where the event goes on. Passwords and keys stay masked.
- **The whole events moved to an appendix**, "Events behind each step", at the end of the HTML report, folded per
  step and linked from the step. It is left out when the report is printed or saved as PDF, so a shared report
  reads as the story and its evidence. Every event is still in the HTML file.

### Do this after updating

- Run **Incident report** again on the investigation to get the new layout.

## Release 11.1 (2026-12-10): a stuck profiler replaced, smaller digests

- **A profiler run left by older code is now replaced.** A run started before Release 10.2 kept going with the old
  whole-day search and was never restarted, because the app only checked whether the parsers had changed. Each
  profiler run now records the app version that started it; a run from another version is stopped and a new one
  starts at the next hourly check.
- **The beacon now lists job runners started by an earlier app run.** Its job process table showed only the jobs the
  current app had started; a runner left over from before an update was invisible. Such runners now appear,
  marked "started by an earlier app run", with their CPU and memory.
- **Investigation digests write each repeated template once.** An event template that appeared under its source
  and under every detection holding it is now written once in a final Templates section, and the rows say
  `see T<n>`. Nothing is left out. The first field digest was 6.3 MB, 6.1 MB of it repeated templates; the same
  case should now come to about 2.5 MB. Digests are now version 3, so each investigation gets the corrected one.

### Do this after updating

- Nothing. The hourly check replaces the old profiler run by itself, and digests are posted again at version 3.

## Release 11 (2026-12-10): the incident report

- **New: the Incident report**, in the entity mapper's list of analyzers. It tells the anomalies of an
  investigation as an incident, from the whole down to the single event:
  - **Situation**: one paragraph saying what was detected first, when, where and how severe, whether it is the
    probable entry point, and which later steps link back to it.
  - **Chain of phases**: the kill-chain phases found (initial access, execution, credential access, collection and
    exfiltration, and others), each with its time span and how it links to the phases before it.
  - **Steps**: every detection in time order, with its link to an earlier step. "Most likely led to" is used only
    when both steps hold the same address, domain, URL, account or email other than the investigated values.
    "On the same host" is used when they share only a host. Otherwise the report says "followed", with the time
    between.
  - **Evidence** under each step: every distinct payload, URL-decoded, with its count and first time. The HTML also
    holds the events.
  - Then the indicators, recommended actions for the phases found, and scope and limits: the period, the sources
    read, every criterion used, and that the links are inferred, not proven.
- Passwords, secrets, tokens and private keys found in clear are masked everywhere in the report.
- Nothing is left out: every detection, payload and indicator is in the report.
- It writes `incident_report.html` (no scripts, prints cleanly) and `incident_report.md` (the same content, to
  paste into a ticket). The Markdown link downloads the file.

### Do this after updating

- Open an investigation's entity mapper and run **Incident report**. It reads what the anomalies analysis reads;
  nothing has to be pulled again.

## Release 10.3 (2026-12-10): investigation digests a fraction of the size

- **Fixed: an investigation digest grew to 12 MB** (262 issue parts). A short value of the case was replaced
  inside every longer word and encoded payload that happened to contain it, hundreds of thousands of times. That
  cut the masked events into fragments, so near-identical events no longer counted together. Values are now replaced
  only where they stand alone. The digest's version changes, so each investigation's issue gets the corrected
  digest once.

### Do this after updating

Nothing.

## Release 10.2 (2026-12-10): the source profiler finishes again

- **Fixed: the source profiler had stopped making progress** since Release 9.1. Its per-source family count ran
  every family's signature over all of a source's events of the last 24 hours, which on the biggest sources took
  close to an hour each, and those came first. It now counts over the newest 100,000 events of the last 24 hours,
  and the report says so.
- **Blocked reports are made again first.** The rows the Sources page shows as "blocked" (reports from before the
  leak check withheld single lines) are rebuilt at the start of the next profiler run and posted normally.
- **The hourly beacon lists each job process**: what it runs (the job's kind, never its folder or arguments), its
  CPU, memory and age. In Task Manager the jobs show under run.py, so this tells which one is busy.

### Do this after updating

Nothing. The update restarts the app and the profiler starts over with the blocked sources; you don't need to
discard them.

## Release 10.1 (2026-12-10): the app no longer grows busier the longer it runs

- **Fixed: the app's CPU use grew hour after hour** until it took most of the machine. Every time a Splunk tab
  sent its session to Voyager (every 30 seconds) an extra keep-alive started, and none ever ended. Now each session
  has one keep-alive.
- **The hourly beacon says what uses the CPU**: the app's threads by kind with their CPU, and which part of
  Voyager's code was busy. A running profiler shows how far it is, and job start times show as ages.

### Do this after updating

Nothing. The update restarts the app, which ends the extra keep-alives.

## Release 10 (2026-12-10): investigations report back

- **Each investigation now reports back.** Once an investigation has an entity map, Voyager writes a sanitised
  digest of it: which sources took part (under the same pseudonyms as their source issues), how many entities of
  each type each one gave and how much of it its family parser read, the values found together, the detections
  with their criteria, and the sample events as masked templates with the investigated values shown as
  placeholders (`{SEED_1}`, `{IP_3}`) where they stood. No value, host, index or sourcetype name leaves; a line that
  still holds one is withheld and counted.
- **One issue per investigation**, `Investigation inv-…` with the label `investigation`, posted like the source
  reports (only while posting is on; the Sources page shows it either way).
- **The loop.** Every hour Voyager checks each investigation again. When the investigation changed, or an update
  changed the parsers, the detection rules or the digest itself, the new digest is added to the same issue as a
  comment, so each fix made from a digest shows its effect there. Nothing is added when nothing changed.
- **File server access audits** in JSON are read now: the operation, the path, the client address and the user.
  Application and unrecognised sources are profiled again once after the update.

### Do this after updating

Nothing.

## Release 9.2 (2026-12-10): audit records name who did it

- **Linux audit logs in text** (auditd with resolved names) now give the login user behind each record, not the
  account it ran as, and the command line from the EXECVE, PROCTITLE and sudo command records. These events now
  feed the investigation graph ("account ran a command on host").
- **Record-change audits** (which user changed which field of which table) are now read.
- **Container logs** shipped as the container runtime's JSON record are read by their content (the `log` line).
- **Cloud API audit trails** in the OCSF schema are read: operation, service, user, source address and error.
- **Coverage labels**: each source's issue now shows how much of it its family reads (`coverage:80-100`,
  `coverage:50-79` or `coverage:0-49`) beside the family label, updated at each report.
- Audit, application and unrecognised sources are profiled again once after the update.

### Do this after updating

Nothing.

## Release 9.1 (2026-12-09): Splunk counts what each family's signature selects

- **Coverage measured in Splunk.** Each source family now has a signature, a few regular expressions that select the
  events its parser reads. For every profiled source the profiler runs one more search, stats only (a single row of
  counts comes back, so it costs almost no search disk): the source's events over the last 24 hours and, per
  family, how many its signature selects. The report's "Parser metrics" open with those counts.
- **Every source is profiled again once** after the update, so each source's issue gets the counts.
- **Old queued reports wait.** Reports queued by an earlier version no longer go out without parser metrics:
  they stay queued until their source's re-profile replaces them.

### Do this after updating

Nothing: within minutes of the restart (with a Splunk session open) the profiler starts again.

## Release 9 (2026-12-09): the entity mapper reports anomalies; the graph can be resized and saved

- **Anomalies report.** Every mapper pull is now checked against stated rules as it is read: web attacks (SQL,
  command and template injection, path traversal, script injection, JNDI, web shell requests), data leaks (private
  keys and credentials in clear, dump, archive and upload tooling) and IDS alerts (Suricata EVE and fast-log). From
  the timeline it also finds new sources (a source that starts well after the others), event spikes and volume
  spikes over an otherwise steady hourly series, and new sources that arrive as a burst. Each finding states its
  criterion. `anomalies_report.html` shows summary cards, an hourly timeline per source with the findings marked,
  every finding with every event it holds (paged, never cut), and an IDS cross-check: for each alert, the other
  sources holding its addresses within 15 minutes and their detections. `anomalies_events.xlsx` holds every event
  and finding.
- **The evolution graph** draws the detections as timeline lanes and lists them in the side panel; a click moves the
  cursor to the finding and selects its source. The side panel and the timeline are resizable (drag, arrow keys,
  double click to reset; sizes are remembered), "Fit lanes" shows the whole timeline without scrolling and "Save
  timeline" writes it as a PNG. The page follows the reports' colours and dark mode.

### Do this after updating

Nothing. Cases pulled before this release still get the timeline findings; pattern and IDS findings need a new
pull, and the report says so.

## Release 8.1 (2026-12-09): an update re-profiles even while an older run is going; the outbox is a queue; the beacon

- **A profiler run started before an update is replaced.** A run outlives Voyager's restart and goes on with the
  code it started with, so its reports had no parser metrics, and while it ran no new run could start. The hourly
  check now stops a run started by other parser versions and starts one with the current parsers; the new run
  skips sources the current parsers already profiled.
- **The first check comes five minutes after Voyager starts**, not an hour, so an update's re-profile starts soon.
- **The outbox is a queue, not a ledger.** A report leaves the Sources page's outbox once it is posted or
  discarded; the outbox shows only reports still waiting (pending, failed or blocked), numbered 1, 2, 3 by row.
  Which issue each source reports to is kept per source, so later shapes still go to the same issue as comments.
  On the first start after the update, the finished entries are cleared and their issue numbers kept.
- **The beacon.** While posting is on, Voyager keeps one issue in the reporting repository, "Splunktego beacon",
  and rewrites it five minutes after start and then every hour: its memory and average CPU, the job processes it
  runs, the machine's free RAM and disk, the Splunk session, the profiler's and the poster's last runs, the outbox,
  and how many sourcetypes the parsers read, at least 80% of their events (the ones under that by pseudonym). Only numbers, fixed words and
  pseudonyms are sent: no source names, paths, hosts or error texts.

### Do this after updating

Nothing: within minutes of the restart (with a Splunk session open) the old run is stopped and a new one starts.
Reports it makes carry the "Parser metrics" section.

## Release 8 (2026-12-09): every reported source is read

- **Syslog relays are unwrapped** before any parser reads an event: RFC 5424 and RFC 3164 headers, with a relay's
  own time and address in front, nested up to three deep. The header's time and host fill the event's when the
  payload has none.
- **Four new families**: `unix` (sshd, PAM, sudo, logind, sssd, auditd, host agents), `directory` (LDAP access
  logs, directory search events, directory change records), `app` (application logs: level, thread, component,
  message, user, client address, URL, error class, in text, JSON and server log layouts) and `mail` (message
  tracking logs, including rows a line break in a subject splits).
- **More layouts of the existing families**: access logs with leading and trailing extra fields, proxy native
  lines, tab- and pipe-separated access rows, connection lines in several wordings.
- **Facts into the graph**: what the family parsers read (who logged on where from which address, who sent mail to
  whom, who searched the directory) now goes into the investigation's graph with the parser and its version.
- **The reported sources get new metrics by themselves**: the parser versions changed, so the next hourly check
  profiles every source again and its issue gets the new report. Sources that no parser can read are answered on
  their issue with the reason.
- **A malformed or very long event cannot stall a profile**: an odd JSON shape or a parser error loses only
  that event, and long single-line events are read in linear time.

### Do this after updating

Nothing: the update restarts Voyager, and within the hour (with a Splunk session open) the sources are profiled
again.

## Release 7.1 (2026-12-09): the feedback loop runs by itself

- **New sources are found daily.** While a Splunk session is open, Voyager inventories Splunk's sourcetypes once a
  day and reports new ones; sources already profiled are not searched again before "Re-profile a source after".
- **Parser updates re-profile by themselves.** After an update that changes a family parser, the next hourly check
  profiles the sources that parser reads, and their issues get the new metrics.
- **Issues are labelled** with the family that read the source (`family:http`, `family:windows`,
  `family:network`) or `unsupported`. Labels set by hand stay.

### Do this after updating

Nothing: the update restarts Voyager, and within the hour (with a Splunk session open) the sources are profiled
and their issues get the parser metrics. *Profile sources now* is no longer needed for this.

## Release 7 (2026-12-09): source families and parser metrics in the issues

Each profiled source is now read by the family parsers (http, windows, network), and its report gets a
**Parser metrics** section: the family chosen (or `unknown` with every family's score), how many events were
recognised, partly read or not read, how they were read (keys, request line, IIS fields, combined log, classic
Windows text), every canonical field with its fill count, value shapes and the keys it came from, the keys not
mapped, the Windows event IDs present, the templates of the events not recognised, and the parse time. Counts,
shapes and key names only. Rulings in `docs/decisions/release-7.md`.

- **A wrong or missing family is fixed in the parser**, from the issue's metrics: nothing to set by hand.
- **Every source is profiled once more** on the next run, whatever "Re-profile a source after" says, so each issue
  gets its metrics as a comment. A later parser version does the same for its sources.
- **Coverage** counts an event a family parser recognises as parsed.

### Do this after updating

On the Sources page, click **Profile sources now**. The issues get their metrics as the run goes.

## Release 6.1.1 (2026-12-09): a posting queued before 6.1 no longer blocks posting

A job queued before Release 6.1 has no runner recorded, so 6.1 kept showing a dead one as "queued", refused
*Post pending now* ("already being posted") and kept the Sources page polling every 3 s. A job still
queued without a runner two minutes after it was queued never started: it shows "interrupted" (the job never
started) and the next one can run. Resuming a job queues it afresh.

### Do this after updating

Nothing: the update restarts Voyager.

## Release 6.1 (2026-12-09): field fixes for the profiler and the outbox

Owner, after Release 6: the CPU stayed near 90%, the Sources page had to be reloaded, reports waited for the end of
the run, and some were blocked. Rulings in `docs/decisions/release-6.1.md`.

### Fixed

- **CPU.** The terminal monitor repainted the whole terminal ten times a second. It now draws only when its data
  changes or a key is pressed.
- **The Sources page updates itself**: every 3 s while profiling or sending, every 20 s otherwise. No reload.
- **Reports are sent as they are made**, not after the whole run. A sending stopped by GitHub's secondary rate
  limit now waits and goes on; a sending whose process died shows "interrupted" (with the reason) instead of
  "queued", and errors are shown next to the status.
- **No more blocked reports for template punctuation.** A sample value such as `---` matched the report's own
  markup and blocked it. Any line that still fails the leak check is withheld, and the report says how many and
  where; nothing unsanitised leaves.

### Do this after updating

Nothing: the update restarts Voyager. Blocked sources are profiled again on the next run; *Profile sources now*
starts it at once.

## Release 6 (2026-12-09): shape reports a parser can be written from

Owner, after the first issues were posted: even the keys were masked, and the raw events were not shown. Reports now
show the raw structure with every value masked. Spec K1-K7 in `docs/MATURATION.md`; rulings in
`docs/decisions/release-6.md`.

### Changed

- **Masked samples.** Each report shows the first 5 events of the sample whole, every line: keys, quoting,
  punctuation, nesting and order as they are, every value and every non-generic word replaced by its shape token
  (`<ipv4>`, `<int:4>`, `<words:3>`...). Generic words (the key word list and English function words) stay.
- **Line templates.** For key=value, syslog and free-text sources, the first line of each event as a template
  (lengths dropped, masked words joined) with the number of events of each, every template listed.
- **Parse coverage.** "Parsed:" says, per format, how many events the raw parser read whole and how many it could
  not (text outside key=value, XML that does not parse, free text read as a template only).
- **Structural keys in the clear.** A key made of words that at least 10 events and 5% of the sample carry is
  shown, unless a piece of it is a value or a name of the sample. Other keys stay `<key#N>`, also inside samples.
- **"Splunk says" is gone.** Splunk's own field extraction is not trusted; its values still widen the leak check.
- The leak check runs on each sample and template too: one that fails it is withheld (and said so) instead of
  blocking the whole report. A report keeps under GitHub's 65,536-character limit and says what it left out.

### Do this after updating

Nothing: the update restarts Voyager by itself. The next *Profile sources now* profiles every source again,
whatever *Re-profile after* says, and each existing issue gets the new report as a comment.

## Release 5.2 (2026-12-09): no reinstall warning while the session arrives

Owner: the userscript only has to deliver the session. Settings asked for a reinstall whenever a tab still ran an
older copy of the script (open tabs keep the copy they loaded until they reload), even though the session arrived.

### Changed

- An older userscript that delivers the session is shown as information only ("0.6 (0.7 available, optional)");
  no warning, no button, nothing to reload.
- **Reinstall the userscript** appears only when a session cannot arrive: the installed script does not run on one
  of the instances saved in Settings, or a tab of an instance no longer saved keeps posting. A script that also
  runs on an instance you removed is fine.

### Do this after updating

Nothing: the update restarts Voyager by itself. Reload the Settings page if it was open.

## Release 5.1 (2026-12-09): source reporting fixes from the field, Release 5's deferred minors

Two faults reported from the first run on real data (issue 1 of the shapes repository), and the three minor issues
Release 5 deferred. Rulings are in `docs/decisions/release-5.md`, section "Release 5.1".

### Fixed

- **Profile sources stopped at one event.** An event that looks like CSV but has a line break in an unquoted field
  raised `csv.Error`, and the whole step failed. The profiler now reads such an event's first record (a quoted line
  break stays part of its field) and goes on.
- **Every GitHub post was refused (HTTP 422).** Before posting, the reporter looked for an entry's existing issue
  with GitHub's search API. GitHub answers that search with 422 when the token may read the repository but not
  search it, so every entry failed before its body was sent, and the log blamed the body. Existing issues are now
  found by listing the repository's issues (once a run, only when an entry has no known issue yet), which needs
  nothing beyond **Issues: read and write**. Entries left pending by the failed run are posted on the next one;
  nothing has to be re-profiled.
- A refused request now logs GitHub's own reason (for example "body is too long"), on one line, with the token and
  proxy credentials hidden.
- The keep-alive warning shows only while a job still has a step that searches Splunk; local steps (attack store
  build, legacy import, transforms) need no session.
- On Windows, a stage line is no longer skipped when the page reads the stage file at the moment a step replaces
  it (one retry).
- Code tidying: needless `# noqa: E402` lines and doubled blank lines removed.

### Do this after updating

Nothing new. If posting is turned on, the next **Profile sources** run posts the entries still pending.

## Release 5 (2026-12-09): userscript state in Settings, step progress, keep-alive warning

Maturation stage 8 (`docs/MATURATION.md`: T1-T3, A5, U1, and the A1/U1 deferral carried from Stage 5). Every
decision taken while implementing it (with what it costs if wrong) and every minor issue the review deferred are in
`docs/decisions/release-5.md`.

### Do this after updating

**Reinstall the userscript** (Settings, the **Reinstall the userscript** button or the install link). Version 0.7
reports its state with each cookie post; until you reinstall, Settings shows the old one as "reinstall". The old
userscript keeps working: cookies are accepted as before. Nothing else is required. A job running during the
update finishes or resumes, and investigations of every earlier release open as before.

### Changed

- **Userscript state in Settings (T2).** Each configured instance shows whether the userscript is connected (a
  post within 90 seconds), its version, whether it covers the instances you configured, how it reads cookies
  (the userscript manager's cookie API, which reads HTTP-only cookies and is BETA, or the page's cookies) and
  whether a keep-alive tab is open. A post from a Splunk that is no longer configured is still refused, and
  Settings asks you to reinstall the userscript (it was installed for other instances).
- **Step progress and keep-alive warning (T3).** A running job shows what its current step is doing and how long
  the step has run, for example "Payload analysis: slices (3/8) · 12m 25s"; the time keeps counting on the page.
  The network analysis, attack store, graph, analyzers, entity-mapper store, transforms and source profiler report
  their stage. While a job runs and no keep-alive tab of the investigation's Splunk has posted for 90 seconds, the
  investigation page warns that the run stops when the Splunk session expires.
- **Design notes (A5).** `docs/DESIGN_NOTES.md` now describes the current architecture: processes, data folders,
  data flow, plugin layer, storage and versions, security boundaries. A test checks that every path it names
  exists.
- **Lint (A5).** Unused imports, redefinitions and misplaced imports are removed. `pip install -e .[dev]` adds ruff
  for development, and a test keeps the code clean (skipped where ruff is not installed; the app never needs it).
- **Tests (T1).** The old catch-all test file is split into one file per module, with every test kept. New
  tests cover the findings worker, the attack-map routes and SQL console, the Splunk exporter's time parsing,
  windows and search request, and the Payload Analyzer findings as Voyager reads them; each was checked to fail
  against a deliberate fault.
- **Release 4 compatibility.** Five job scripts no longer add the checkout to Python's path when started by file
  path. A Release 4 job's stored steps still run: the job runner starts them as package modules.

### Fixed

- The attack map's SQL console accepted `ATTACH DATABASE '<path>'`, which created an empty file at any path the
  app can write. ATTACH (and so `VACUUM INTO`) is refused now.
- A test of the jobs page left the exported zip open, so on Windows the run folder could not be removed.

### Known minor issues (deferred by the review)

Listed in `docs/decisions/release-5.md` (lines `minor (deferred)`): the keep-alive warning also shows while only
local jobs run (they need no Splunk session); a one-off stage line can be skipped on Windows when the page reads
the stage file at that instant; and three cosmetic leftovers in the code.

## Release 4.1 (2026-12-09): one package, analyzer plugins, findings and results read page by page

Maturation stages 5, 6 and 7 (`docs/MATURATION.md`: A1-A7, P1-P5, H3-H5, C1-C5, U1). Every decision taken while
implementing them (with what it costs if wrong) and every minor issue the reviews deferred are in
`docs/decisions/release-4.1.md`.

### Do this after updating

Nothing is required. A job running during the update finishes or resumes. Two things are converted in place the
first time this release opens them, both additive:

- the app database gains a table for query result rows (`user_version` 1). Results stored by Release 4 keep their
  rows where they were and still show; the execution page offers **Convert** to move them into the table;
- a network run's `findings.json` keeps working as it is; the run's **Convert findings** button writes the new
  findings folder and keeps the old file as `findings.json.bak`.

This is an exception to U1's "migrate a copy": neither change rewrites existing data, and a run's old file is kept.
Release 4 still opens the database after a downgrade (it ignores the new table); a converted run needs its
`findings.json.bak` renamed back to `findings.json` there.

### Changed

- **Package layout (Stage 5).** The library is the `voyager/` package (`python -m voyager.<module>`); the root
  scripts are thin entry points, so old commands and a Release 4 job's stored steps still run. Network analysis is
  split into `voyager/network/` (query, merge, report, runner). One timestamp parser, one atomic JSON writer and a
  format `version` in investigation and job files: a file written by a newer Voyager is refused with a clear
  message. Every environment variable is read in one place and listed in the README. `pyproject.toml` replaces
  `setup.py`. Page scripts share helpers through `window.Voyager` instead of globals.
- **Analyzer plugins (Stage 6).** The entity mapper hands each pulled event to the installed analyzers. The
  authentication analysis is now the built-in `auth` plugin (same report, Excel and samples as Release 4). Your own
  analyzers go in the folder set in Settings > Analyzers (`docs/analyzers.md`). One that fails to load is listed as
  broken, and one that fails during a pull keeps nothing of that pull and never stops it. Analyzers see Splunk's
  extracted fields only for the sourcetypes you list as trusted; otherwise they get `_raw`, `_time`, `host`,
  `index`, `source` and `sourcetype`.
- **Findings at any size (Stage 7).** A run's findings are one file per list plus `summary.json`. The page reads 50
  rows per list and pages through the rest from the server. The blocklist is applied as the lists are read, so
  editing it applies to every run without rewriting anything. A rewrite (re-analysis) never replaces a file a page
  is still reading.
- **Query results at any size.** Results are stored as rows and read 1 000 at a time. Copy, the JSON, TSV and
  Excel exports take every row from the server. An export that a re-run overtakes fails with an error instead of
  ending early.
- **Polling.** The investigation page gets 304 Not Modified while nothing changed. A large overview is read by a
  worker process while the page shows "loading".
- **Payload Analyzer 1.9.10** (includes 1.9.7-1.9.9). Its IOC patterns run in linear time on long tokens, which
  used to stall the sanitizer for minutes. Their output is pinned against 1.9.8 on a 9 620-input corpus. 1.9.9 had
  left an email's local part, or a URL, in clear when it touched a preceding IOC (`fe80::1-john.doe@example.com`).
  1.9.9 never shipped in a Voyager release; 1.9.10 fixes it.
- **Attack store.** Per-node figures come from one aggregation per side instead of a query per node.

### Fixed

- The execution page's API call and the debug page always answered 500: they called a missing method.
- Re-running a query that was already running raised a script error (`showWarning`) instead of showing the
  message.
- A network analysis split into slices never ended when one slice failed while others were queued.
- Tests could reach the real `data/` folder. One had applied the database migration to it (no rows changed).
  Every test and every process a test starts now uses a temporary folder.

### Known minor issues (deferred by the reviews)

All are listed, with the stage that found them, in `docs/decisions/release-4.1.md` (lines `minor (deferred)`):
- Stage 5: 5, among them a Release 4 view/merge pool started just after the update, and a downgraded job file.
- Stage 6: 9, mostly about plugins you write yourself (malformed attributes, one event dict shared by all
  analyzers, outputs named like core files, the plugin list cached until restart), plus a per-event cost on
  transforms and one test that reads the settings file outside the test folder.
- Stage 7: 6, among them "Show all" keeping stale rows when the totals are unchanged, and a page error remembered
  until the findings change.

## Release 4 (2026-12-09): newest first, analysed window by window, nothing dumped to disk

Maturation stage 4.3 complete (`docs/MATURATION.md`, requirements W0-W8). Every Splunk pull asks for the newest
window first, and each window is analysed in the same process as it arrives. Only what matters is kept, in the
run's SQLite store: facts, findings with their counts and times, and the whole raw events shown as evidence. No
export part, merged request file or event dump is written any more.

### Do this after updating

Nothing is required. Investigations made before this release open, list, re-analyse and remove as before: their
part files, merged requests and `auth_events.jsonl` are read where they are and never rewritten. A finished
entity-mapper pull of an earlier version is read into the new store once, the first time the graph or the
authentication analysis needs it. An unfinished one keeps the windows it has and is finished the way it was
started, then read in the same way.

### Changed

- **Network runs** are one step, *Splunk stream and analysis* (`network_feed.py stream`). The windows are
  requested newest first. Each window's request groups are merged into the run's `stream.db`, and the groups new
  to the run go through Payload Analyzer in that window. While later windows download, the analysis, attack map,
  report and findings are rebuilt about every 30 seconds, and the job's progress says how much of the range is
  covered. A run stopped mid-window resumes at that window and counts nothing twice.
- **What a network run keeps**: every request group with a parameter worth analysing, with its counts, times and
  sources; per-site request counts; response sizes per target; credentials found in URLs. Everything else in a
  window is dropped once the window commits, except a count per hour and source address of the requests not
  kept: the report's "related crawling" (an attacking source's other requests) reads the attacking sources'
  counts, whether their window came before or after the attack's, and when the whole range is done the other
  sources' counts are dropped.
- **Re-analyse** on a run made by this release rebuilds the analysis, attack store, report and findings from
  `stream.db`; Splunk isn't queried. Requests that were not kept are not stored anywhere, so to look at them with
  a newer Payload Analyzer, use *Search again* on the run: it queries Splunk with the same search, range and windows as a new run. A run made before this release is re-analysed from its export,
  as before.
- **Entity mapper and pivot graph**: each window's counts, entities, relations and sample events go into
  `entities/mapper.db` as the window arrives. The graph is built from that store, so the entity extraction that
  the graph build used to do now happens during the pull.
- **Authentication analysis** reads the authentication events the pulls kept in `mapper.db` (stored compressed,
  with the raw text whole). `auth_events.jsonl` is no longer written; the attack map reads the events from
  `mapper.db`, and `auth_events.xlsx` is still written for people. `auth_samples.py` shows up to 10 events per
  pull, sourcetype, kind and shape.
- **Analyse log structure** profiles, for a pull made by this release, the raw events the pull kept of each shape
  (up to 10 per sourcetype, kind and shape), since there is no part file to read.
- **Transforms and the source profiler** read each window in the same process too: no part file per window.
- **`splunk_export.py run` by hand** still writes part files: a person asking for an export file gets the file.
  Nothing in Voyager calls it that way any more, and its windows are now requested newest first as well
  (`--oldest-first` restores the old order).
- **Removing** a value, a pull, a run or the whole entity mapping removes what it kept from the stores too.

### Speed, memory and disk

Measured on a 200,000-event synthetic replay through a mocked Splunk (each step in its own process, peak working
set of the process tree):

| | Release 3.2 | Release 4 |
|---|---|---|
| Network run: time, every step | 209 s | 27 s |
| Network run: peak memory | 1,284 MB (HTML report step) | 179 MB |
| Network run: folder on disk | 434.8 MB | 21.8 MB |
| Entity mapper: pull + auth analysis + graph build | 72.5 s | 97.3 s |
| Auth analysis: peak memory | 519 MB | 387 MB |
| Entity mapper folder after all three | 285.8 MB | 277.4 MB (`mapper.db` 77 MB) |

Both find the same 20 attack sources. The entity mapper's pull takes longer because the entity extraction the
graph build used to do (about 40 s) now happens while the windows arrive; the graph build itself drops from 41 s
to about 1 s.

## Release 3.2 (2026-12-09): Excel workbooks instead of CSV

Maturation stage 4.2 complete (`docs/MATURATION.md`, requirements X1-X7). Voyager writes no CSV. A CSV opened in
Excel runs a logged value such as `=HYPERLINK(...)` as a formula; in Voyager's workbooks every value is text.

### Do this after updating

Nothing is required. Older investigations keep their CSV files, and the investigation page still links them until
the next run writes the workbooks. One exception: an export you started with `splunk_export.py run -f csv` before
updating, and that has not finished, cannot go on (Voyager no longer writes CSV). The exporter says so; start it
again in a new folder. Its finished parts stay readable.

### Changed

- **Workbooks**: authentication events (`entities/auth_events.xlsx`) and the pivot graph's entity list
  (`<graph>_entities.xlsx`) are Excel workbooks. The investigation page links them as "All entities (Excel)" and
  "Auth events (Excel)". Every value is text, never a formula. Nothing is cut to fit Excel: a value longer than a
  cell holds (32,767 characters) continues whole in a "Long values" sheet, and more rows than a sheet holds
  continue on the next sheet with the header. Control characters are kept, in Excel's own escaped form.
- **Query results**: "Export CSV" is gone. "Export Excel" downloads a workbook written by the same writer (the
  query page has the button too). JSON export and copy are unchanged.
- **Attack map SQL console**: "Excel" downloads every row of the statement, not only the 1,000 shown.
- **Exporter**: `splunk_export.py` writes JSONL only (`-f jsonl`, the default); `-f csv` is refused. The pivot
  graph's first stage pulls JSONL too. A first stage an older version finished in CSV is still read.
- **Speed**: on a 200,000-event test dump, the authentication analysis with its workbook takes 21.9 s and 519 MB
  at most (Release 3.1: 22.3 s, 519 MB with the CSV).

## Release 3.1 (2026-12-09): no count caps in reports

Maturation stage 4.1 complete (`docs/MATURATION.md`, requirements N1-N6). A report no longer leaves out a
finding or its evidence because a count was reached. Long lists are paged or folded, and every item stays one
click away.

### Do this after updating

Nothing is required. Stored investigations, jobs, settings and databases keep their format. Attack maps you
exported before this release keep working: each copy carries its own page. A map exported from now on stores its
data in a new form, which only the new page reads.

### Changed

- **Authentication report**: every event of an account is counted in a group of events that say the same thing
  (result, code, source, client user, program, path, authentication method), each group with its first and last
  time and one whole raw event. Every client user, path, target and client host is listed, and targets are no
  longer cut at 200 characters. Long event lists are shown 200 at a time ("Next 200"). The first column sorts
  again, the filter waits until you stop typing, and the Sources table shows "+N" when a source has more client
  hosts than fit in its row. Click the row to see them all. Large dumps stay within Release 3's memory: 520 MB
  instead of 890 MB on a 200,000-event test dump.
- **Credentials**: every credential and every source of each is in the report and in `findings.json`. "+N more"
  opens the rest of a row's sources and leaves secrets you decoded open.
- **Attack map**: the details of a selection list every injection point, resource and source address. Long
  tables fold, payloads come 300 at a time, and "+N" on a payload loads its other addresses, including those of
  its other source sets. A database's details list every account, source and authentication event (300 at a
  time), with target, privilege, authentication method, client user and path.
- **Exported attack map**: holds the details of every address and site with every payload. Export is faster and
  lighter (on a 2,000-address test map 10 s and 69 MB, against 19 s and 84 MB): one pass per node, and the data is
  written in parts the page decodes one at a time, so a very large map no longer hits the browser's string limit.
- **Network map**: a node's payloads are paged ("Next 300") instead of cut at 300. Values and sample events are
  kept whole (shown folded). **Pivot graph**: the sample-events header says how many connections the samples come
  from and how many events there are in all.
- **Console and confirmations**: `bf_check` prints every row by default and every account, wrapped onto indented
  lines. The workbench's remove and reset confirmations list every value they concern. The first line gives the
  count, and the dialog scrolls when the list is long.
## Release 3 (2026-12-08): source reporting

Maturation stage 4 complete (`docs/MATURATION.md`, requirements Q1-Q7 and U1).
**Nothing is sent until you turn posting on** in Settings.

### Do this after updating

Nothing is required. No stored data is migrated: investigations, jobs, settings and `data/sources/sources.db`
keep their format, and new settings take their defaults. To post source reports, in **Settings, Source
reporting**:
1. Set the repository (`owner/name`, the private shapes repository) and paste the GitHub token (Issues read and
   write on that repository only). It is stored encrypted for your Windows user and never shown again.
2. If GitHub is reached through a proxy: its address (`http://host:port`), its user and, pasted, its password
   (the proxy's own account, Basic authentication).
3. **Test connection**, then turn **Post reports** on.

### New

- **Splunk profiler** (Sources page, and on its own once a week while you are signed in to Splunk): lists the
  sourcetypes of the last 24 hours and samples 1,000 events of each one not profiled in the last 7 days (a
  setting), unparsed ones first. One search at a time, within the search-disk margin of Settings; each
  search's results are deleted as soon as they are read.
- **Posting**: when on, the profiler and "Analyse log structure" post their pending reports when they finish,
  and **Post pending now** on the Sources page does it at once. One issue per source, found again by a hidden
  marker; a changed shape becomes a comment, an unchanged one sends nothing. Long reports are split across
  comments, never cut. GitHub's rate limits are respected (a pause between new issues; waits up to 15
  minutes when asked, longer leaves the rest for the next run). A failed post leaves the report pending, with
  the reason, and never fails the job. An issue deleted on GitHub is made again. The token and the proxy
  password never appear in addresses, logs or job details.
- **Coverage page**: how many of the events the transforms read a real parser understood, per run and over
  the last 20 runs (weighted by events), against the target of Settings (70% by default), and the sourcetypes
  with the most unparsed events. The shared graph waits for that target.
- Settings, Source reporting: repository, token, proxy, posting switch, coverage target, re-profile days and
  extra generic key words for the anonymiser.

## Release 2.1 (2026-12-08): log structure of an investigation

First part of maturation stage 4, source reporting (`docs/MATURATION.md`, requirements Q2, Q3, Q7 and U1).
**Nothing is sent anywhere**: posting to GitHub comes in Release 3 and will be off until you turn it on.

### Do this after updating

Nothing. No stored data is migrated or changed. The new `data/sources/sources.db` is made on first use.

### New: "Analyse log structure"

- On an investigation, under the entity mapper: **Analyse log structure** profiles the raw logs the
  investigation already holds (its entity-mapper searches), one report per sourcetype. No Splunk search runs,
  so it costs no search quota. The investigation's files are only read.
- A report says what the logs look like, not what they say: formats (JSON, key=value, CSV, syslog, XML, text),
  key names, each value as a shape token (`<ipv4>`, `<int:5>`, `<ts:iso8601>`, `<word>`, `<text:9-32>`...),
  lengths, line counts and timestamp kinds.
- Default-deny anonymiser: a key name appears only when every part of it is a generic field-name word and it
  is not itself a value of the logs; other keys appear as `<key#N>`. Sources are named by pseudonyms
  (`st-...`). Each finished report is checked against every value and real name in the logs and is blocked
  on any match.
- The new **Sources** page lists the reports (view, discard) and, on this computer only, which pseudonym is
  which sourcetype.
- Network analysis jobs keep only aggregated request rows, not raw events, so they are skipped (the job log
  says so).
- Memory stays bounded on large cases: one running profile per sourcetype; the values for the leak check go
  to a temporary on-disk table under `data/sources` (deleted when the job ends). 200,000 events peak under
  64 MB in the tests. A sourcetype whose JSON keys are themselves data (one key per address or user) keeps its
  first 500 keys; the report counts the rest without naming them.
- Windows event logs: key words that happen to equal a value (`System`, `Security`) no longer block a report.

## Release 2 (2026-12-08): Splunktego canvas

Maturation stage 3 (`docs/MATURATION.md`, requirements G1-G8 and U1; design in `docs/SPLUNKTEGO_DESIGN.md`).

### Do this after updating

Nothing. No stored data is migrated or changed: investigations, jobs, settings and the app database keep their
Release 1 formats. Jobs running during the update finish on the code they started with.

### New: the Graph page

- Each investigation has a **Graph** page (link on the investigation page): a Maltego-like canvas of what the
  logs proved, stored per investigation in `graph.db` (entities, relations and where each was seen).
- Type a value (IP, host, account, domain, URL, e-mail, hash...) and run a transform, or right-click an entity
  on the canvas. Built in: "Search everywhere" (`index=* "value"`), "Everything logged by this host" and the
  machine "Two hops". More can be added as JSON files in a folder named by `transforms_dir` in
  `data/settings.json`.
- Searches run **newest window first**: the latest facts appear within seconds and older ones keep arriving.
  Each window's raw events are read once, turned into facts and deleted; the graph keeps what they proved and
  where (index, sourcetype, window, count, first/last seen, one redacted excerpt, an "Open in Splunk" link
  with the exact search and window).
- Splunk search-disk quota: transform jobs hold new searches while their live jobs use more than 1,500 MB
  (`splunk_quota_mb` in `data/settings.json`, 0 turns it off), one new search at a time, so the 2 GB account
  quota isn't exceeded.
- More than 50 values of one kind that link only to the same entity, or to the same few entities (a machine's
  group of seeds, a two-hop's second step), arrive as one expandable, paged cluster; nothing is truncated.
- A relation's count is the most events any one search found for it, so running a transform again, or over a
  wider time range, doesn't double it; first and last seen span every search.
- **Export** (full JSON with provenance) and **Export sanitised** (values replaced by `KIND_N`, no excerpts,
  sources, runs or case name).

### Release 1 investigations

- Entity-mapper investigations open on the Graph page. **Import entity-mapper searches** reads their saved raw
  pulls into the graph once. This is optional, and it changes or deletes none of the case's files: they stay
  until you delete them. The entity mapper itself works as before.

### Memory

Reference transform (mock Splunk, 200,000 events, 71 s): the server peaks at 57 MiB and idles at 78 MiB;
the transform job peaks at 215 MiB (272 MiB together). Details in "Stage 3 evidence", `docs/MATURATION.md`.

## Release 1 (2026-12-08): reliability and security

Maturation stages 1 and 2 (`docs/MATURATION.md`, requirements R1-R9 and S1-S5).

### Do this after updating

- **Reinstall the userscript (v0.5)** from the Voyager settings page. The old one has no access token, so
  Voyager refuses the cookies it sends (403, "Reinstall the userscript").
- **Jobs running during the update** keep the old lock files. Let them finish, or restart them, after updating.
- If you run Voyager on a non-loopback address (`VOYAGER_HOST`), open the `/?token=...` link printed at start
  once per browser (Voyager then drops `?token=` from the address); the token is in `data/access_token`.

### Security

- Every API and userscript request needs the per-install access token (`data/access_token`). Voyager's own
  pages get it as an HttpOnly, SameSite=Strict cookie; the userscript sends it in `X-Voyager-Token`. Switching
  the active account is a POST, so a link on another site can't do it. The token stops other web pages, not
  other programs or users on the same computer.
- Received cookies are filed under the Splunk instance of the checked request Origin, not a domain named in the
  request.
- Session cookies are encrypted at rest with DPAPI on Windows (database and `data/cookies/<host>_latest.json`).
  Existing cookies are encrypted on the first start; old dated plaintext cookie files are deleted (the log says
  how many). Copying `data/` to another Windows account or computer means logging in to Splunk again. Elsewhere
  the files are owner-only (mode 600), not encrypted.
- Updates install dependencies only from `requirements.lock`, every file pinned by sha256 (`pip
  --require-hashes`). After changing `requirements.txt`, regenerate it with `tools/lock_requirements.py`.
  Optional: `"update_require_signed": true` in `data/settings.json` applies only updates whose newest commit
  has a signature `git verify-commit` accepts.
- Log and payload values can't break out of the report pages' script blocks; values mapped or pivoted on can't
  be read as command-line options or end an SPL term early; the pivot graph's "copy command" quotes values for
  PowerShell; job ids in URLs name exactly one job folder; XLSX exports keep values as text.

### Reliability

- App database in WAL mode with a busy timeout; write failures are reported instead of lost; row-capped results
  are flagged partial. One session's error no longer stops the others from being restored at start.
- Session cookies are replaced atomically.
- Exporter: expired Splunk jobs don't use up retry attempts and endless expiries end; leftover Splunk jobs are
  cancelled, and their marker is kept until Splunk accepts the cancel.
- Job state: one writer at a time with operating-system locks (freed if the holder dies), atomic writes only,
  Stop cleans up, the attack store updates a copy.
- Page errors show inline; the notice box stays hidden until there is something to say.

### Fixed

- Relative times such as `-7d@d` in the entity mapper and network searches were read as options and the job
  failed.
