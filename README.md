# SplunkVoyager

Investigation workbench for Splunk. It runs heavy searches without the Splunk web UI, through your own browser
session, and analyses the results on your computer:

- **Network analysis** ([Payload Analyzer](payload_analyzer/README.md)): give the base search for your web or
  WAF logs; Voyager pulls the request groups window by window, newest first, and classifies every decoded
  parameter of each window as it arrives (SQL injection, command execution, file access, SSRF, XSS or benign),
  with an offline HTML report and an attack map that show the windows done so far.
- **Entity mapper**: search any value (an address, a callback host, an account, a URL, a leaked password)
  across all indexes, in every encoding it may appear in. A two-stage search counts where it occurs, pulls the
  raw events of the smaller sources, and builds an animated graph of how its relations appear over time.
- **Heavy-query pulls** underneath both: searches split into time windows, newest first, several running at
  once, each window retried on its own, resumable after a laptop sleep, a reboot or an expired session.
- **Nothing dumped to disk**: each window is analysed in the same process as it streams from Splunk, and only
  what matters is kept in the run's SQLite store (facts, findings with their counts and times, and the whole raw
  events shown as evidence). No export part, merged request file or event dump is written.

Findings from the network analysis (attack sources, callback hosts) go to the entity mapper with one click, and
both run in the background at the same time.

## Requirements

- Python 3.10 or later
- A browser with [Tampermonkey](https://www.tampermonkey.net/) (the BETA build reads HTTP-only cookies)
- Access to Splunk Web with your normal login (single sign-on works; Voyager never sees your password)

## Install and start

```
git clone https://github.com/<you>/<repo>.git
cd <repo>
python -m venv venv
venv\Scripts\activate            # Linux/macOS: source venv/bin/activate
python -m pip install -r requirements.txt
python run.py
```

Behind a corporate proxy, add `--proxy http://proxy:port` to the pip command.

`run.py` starts the web app on <http://localhost:8080>, opens it in your browser (`--no-browser` to skip) and
shows a terminal dashboard (`python run.py --help` for options). Then:

1. In **Settings**, add your Splunk instance: its Splunk Web URL (for example `https://splunk.example.com`), the
   locale shown in your Splunk URLs (`en-US`, `en-GB`...) and, optionally, the app your searches should run in.
   Add more instances if you work with several Splunks; one of them is the default.
2. On the same page, install the userscript. It is generated for your instances and runs only on them
   (reinstall it after adding one). Settings lists each instance with the userscript's state: connected or not,
   its version, whether it covers the instances you configured, how it reads cookies (reading HTTP-only cookies
   through the userscript manager is BETA) and whether a keep-alive tab is open. The script only has to deliver
   the session: an older version that does is shown as information only. A **Reinstall the userscript** button
   appears only when some instance gets no session (the script was installed before you added it).
3. Open any Splunk page. The session appears in Voyager's header within 30 seconds.
4. Open **Investigations**, create one with a time range (and, with several instances, the Splunk to search),
   and start the analyses. On the **Query** page, the session of your default instance is preselected.

**Updates.** `run.py` checks GitHub when it starts and every 30 minutes, installs new versions with a
fast-forward `git pull` and restarts itself; running jobs are not interrupted. Settings → Updates switches this
to "only tell me" or off. Only a clean clone is updated (local edits to the app's files block it), and a version
that fails to start is rolled back and skipped. `--no-supervisor` runs the server without restarts.
When a new version changes `requirements.lock`, the updater installs its dependencies with
`pip install --require-hashes -r requirements.lock`: only the exact files whose sha256 the lock lists. To accept
only versions whose newest commit carries a signature that `git verify-commit` accepts (a key you trust in your GnuPG
or SSH allowed-signers setup), set `"update_require_signed": true` in `data/settings.json` (off by default); an
unsigned or untrusted version is then not installed, and the log and Settings → Updates say why.

For long runs, open one Splunk tab with `#voyager` at the end of its URL: it becomes the keep-alive tab and
reloads itself when Splunk ends the session, so the pulls continue on their own. While a pull runs, Voyager
also asks Windows not to go to sleep (closing the lid still does). While a job runs and no keep-alive tab of the
investigation's Splunk has posted for 90 seconds, the investigation page shows a warning. Each running job shows what its step is doing now
and how long the step has run (for example "Payload analysis: slices (3/8) · 12m 25s").

## Using the modules

**Network analysis.** Enter only the search part (`index=web sourcetype=access_combined site="shop.example"`).
Voyager appends the aggregation Payload Analyzer reads:

```
| eval req_bytes=coalesce(tonumber('cs_bytes'), tonumber('cs_B'), tonumber('bytes_out')),
       resp_bytes=coalesce(tonumber('sc_bytes'), tonumber('sc_B'), tonumber('bytes_in'))
| stats count min(_time) as et max(_time) as lt values(src) as src values(status) as status values(action) as action
  sum(req_bytes) as req_bytes count(req_bytes) as req_n sum(resp_bytes) as resp_bytes count(resp_bytes) as resp_n
  max(resp_bytes) as resp_max by site uri_path uri_query
```

The sizes are optional: the first size field present is used, and data without any of them gives a run without
sizes. Set other size fields under *request size* / *response size*, or `-` to leave sizes out.

If your fields are named differently, map them under *Field extraction and field names*; if they are not
extracted at all, add `rex`/`eval` lines there. *Show the SPL that will run* displays the exact query.
Times are converted to UTC locally, so the Splunk user time zone doesn't matter.

**Entity mapper.** One value per line. Each value is searched as given and in its URL-encoded, form-encoded
and double-encoded forms. Sources with more events than the pull limit are only counted; *Always pull sources
containing* forces a pull. In the graph, *Search it in Voyager* on any node adds that value to the same
investigation. When two searched values appear in the same event, they get a direct (dashed) link.
The values of one *Map* are searched together: one count search over `index=*` for all of them (each value
counted with `searchmatch()`), then one raw pull per index/sourcetype for the values under the pull limit
there, each event tagged in Splunk with the values it matches (`voyager_seeds`) and stored once (up to 40
values per search; values with different time ranges are searched separately). Values searched alone by an
earlier version keep their folders and resume alone; a value already searched is not searched again.
Raw pulls use the stage-1 hourly counts to plan their windows: hours with hits are merged (empty hours between
them included) until a window holds at least 1,000 events, and a window stops growing at 50,000
(`--min-window-events`, `--max-window-events`), so a value with scattered activity gets a few full searches
instead of one per burst. Pulls started before keep their windows when resumed.
*Mapped so far*: × on a value removes it with its Splunk results (a search folder shared with values that stay
is kept); *Remove all* removes every value, the graph and the auth report. Both ask for confirmation. Removing
a job only removes its log.

**Attack map.** *Open attack map* on a network run opens a ring map served by Voyager from the run's store,
over every payload of the run:
- outer ring: the addresses that sent attack payloads, and the hosts payloads called back to (arrows from the
  site going out);
- middle ring: your sites (and their paths);
- inner ring: what the payloads reached for, from Payload Analyzer's analysis of each payload (database objects
  and types, files, internal hosts and URLs, OS commands), and the database servers of the investigation's
  authentication events when the entity mapper has them (arrows from attacking addresses that authenticated).

Each ring opens its groups as space allows, the most serious first: addresses seen together in the same requests
form a campaign, then networks (/24, /48), then addresses; sites follow the domain tree, then paths; the inner
ring groups by kind; the least active of a level are drawn together as "N more". Double-click a group to open or
close it, *fit* goes back to the automatic layout, *collapse* closes everything, Enter in the search box opens
whatever matches. Nodes sit near the sites they touch, so arrows run inwards. Playback, the live feed, the
timeline, levels (rule-based, computed over every payload), exact figures and payloads on click, the read-only
*SQL* console and *Export* (a copy that opens without Voyager: `attack_map.html` + `attack_map.data.js`) work as
before; passwords in URLs are masked on the map. The inner ring shows what payloads asked for, not that it was
reached. A store built by an earlier version is updated in place (*Update the store* on the map, or
`python attack_store.py update attack.db`).

**Credentials in URLs.** Every request of each window (path and query string, decoded as many times as
needed; in runs made before Release 4, every merged request) is looked through for `scheme://user:password@host`, `Basic <base64>` values, and password,
token or API-key parameters (not anti-CSRF, captcha, nonce or paging ones). It writes the full values to
`credentials.jsonl` in the run's folder and adds a *Credentials in URLs* section to the HTML report: kind, site
and path, parameter, user, secret, requests, status codes, sources (flagged when they are also attack sources),
first and last seen, and the request as evidence. Secrets are masked and stored encoded in the page; a click
decodes one value, another masks it again. The same secrets elsewhere in the report (Payload Analyzer's
payload tables, graph, focus results) are masked the same way; values shorter than 4 characters are only
masked in the credentials section. `findings.json` and the investigation page hold only masked values.

**Findings lists and the blocklist.** Each network run lists its attack sources and the callbacks / hosts found
inside payloads, ranked; the top 50 are shown, *Show all* lists every value. Values that are not indicators
(XML namespaces such as `www.w3.org` quoted in payloads, placeholders like `http://a`) are hidden by a global
blocklist, edited under *Settings* or with *Hide* on a row: domains with their subdomains, wildcards, addresses
and networks, exact values or regular expressions, plus a switch for single-label names. Nothing is deleted:
each list shows how many values are hidden and, on demand, which entry hides each one.

**Analyzers.** The entity mapper's pulls hand every raw event to the installed analyzers (built-in: the
authentication analysis; in-house ones: Python files in the folder set under *Settings > Analyzers*); each keeps
the events it selects and runs from its button on the investigation page. Parsers work on `_raw`: Splunk's
extracted fields reach them only for the sourcetypes listed under *Settings > Analyzers* (exact names), since only
the main sources' field extractions are trustworthy. Transform windows count the events an analyzer's parser
understood, which is what the Coverage page reports as parsed. [docs/analyzers.md](docs/analyzers.md) says how to write one. Settings `analyzer_path` and `field_sourcetypes`
in `data/settings.json`.

**After updating Payload Analyzer**, *Re-analyse* on a network run rebuilds the analysis, attack store, report
and findings from what the run kept (`stream.db`: every request group with a parameter worth analysing, with its
counts, times and sources); Splunk isn't queried. Requests that were not kept are not stored anywhere: to look at
them with the new analyzer, use *Search again* on the run (a new run with the same search, range and windows; the old one stays). A run made before Release 4 is re-analysed from its export as
before.

**Destructive actions ask twice.** Deleting an investigation or a network run, removing a job, stopping a job,
re-analysing a run, replacing the range of values already mapped, removing a Splunk instance, and the older
session / query pages' invalidate, re-run and delete. The server refuses the first request and answers with
what would be lost (sizes, files, running searches); the page shows it and sends the request again only after
you confirm. Deleting an investigation needs its name typed, deleting a network run the word `delete`.
`run.py --wipe` lists what it removes and asks you to type `wipe` (`--yes` for scripts).

**Jobs.** Each run is a job with steps and a log. Jobs keep running when you close the browser or restart
Voyager. *Stop* also cancels its Splunk searches; *Resume* continues an interrupted or stopped job where it
stopped, without repeating finished windows.

## Command line

**Authentication analysis.** *Auth analysis* (entity mapper) reads the authentication events the entity
mapper's pulls kept (each window's are parsed as it arrives into `entities/mapper.db`, raw text whole) and reports failed, locked and successful logons: per account and target (invalid credentials, lockouts,
first and last failure, first lockout, success after failure / after the lockout, sources, client OS users,
database links, each event with its raw evidence), per source (accounts tried, accounts with failures, most
failures on one account, peak in 10 minutes), an hourly timeline, listener connections, outbound connection
failures and alert-log logons. Parsed: `oracle:audit:db` LOGON rows, `oracle:audit:text` CONNECT records
(length-prefixed fields, so SQL text is never mistaken for a status), `oracle:listener:xml`, `oracle:alert:xml`,
Windows Security 4624/4625/4648/4740/4771/4776, Linux sshd / pam / faillock. An event exported under several
mapped values counts once. Output: `entities/auth_report.html` and `entities/auth_events.xlsx` (an Excel
workbook; the attack map reads the events from `mapper.db`). A pull made by an earlier version (part files) is
read into the same table once, and its files are left as they are. By hand:
`python auth_analysis.py data\investigations\<case>`. `python bf_check.py data\investigations\<case> [system ...]` is the quick version in the terminal: failed logons
and connections by direction (source -> destination, failures, lockouts, successes, accounts, first/last), and
for each system named, the failures it sent and those it received. `python auth_samples.py <case>` shows a few raw events
per sourcetype and kind (the pulls keep up to 10 of each shape) to look at the formats.

**Network runs, window by window.** A network run is one step, *Splunk stream and analysis*
(`network_feed.py stream`): the windows are requested newest first, each window's request groups are merged into
`stream.db` and the groups new to the run go through Payload Analyzer in that window. The window and what it kept
are committed together, so a run stopped or killed mid-window resumes at that window and counts nothing twice.
While later windows download, the analysis, attack store, report and findings are rebuilt every 30 seconds or
so; the job's progress says how much of the range is covered. `python network_feed.py refresh RUN_DIR` rebuilds
them by hand. What a run keeps: every request group with a parameter worth analysing, per-site request counts,
response sizes per target, credentials found in URLs, and the other requests' count per hour and source address
(the report's "related crawling" of attacking sources; the counts of sources that never attacked are dropped when
the whole range is done). Everything else of a window is dropped once it commits.

**Memory during the analysis (runs made before Release 4).** Before Payload Analyzer starts, Voyager plans its memory: a budget of 25% of
the machine's RAM (`VOYAGER_ANALYSIS_MEMORY_GB` to change it). With every parameter it needs about 60 times the
size of `requests.jsonl`, with matched parameters only about 15 times. Full mode runs only when the whole file
fits the budget; otherwise matched parameters only, in as many slices by site and path as the budget needs,
analysed one after the other and merged (a unit or a series never spans two slices, so the result is the same
as one run; line numbers point at the whole file). A stage whose memory passes twice the budget (at most 60% of
RAM) is stopped, since Windows pages to disk rather than raising an out-of-memory error.
Slices run in parallel as far as memory allows: a slice starts only if the running ones stay within twice the
budget and the machine has the memory free (estimated at first, then from the peaks measured on finished
slices), up to `VOYAGER_ANALYSIS_WORKERS` (default half the cores, at most 6); if free memory falls under 10%,
the slice started last is stopped and queued again. Each finished slice is compressed at once (about a tenth of the size), and a stopped or interrupted run
continues with the slices already analysed. The merge reads the slices element by element and keeps attack
units whole; units of other categories are counted by category (`meta.compacted`) rather than kept, except
what the report's "related crawling" uses (requests from attacking addresses per hour, and the count of the
rest), so the merged analysis is about the size of the attack findings. The report's "unrelated actions" is
then set to the counted figure: the report shows what it would from the full analysis.
Payload Analyzer's `.determined` copy of the analysis is not merged (nothing in Voyager reads it).

**Attack store.** After the analysis, `attack.db` (SQLite) holds every payload and every request group of the
run: category, phase and technique lane as the report computes them, target, parameter, decoded and raw value,
first/last seen, requests, source addresses (each distinct set stored once), statuses, request/response bytes and
the response against the median of its site + path, plus Payload Analyzer's analysis of each payload. Views
`payloads`, `events` and `event_ips` join them for queries; `python attack_store.py query attack.db "SELECT ..."`
runs one read-only. `python attack_store.py build analysis.json.gz` builds it for an earlier run.

**Report view.** The HTML report and the attack map load their input whole, so they are built from
`analysis.view.json`. Up to 20,000 attack payloads (`VOYAGER_REPORT_UNITS`) the view is the whole analysis.
Above that it keeps, for each site + path + parameter + category, payloads spread evenly over the group plus its
longest one; payloads past probing (enumeration, extraction, exploitation, as the report classifies them) get up
to 60% of the budget first. With more groups than the budget, one group in N keeps one payload (chosen by a hash
of the group). Payload and request counts per category, source addresses, sites, endpoints, parameters and the
time range are counted over the whole analysis; the findings step writes them into the report, with a note
saying how many payloads the tables, timeline, campaigns and graph describe. The full analysis is then
compressed to `analysis.json.gz`, and the findings (sources, callbacks, targets, credentials) read all of it.
A run resumed after an update gets the current analysis steps. `python network_feed.py stats analysis.json`
shows what an analysis is made of (by category, site, parameter, source address and /24 network).

**Large exports (runs made before Release 4, and `splunk_export.py` by hand).** The merge of the time windows keeps its memory bounded however big the export is: above
300,000 rows it spreads the rows over compressed buckets beside the output (about 40 bytes per row) and
aggregates one bucket at a time, in up to 4 processes, logging progress and the time left. The merged
requests are written compressed (`requests.jsonl.gz`, with `requests.jsonl.gz.info.json` holding the sha256 and
size of the uncompressed text); every step reads them as they are. A run merged before keeps `requests.jsonl`
until its *Report view* step compresses it (or `python network_feed.py compress requests.jsonl`).
`VOYAGER_MERGE_BUCKET_ROWS` changes the bucket size (memory per process grows with it).

Everything the GUI does is available from the command line too:

```
python network_feed.py query "index=web" --site host --src clientip        # print the network-analysis SPL
python network_feed.py stream runs\x --query "@query.spl" --earliest 2026-11-01 --latest 2026-11-20 --chunk 1d
python network_feed.py refresh runs\x                                       # rebuild its results from stream.db
```

The batch path is still there for exports made by hand (`splunk_export.py` writes part files when it runs on its
own; nothing in Voyager calls it that way any more):

```
python splunk_export.py run "@query.spl" --earliest 2026-11-01 --latest 2026-11-20 --chunk 1d --out-dir exports\x
python network_feed.py merge exports\x -o requests.jsonl
python -I payload_analyzer\payload_analyzer.py pipeline requests.jsonl -o analysis.json
python network_feed.py view analysis.json                                   # analysis.view.json, then .gz
python -I payload_analyzer\report_builder.py analysis.view.json -o report.html
python network_feed.py iocs analysis.json -o findings.json                  # all payloads; totals into the report
python pivot_graph.py seed cases\acct "admin@example.com" --earliest 2026-10-01 --latest 2026-11-01
python pivot_graph.py seeds cases\acct "admin@example.com" 198.51.100.23 --earliest 2026-10-01 --latest 2026-11-01
python pivot_graph.py status cases\acct                                     # range searched and range found
python pivot_graph.py build cases\acct cases\other -o combined.html          # several cases in one graph
```

`splunk_export.py run` on its own writes one part file per time window, and compresses it into its own zip as soon as that window
is downloaded (`part-0001.jsonl` -> `part-0001.jsonl.zip`), so loose files never pile up during a long run
(`--no-pack` keeps them loose). A resumed run first compresses the windows it finished before, and Voyager
compresses the finished windows of every run under its investigations every two minutes, including runs still
going with an older exporter. All the tools read loose parts, per-window zips and the single `export.zip` of
earlier versions. By hand: `python exportfiles.py pack cases data\investigations` (finished windows only).
Investigations made before Release 4 keep their part files and merged requests: they are read where they are,
removed with their run or value, and never rewritten.

A value already in a case keeps the time range of its first search; `seed ... --reset-range` searches it again
with the new range. Each script has `--help`. The command-line tools use the default instance from the same settings
(`data/settings.json`), or `--base`/`--locale`/`--app`; the environment variables `SPLUNK_BASE`, `SPLUNK_LOCALE`,
`SPLUNK_APP` and `SPLUNK_COOKIE` override the default instance.

### Environment variables

Voyager reads these and no others (`voyager_settings.ENV`). None is needed; settings made on the
Settings page are the usual way.

| Variable | Default | What it does |
| --- | --- | --- |
| `SPLUNK_BASE` |  | Splunk web address; overrides the default instance's |
| `SPLUNK_LOCALE` |  | Splunk web locale (en-US); overrides the default instance's |
| `SPLUNK_APP` |  | Splunk app the searches run in; overrides the default instance's |
| `SPLUNK_COOKIE` |  | a Cookie header for splunk_export.py, used before any other session source |
| `VOYAGER_URL` |  | the address the exporters reach Voyager at; overrides the voyager_url setting |
| `VOYAGER_HOST` | 127.0.0.1 | the address run.py listens on |
| `VOYAGER_PORT` | 8080 | the port run.py listens on |
| `VOYAGER_DEBUG` |  | 1 runs the web app in Flask debug mode |
| `SECRET_KEY` |  | the web app's session key; a random one per start when unset |
| `VOYAGER_SETTINGS` |  | the settings file (default `data/settings.json`); the tests point it at a temporary one |
| `VOYAGER_CHILD` |  | set to 1 by run.py's supervisor for the server process it restarts after updates |
| `SPLUNKVOYAGER_DEBUG` | false | true logs every Splunk request and answer (run.py --debug sets it) |
| `SPLUNKVOYAGER_STANDALONE` | false | true runs the terminal monitor without the web app |
| `VOYAGER_MERGE_BUCKET_ROWS` | 300000 | export rows per on-disk bucket when merging an older network export |
| `VOYAGER_ANALYSIS_MEMORY_GB` |  | memory budget of a network analysis (default a quarter of the RAM) |
| `VOYAGER_ANALYSIS_WORKERS` |  | parallel analysis workers (default half the cores, at most 6) |
| `VOYAGER_REPORT_UNITS` |  | work units per HTML report slice of a network analysis |
| `VOYAGER_STAGE_FILE` |  | set by the job runner for each step: the file the step writes its current stage to |
| `VOYAGER_PDF_BROWSER` |  | the browser the PDF report is printed with (default: Edge, Chrome or Brave found) |
| `PROGRAMFILES` | `C:\Program Files` | Windows: where the PDF printer looks for a browser |
| `PROGRAMFILES(X86)` | `C:\Program Files (x86)` | Windows: where the PDF printer looks for a browser |
| `LOCALAPPDATA` |  | Windows: where the PDF printer looks for a per-user browser |

## Where things are

| Path | Contents |
| --- | --- |
| `run.py`, `app/`, `monitors/` | web app and terminal dashboard (`app/static/js/main.js` puts the shared page helpers in `window.Voyager`) |
| `voyager/` | the library: everything below lives here, run as `python -m voyager.<module>` |
| `voyager/jobrun.py` | runs one job's steps, detached from the web app |
| `voyager/updater.py` | update check, fast-forward and rollback used by `run.py` |
| `voyager/voyager_settings.py` | settings file and the environment variables (the only place that reads them) |
| `voyager/common.py` | shared helpers: timestamps, SPL quoting, atomic JSON writes, stored-format versions |
| `voyager/vendored.py` | the one place that puts `payload_analyzer/` on the import path |
| `requirements.lock`, `tools/lock_requirements.py` | hash-pinned dependencies the updater installs, and its generator |
| `pyproject.toml` | project metadata; dependencies come from `requirements.txt` |
| `voyager/cookie_crypt.py` | session cookies at rest: DPAPI on Windows, owner-only files elsewhere |
| `voyager/splunk_export.py` | resumable, windowed Splunk pulls: each window to an in-process sink (or part files on its own) |
| `voyager/network/` | network runs: `query` (SPL builder), `merge` (older batch merge), `report` (findings), `runner` (the window-by-window `stream` and `refresh`); `voyager/network_feed.py` is the command line |
| `voyager/network_map.py` | attack map of a network run |
| `voyager/analyzers/` | analyzer plugins: the registry, the `Analyzer` base class, the facts shape and `run` (`python -m voyager.analyzers.run <name> <investigation>`, what the entity mapper's analyzer buttons start) |
| `voyager/analyzers/auth/` | the `auth` plugin: `parsers/` (Oracle, Windows, Linux), `report` (authentication analysis), `bf` (who sent failed logons to whom), `samples` (sample raw events per sourcetype and kind), `store` (its tables in `mapper.db`), `cli`; `voyager/auth_analysis.py`, `bf_check.py` and `auth_samples.py` are their Release 4 names |
| `voyager/credentials.py` | credentials in request URLs: scan, credentials.jsonl, report section |
| `voyager/blocklist.py` | global blocklist for the findings lists |
| `voyager/exportfiles.py` | export folders of hand-made and older runs: part files, per-window zips or `export.zip`; `pack` command |
| `voyager/htmlsafe.py` | JSON for the `<script>` blocks of the generated reports (log values stay data) |
| `voyager/attack_store.py` | network run store (SQLite): every payload and request group |
| `voyager/pivot_graph.py` | entity mapper |
| `templates/reports/` | HTML templates of the generated reports (attack map, network map, auth report, entity mapper) |
| `*.py` in the root (except `run.py`) | small shims so older commands and job files (`python network_feed.py ...`) keep working |
| `payload_analyzer/` | Payload Analyzer, unchanged copy (commit in `UPSTREAM_COMMIT`), standard library only |
| `data/` | your local state: session cookies, settings, investigations. Never commit it |

## Security notes

- Voyager holds a working Splunk session. It listens on this computer only (`VOYAGER_HOST` changes that;
  don't expose it). It refuses state-changing requests from other web pages, and accepts cookies only from the
  Splunk URL in Settings.
- Every API request carries a per-install access token, made on first start and kept in `data/access_token`.
  Pages get it as a cookie and the userscript has it built in; if the token changes (after a wipe), reinstall the
  userscript. With a non-loopback `VOYAGER_HOST`, pages need it too: open `http://<host>:<port>/?token=<token>`
  once per browser (the start-up log prints that link; Voyager then drops `?token=` from the address).
  The token stops other web pages, not other programs or users on this computer: on loopback anything local
  can open a page and get it, as it can read `data/`.
- Session cookies are encrypted at rest on Windows with DPAPI (`cookie_crypt.py`): the database and
  `data/cookies/<host>_latest.json` can only be read by your Windows account, on this computer. Elsewhere they
  are stored in plaintext in files only your user can read (mode 600): anyone with your account or root can use
  them. Cookies stored by an earlier version are encrypted on the next start, and its dated cookie copies in
  `data/cookies/` are deleted (the log says how many).
- Updates install dependencies only from `requirements.lock` (every package, transitively, pinned with the
  sha256 of each of its files on PyPI). After changing `requirements.txt`, install it in the venv and regenerate
  the lock with `venv\Scripts\python tools\lock_requirements.py` (it reads the installed versions and PyPI's
  JSON API, and installs nothing); commit both files. `update_require_signed` is described under Updates.
- Investigation folders contain raw log data and decoded payloads. Keep them where your organisation's data rules
  allow; `pivot_graph.py build --sanitize` and `payload_analyzer.py sanitize` produce shareable versions.
- Reports describe what the logs contain; they don't establish that an attack succeeded.

## Tests

```
python -m unittest discover -s tests                          # Voyager, including both modules end to end
python -I -m unittest discover -s payload_analyzer/tests      # Payload Analyzer
```

The end-to-end tests run against `tests/mock_splunk.py`, a small fake Splunk with made-up data. Tests are one file
per module; none of them reads or writes your `data/` folder.

For development, `python -m pip install -e .[dev]` adds ruff, and `tests/test_lint.py` then checks for unused
imports, redefinitions and misplaced imports (`python -m ruff check .`). Without ruff that test is skipped and
says why; the app never needs it. How the parts fit together is in `docs/DESIGN_NOTES.md`.

## Licence

MIT No Attribution ([LICENSE](LICENSE)).
