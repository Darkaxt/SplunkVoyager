# SplunkVoyager (Splunktego)

A Maltego-like investigation client for Splunk. Start with the accounts, hosts, addresses or other values you want to understand. Voyager searches with your existing browser session, streams results into local analysis, and brings the evidence together in one incident report and one workbook.

The report starts with **What happened**: the most likely sequence the evidence supports, followed by the timeline and the details behind it. The workspace links an entity canvas, the live report and the timeline so you can go from the overall story to individual log events. It distinguishes evidence of compromise from exposure and leaves initial access unestablished when the logs don't show it.

## Install and connect

You need Git, Python 3.11 or later, and a browser with a userscript manager. After cloning this repository, run these commands from the checkout:

```text
python -m venv venv
```

Activate it with `venv\Scripts\Activate.ps1` in PowerShell, `venv\Scripts\activate.bat` in Command Prompt, or `source venv/bin/activate` in a POSIX shell. Then run:

```text
python -m pip install -r requirements.txt
python run.py
```

The launcher opens <http://localhost:8080> by default. Use `python run.py --help` for launcher options.

1. In **Settings**, add your Splunk Web URL (for example `https://splunk.example.com`), locale and optional search app. You can configure multiple instances.
2. Install the userscript generated in Settings. It runs on the configured Splunk sites; reinstall it if it doesn't cover a newly added instance. If your session uses HTTP-only cookies, the userscript manager must support reading them.
3. Sign in to Splunk Web normally. The userscript hands the active session to Voyager without asking for your login password. Check the connection in Settings. For long pulls, leave the dedicated keep-alive tab open. Voyager can open it when you start a search, or you can use **Open keep-alive tab** in Settings.

## Investigate

1. Under **Investigations**, create a case with a time range and Splunk instance. Add **Key entities** to start the search. You can also start a **Network analysis** run with a base search for web requests.
2. The entity mapper counts matches by source first, then pulls events from eligible sources. Pulls run in time windows and can resume without repeating completed windows. Voyager processes results as they arrive and keeps selected facts and evidence in local SQLite stores rather than writing a full raw export. Check coverage when a source was counted but not pulled or its events were not understood.
3. Open **Workspace** to follow the evidence from the report to the timeline and canvas, or download the **Workbook** for the rows behind the report. The workspace also offers HTML and PDF exports.
4. Local reports regenerate from stored results when the report format changes. **Rebuild investigation…** is different: after confirmation, it permanently discards local results and replays saved searches. Only data still available in Splunk can come back.

## Analysis and source coverage

| Analysis | What it contributes |
| --- | --- |
| Incident and anomaly analysis | Activity changes, detections and linked episodes, with supporting evidence and coverage gaps. |
| Authentication and identity | Logons, failures and lockouts, plus identity and privilege changes. |
| DNS | Query and answer evidence with client and resolver context. |
| Secrets | Credential disclosures and secret-access activity. |
| Linux | Authentication, privilege and process activity from system and audit logs. |
| Network analysis | Request payload findings and their supporting request evidence. |

Source-family parsers read raw log text into common fields. Shipped families cover HTTP, directory, Windows, mail, network, Unix and application logs. An unrecognised format is a coverage gap, not evidence that nothing happened.

## Privacy and updates

- **Never share or commit `data/`.** It holds local settings, browser session cookies, access tokens and investigations. Keep the app on loopback; a working session is sensitive even without the login password.
- Clear credential values belong in the local **Credentials found** table, not in the report narrative or in published material. Treat local reports, workbooks and exports as sensitive. When publishing is enabled, investigation digests and source-shape reports are sanitised before posting.
- Only qualifying leaked passwords are searched automatically as new key entities. Tokens, hosts, addresses and other values do not auto-expand; add them yourself when the evidence warrants a pivot.
- By default a clean checkout updates from `main` and restarts when safe. In **Settings → Updates**, choose automatic updates, notification only or off.

## Development and docs

Run the test file covering your change, using the test harness rather than your own investigation data. Install the lint extras for Ruff:

```text
python -m pip install -e ".[dev]"
python -m unittest discover -s tests -p test_incident_report.py
python -m ruff check .
```

Substitute the file that covers your change. See [analyzer development](docs/analyzers.md), [module notes](docs/modules/), [component notes](docs/components/), [architecture](docs/DESIGN_NOTES.md) and [release notes](docs/RELEASE_NOTES.md). Design notes may also cover planned work.

[Licence](LICENSE)
