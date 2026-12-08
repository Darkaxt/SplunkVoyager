# Release notes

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
