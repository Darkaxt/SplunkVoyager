# GitHub Publishing (`voyager/sources/github.py`)

Investigation digests and source shapes are published to the configured private GitHub repository in the background
after profiling/structure jobs (`post_after_job` -> `post_pending`), gated by the existing `posting_enabled` setting
and the stored `github_token` (sent only in the `Authorization` header).

## Investigation report files

`publish_investigation(gh, ps, body, log=None)` publishes each investigation under its pseudonym folder
`investigations/<pseudonym>/` using the GitHub Contents API (`PUT /repos/{owner}/{repo}/contents/{path}`, base64
content):

- `incident_report.html` — rendered by `digest.report_html(md)` from `digest.report_markdown(body, ps)`.
- `incident_report.md` — the `### Incident report` section extracted from the already-sanitised digest `body`.
- `digest.md` — the sanitised digest `body` itself.

All uploaded files derive strictly from the sanitised digest text (processed through `digest._Masker` and
`digest.withhold`), never from the local unmasked HTML report or its clear-text credentials table.

### In-place updates, skip-unchanged, and splitting

- `GitHub.put_file()` fetches the current remote `sha` (`GET /contents/{path}`), compares it against the content's
  Git blob SHA-1 (and raw SHA-1), and skips the `PUT` when the content hash is unchanged (returning `""`).
- Files larger than `FILE_MAX_BYTES` (700,000 UTF-8 bytes) are split at line boundaries by `split_file_parts()` into
  numbered parts (`<stem>.part1.<ext>`, `<stem>.part2.<ext>`, ...) with no content dropped.
- Change detection is tracked per issue by a stable SHA-256 generation hash of the run's complete sanitised file
  manifest (`inv_pub:<pseudonym>` in `sources.db` meta) rather than by `PUT` counts. If an issue `PATCH` or comment
  fails transiently after files are uploaded, the retry still reconciles the issue body and posts its single update
  note exactly once, with links pinned to the uploaded commit SHA.
- When individual part links would exceed the issue/comment budget, a `manifest.md` listing every part is uploaded
  and the issue body and update note link the manifest and folder instead of enumerating every part.
- On subsequent runs: at most one comment is posted when the generation or delivery mode changed; no comment or
  `PATCH` is sent when the generation and mode are unchanged. Old comments are never edited or deleted.

### Fallback

If any file upload fails (`PostError` — permission, size, network, or server error), `publish_investigation()` logs
the failure category and falls back to publishing a concise sanitised summary in the issue body. The run is recorded
as a `summary` (not complete delivery) and the outbox entry stays `pending` so full files are retried on a later run,
while duplicate fallback comments for the same generation are suppressed.
