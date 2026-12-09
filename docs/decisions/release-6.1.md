# Release 6.1 decisions (field fixes after Release 6)

The owner's field report after Release 6: the CPU sat near 90%, the Sources page had to be reloaded to follow a
run, reports were not sent until the whole run ended (and the posting job stayed "queued" with an empty log), and
about a dozen reports were blocked by the leak check. Rulings, each with what it costs if wrong.

## Rulings

- **The terminal monitor draws only when something changed.** It cleared and repainted the whole terminal every
  100 ms (`screen.clear()`), which keeps a core and the console host busy. It now erases (curses sends only the
  difference) and draws after a data refresh or a key. The footer shows the last refresh time instead of a
  countdown. This is the likely CPU cause found in the code; the analysis pipeline was measured and is cheap
  (1,000 events: 0.2-1 s per format). Cost if wrong: the CPU load has another cause and the owner reports it again.
- **Lines are withheld, a report is not blocked.** Release 6 withheld samples and templates that failed the leak
  check, but a hit in the rest of the body (header, key table, notes) still blocked the report. Each line still hit
  is now replaced by `(withheld)` and the report says how many lines, in which part. Only if something still leaks
  after that is the report blocked. Cost if wrong: a defect elsewhere shows as withheld lines instead of a blocked
  report; no value leaves either way.
- **Template vocabulary is not a leak.** A candidate made only of punctuation and generic words (`---`, `<!--`,
  `###`, `limit.`) matched sample values such as `---` and blocked every report of the source. Candidates with no
  digit whose letter runs are all generic words are exempt; runs with digits are still checked.
- **Blocked sources are profiled again.** A source whose outbox entry is blocked no longer counts as recently
  profiled, so the next run makes it a new report.
- **Each report is sent as soon as it is made**, not after the whole run (which can take hours). The final send at
  the end of the run is kept for anything left.
- **GitHub's secondary rate limit is waited out.** A 403 saying "rate limit" without rate headers was read as a
  token permission error and stopped the sending. It now waits 60 s and tries again.
- **A queued job whose runner died is shown as interrupted.** The runner's process id is recorded at start; a
  queued job whose runner no longer runs says so, instead of "queued" for ever.
- **The Sources page follows itself.** It fetches itself every 3 s while the profiler or the sending runs, every
  20 s otherwise, not while the tab is hidden, and swaps in the run, the sending and the outbox list (parsed nodes,
  no HTML strings). Only the newest run of each is read for the page.
- **6.1.1: a queued job without a runner after 120 s is interrupted.** Every job is spawned as it is queued, so
  this means it never started (jobs queued before 6.1 record no runner). Resuming sets `queued_at` and drops the
  old runner. Cost if wrong: a machine so loaded that a runner takes over two minutes to be recorded shows a live
  job as interrupted until it records itself; the job still runs.
