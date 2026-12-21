# Module 9: Mail Transport & Messaging (`mail`)

Built-in typed analyzer (4i) over `Mail` family records (`voyager/families/mail.py` v2: 30-column CSV message tracking rows, split-subject CSV tails, KV/JSON mail transport records, and Sendmail/MTA `sm.*` JSON records). Eliminates the `mail` (`parsed, no analyzer`) gap so `family:mail` sources automatically move from `analyzer:none` to `analyzer:yes`.

## Observation kinds, rules, and facts

| Kind | Rule | Phase | Meaning |
| --- | --- | --- | --- |
| `mail_delivery` | `mail.exfil` | `exfil` (confirmed) / `follow` (unconfirmed) | Outbound (`Originating`/`Outgoing` or confirmed outbound) large external mail transfer (`>= 5 MB` single message) or rolling 3600s outbound external volume burst (`>= 3` messages totalling `>= 10 MB`) to a domain outside the sender's base domain. Excludes internal-only and `Incoming` mail. |
| `mail_delivery`, `mail_anomaly` | `mail.spoofing` | `probing` | Envelope/header domain mismatch (`sender` base domain != `return_path` base domain), excluding empty/null NDR bounce senders (`""`, `<>`), same-organisation subdomains, and SRS-rewritten forwarders (`SRS0=`/`SRS1=`/`PRVS=`). |
| `mail_delivery` | `mail.fanout` | `probing` | Single correlated message targeting `>= 20` recipients (`recipient_count >= 20` or `>= 20` distinct observed recipients). |
| `mail_anomaly` | `mail.relay_failure` | `follow` | Rolling 3600s burst of `>= 5` SMTP/MTA failures, rejections, or deferrals (`FAIL`, `DSN`, `DEFER`, `BADMAIL`, `DROP`, `THROTTLE`, or 4xx/5xx status) per `(source, host, client_ip, sender)`. Rows with neither client IP nor sender are never merged. |

- **Lifecycle correlation & honest outcomes:** Correlates multi-event lifecycles (`RECEIVE` -> `SEND`/`DELIVER`/`TRANSFER`/`FAIL`/`DEFER`) across `network_message_id`, `message_id`, and `internal_id` (including Sendmail `sm.qid` <-> `sm.msgid` bridging) within a 3600s window using disk-backed SQLite streaming (zero `fetchall()`). Never infers delivery or exfiltration success from `RECEIVE`/`SUBMIT` alone (`outcome = "unknown"`), treats mixed delivery + failure as `"partial"`, and emits graph facts (`sent-mail-to`, `sent-mail-as`) only on confirmed `outcome == "success"`.
- **Storage & publication privacy:** Disk-backed SQLite deduplication merges `plain`, `base64`, and `url` views of the same record while preserving all proof references and repeated real events (no numeric caps). All stored display fields are masked via `incident.evidence.mask`, and every dynamic value in `title_parts` and `detail_parts` is emitted as a typed slot so published digests and reports never leak raw dynamic values.

## Pinned public reuse

| Capability | Upstream source and pinned revision | Adapted here | Local contract / gap |
| --- | --- | --- | --- |
| Mail transport event & entity vocabulary | `ocsf/ocsf-schema` `8f2d17b`: `events/application/{email_activity,email_file_activity}.json` | Sender, recipient, return-path, subject, message ID, size, direction, and delivery outcome semantics. | Adds disk-backed multi-event lifecycle correlation (`RECEIVE` -> `SEND`/`DELIVER`/`FAIL`) and honest outcome gating. |
| SMTP / message-tracking field mappings | `elastic/integrations` `3b8ed43`: mail-transport / SMTP / message-tracking pipelines | Consumes canonical `Mail` v2 columns across 30-column CSV, KV/JSON, and Sendmail `sm.*` JSON. | Removes `Mail.analyzer_status = "not_yet"` in the same commit; bridges `sm.qid` and `sm.msgid` across multi-line Sendmail logs. |
| Bulk outbound exfiltration, spoofing, fan-out & relay-failure heuristics | `SigmaHQ/sigma` & `splunk/security_content` `7cb440e`: external forwarding, spoofing, and phishing-burst rules | Large/burst external egress thresholds, sender/return-path domain mismatch with NDR/SRS exclusions, high-recipient fan-out, and rolling failure bursts. | Excludes internal/incoming traffic from `mail.exfil`, requires affirmative delivery for `exfil` phase, and enforces O(1)-amortized rolling 3600s windows. |
