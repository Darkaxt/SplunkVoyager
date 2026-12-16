# Identity, SSO and MFA: preparation contract

Use one typed observation per source event in the existing family-reading pass. Keep the event's raw evidence reference and canonical-field source keys; decoded text is another view of that event, not another event. Treat this as a contract for integration, not a new parser entry point or report.

## Vocabulary

| Field | Type, meaning and OCSF projection | Current evidence and gaps |
| --- | --- | --- |
| `time` | UTC event instant or unknown; `time` | App's `time` aliases and envelope fallback (`voyager/families/app.py:284`, `voyager/families/base.py:148`); nested `published` unmapped. Windows needs the existing record timestamp; do not substitute collection time. |
| `actor`, `target_account` | Normalized principal plus original evidence, optionally issuer/domain and principal kind; `actor.user`, `user` | Windows subject and target are distinct (`voyager/families/windows.py:123`); App flat `user` (`voyager/families/app.py:754`) is not a second account. Nested provider actor/typed targets not parsed. Normalize enterprise user names case-insensitively within their realm; don't combine bare names across realms or fold opaque IDs. |
| `activity` | Fresh logon attempt, ticket request/validation, session reuse/refresh, explicit/delegated credentials, authorization assignment, or unknown; Authentication `activity_id` and `is_new_logon`; Authorize Session `activity_id` for assignments | Windows event IDs/status (`voyager/families/windows.py:192`); App has flat `action` (`voyager/families/app.py:737`), not typed activity. Don't infer fresh interactive authentication from a service ticket, credential validation, explicit credentials, or SSO alone. |
| `protocol`, `factor`, `mfa_result` | Protocol enum including Kerberos/OIDC/SAML; optional factor (e.g. push/OTP); challenge, success, deny, bypass, not required, unknown. Authentication `auth_protocol`, `auth_factors`, `is_mfa`; preserve step/result separately | Windows `auth_package`/`preauth_type` (`voyager/families/windows.py:134`, `:160`) are evidence, not proof of MFA. 4776 `PackageName` is accepted only for credential validation. App text can say a push was denied but cannot supply typed factor or policy result. Missing MFA fields do not mean bypass. |
| `session_ref`, `token_ref` | Optional scoped opaque correlation references; Authentication `session`/`authentication_token`; never store a bearer token in the index or show the raw identifier | Windows logon IDs scoped by originating computer; App `session` alias (`voyager/families/app.py:301`); nested session and token IDs unmapped. Use an investigation-scoped keyed reference in the index and a masked label in output, not raw credentials or an unscoped hash. |
| `client`, `source_ip`, `application` | Optional device/workstation and client metadata, validated IP, relying party/service; `src_endpoint`, `service`/`dst_endpoint` | Windows workstation/IP, server/service (`voyager/families/windows.py:140`, `:157`); App `client_ip` (`voyager/families/app.py:739`) and envelope time; generic URL is not the relying party. Typed application, nested device and client address are missing. |
| `outcome`, `failure_reason` | Success, failure, pending, unknown (plus original code/reason); `status_id`/`status_detail` | Windows event IDs, status/substatus; App `error` from text (`voyager/families/app.py:758`) is not an authoritative outcome. Nested `outcome.result/reason` unmapped. A successful policy evaluation is not a successful MFA challenge. |
| `delegation`, `assignments` | Explicit actor, effective/on-behalf-of principal, service principal, impersonation/delegation mechanism when logged; optional session-assignment groups/roles/privileges | Windows 4648 has subject and target, 4769 can retain `transmitted_services` (`voyager/families/windows.py:161`); neither alone proves impersonation. App lacks typed delegation and Windows does not extract 4627 group membership. OCSF Authentication actor/user/account-switch evidence and Authorize Session session/user/groups/roles/privileges; no claim that every delegation is an assignment. |

## Reuse and remaining work

| Capability | Pinned upstream file(s) | Adapted here | Custom gap and reason |
| --- | --- | --- | --- |
| Authentication vocabulary | `ocsf/ocsf-schema` `8f2d17bfd332fd5c64cda7cb5f64b90712da2e0c`: `events/iam/authentication.json` | Separate Logon, Authentication Ticket, Service Ticket Request and Preauth; retain actor/user, factor/protocol, optional session and status detail in the contract. | MFA step results and provider session reuse need explicit evidence; do not force them to Logon. |
| Session authorization | Same schema pin: `events/iam/authorize_session.json` | Distinct Assign Privileges / Assign Groups / Assign Roles, keyed to user/session; 4627 tests the Assign Groups evidence boundary. | Do not interpret generic policy allow, token refresh or a role used as a new assignment. |
| Provider auth, MFA and session context | `elastic/integrations` `3b8ed43511c1772a2f2336d36f6cb99dc36b55ae`: `packages/<identity-provider>/data_stream/system/elasticsearch/ingest_pipeline/default.yml`; paired `_dev/test/pipeline/test-<identity-provider>-system-events.log[‑expected.json]` | Adapt `published` → time, `eventType` → action, `actor.alternateId` → account, `client.ipAddress` → source, `outcome.result/reason` → status/detail, `authenticationContext.externalSessionId` → session and typed targets → user/app. Synthetic SSO and MFA cases reuse event shapes/actions and the flat cases project the corresponding keys for the existing reader. | Preserve explicit OIDC/SAML, policy and delegation evidence; add synthetic refresh/reuse cases for the distinction, not a vendor-name heuristic. |
| MFA step (module 1, #52) | `elastic/integrations` `3b8ed43511c1772a2f2336d36f6cb99dc36b55ae`: `packages/<identity-provider>/data_stream/system/_dev/test/pipeline/test-<identity-provider>-system-events.log` | The provider's explicit factor activity `eventType` `user.authentication.auth_via_mfa` (its samples carry the factor and `outcome.result`) is the only MFA step; `user.authentication.verify` (no factor) is not one. | No word list: a record whose event type is not that activity, or whose outcome is missing, is not an MFA step. |
| Outcome (module 1, #52) | Same pin: `packages/<identity-provider>/data_stream/system/elasticsearch/ingest_pipeline/default.yml` (the `event.outcome` set processors on the lower-cased `outcome.result`) | `outcome.result` read by the App family (`outcome`, v20); `SUCCESS`/`ALLOW` → success, `FAILURE`/`DENY` → failure, anything else or none → unknown, which is neither accepted nor denied. | Any other result word stays unknown, as in the pipeline; no outcome is inferred from message text. |
| Session start and end (module 1, #53) | Same pin: `packages/<identity-provider>/data_stream/system/elasticsearch/ingest_pipeline/default.yml` (`event.type` start for `user.session.start`, end for `user.session.end`); session id from `authenticationContext.externalSessionId` | A session opens only on an observed successful `user.session.start` and closes on `user.session.end`; the App family reads `authenticationContext.externalSessionId` as its own field (`external_session`), which outranks a generic session key (`session_id` and the like) whatever the key order. | A use counts only after its open, by the same account, in the same source; nothing is inferred for a session whose open was not seen. |
| Directory logon and validation | Same Elastic pin: `packages/system/data_stream/security/elasticsearch/ingest_pipeline/standard.yml`; `_dev/test/pipeline/test-security-windows2012r2-logon.json`, `test-security-windows2012-{4768,4769,4776}.json` and their `-expected.json` partners; `test-4627.json[-expected.json]` | Reuse `winlog.event_id` and `winlog.event_data` shape, `TargetUserName` vs `SubjectUserName`, address, service and status/substatus fields; project the same names to KV for failed and explicit-credential logons. | Device, actor and target can be missing; source-IP inference from a workstation name is not safe. Event-scoped 4776 `PackageName` is the only parser addition; 4627 groups still need event-specific extraction. |

Fixture values are all invented. Each fixture has checked-in plain, explicitly marked Base64 and URL-quoted wire forms; tests check their equivalence and exercise malformed and oversized wrappers independently. The harness exercises the shared decoder before parsing. The two direct `family.parse` XFAILs bypass shared dispatch and describe only those internal calls; public-path encoding parity is checked at integration through the reader and sampler. In integration, normalize once in the existing pass, choose one observation for the original record/provenance, and index only evidence-bearing rows by principal/time and scoped session. Do not schedule independent store scans. Keep these questions in the main report: Was this fresh authentication or reuse? Did MFA challenge, succeed, deny, or get bypassed? Who acted as whom, through which client or relying party, and did a privilege assignment follow?

## Integration (module 1)

Wired as the built-in typed module `voyager/analyzers/identity` (4i). It reads the App family's identity-provider
records through `read_view` (plain and encoded forms read the same). Its prefilter is the provider's record shape
(an `eventType` of `user.authentication.` or `user.session.`, `authenticationContext`, or an `eventType` key and a
flat session key such as `session_id`, each checked on its own anywhere in the text, so key order, line breaks and
indentation never matter), matched on the raw text and on the shared decoder's views before anything is read, so a
line that only holds a word like "session" costs no reading and is not eligible, and every record the module wants
is one it keeps and reads, flat or nested (#49). The step comes only from the structured `eventType` field (App `event`; the App
family's sign-in reading also takes its action from `eventType` when present, so no other action-like key overrides
it), and the body records `classified_by: eventType` (#52). The MFA step is `user.authentication.auth_via_mfa` with
an explicit `outcome.result`; a session opens on a successful `user.session.start` and ends on `user.session.end`
whatever its result; any other provider event type carrying a session is a use. An identity record without its
account or outcome, a session step without its session, and a session open or use without an IP address are not a
zero: the module's coverage is incomplete ("without the account, outcome, session or address the module needs"). A missing outcome or factor is never a bypass, an acceptance or a denial.

It keeps MFA steps and session starts/ends as `authentication` and uses as `session_use`, keyed by principal (lower
case) and the session's investigation-scoped HMAC reference (`Analyzer.scoped`, key read in the window's transaction,
never cached, #50). The raw session identifier is never stored or shown, and no copy of the record is kept: the proof
is the pull's own record (`eid`, `ref`) (#51). A body names the step, event type, outcome, client address, account,
source and a hash of the text read, so a plain and a decoded copy of one record (same text, same time) count once and
two records never merge (#54).

MFA steps are grouped per source and account, in time then arrival order (never by hash), into episodes (a gap
over an hour starts a new one): each acceptance after denials is one finding, denials not followed by an acceptance
another. Only denials strictly earlier than the acceptance are "after N denied attempts", in the title and in "why it
stood out" alike; denials at its very instant are said to be at the same time. Every distinct denial and every
distinct acceptance of that instant is counted, with their addresses (#54). Each successful session open is its own
span until the next open or an end: a use counts only within it, after the open, by the same account in the same
source, from an IP address other than the open's. Only values that parse as IP addresses take part (compared in one
spelling, IPv6 compressed): an open or a use without one makes no claim. A use at the very instant of an open or an
end is ambiguous whatever the row order and never supports a claim. Marks of one instant that conflict (an open
with an end, or opens from different origins) leave the session without a known origin until the next unambiguous
open, so no later claim depends on their row order (#53). A record no family reads (SAML, for one) makes the module's coverage incomplete ("in a format no
family reads"), never a verified zero; events its prefilter rules out are not counted as seen.

Findings (through `collect.module_step`, told in their log source, phase from `phases.RULE_PHASE`):

| Rule | Title | Severity, phase |
| --- | --- | --- |
| `identity.mfa_after_denials` | MFA accepted for <account> after N denied attempts | high, valid accounts |
| `identity.mfa_denied` | MFA denied for <account> | medium, guessing |
| `identity.session_new_address` | Session of <account> used from new addresses | high, valid accounts |

Not wired yet (gaps above): Windows authentication (the logons and Kerberos analysis already tell 4624, 4625, 4648,
4768, 4769 and 4776, so it is said once), 4627 group assignment and typed MFA factor or policy fields (parser
gaps), SAML records (not read; reported as not measured), relationships/facts. Identity findings never start an
automatic search; auto-expansion stays leaked passwords only. Reuse credit: the table above.
