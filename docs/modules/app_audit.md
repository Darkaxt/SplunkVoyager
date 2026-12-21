# Module 7: Application Audit & Errors (`app_audit`)

Built-in typed analyzer (4i) over application-level audit and operational error records read by the `App` family (`App` v25, `voyager/families/app.py`). Answers: what configuration, policy, permission, record, or bulk-export changes occurred; where application authorization was denied; and where sustained application error/crash bursts occurred.

## Scope and boundary with other `app` modules

`app_audit` consumes `{"app": None}` and explicitly excludes records owned by earlier `app`-family modules so no finding is duplicated:

- **`identity` (Module 1):** owns identity-provider `eventType` records (`user.authentication.*`, `user.session.*`). Excluded when `fields["event"]` is set.
- **`secrets` (Module 3):** owns secrets-store API audit records (`audit_phase`, `store_path`, `lease_id`, `accessor`). Excluded whenever those fields are present.
- **`cloud` (Module 5):** owns OCSF cloud control-plane (`class_uid` in `{6003, 3001, 3004, 3005, 3006}`), native control-plane (`eventName` + `eventSource`), `Records` batches, and SaaS admin audit (`CreationTime` + `Operation` + `Workload`/`OrganizationId`). Excluded via cloud/SaaS fields and envelope markers.
- **`tracing` (Module 6):** owns multi-tier trace/span/request chains.

## Observation kinds, rules, and facts

| Kind | Rule | Phase | Meaning |
| --- | --- | --- | --- |
| `app_change` | `app_audit.change` | `account` | Non-read application config, policy, role, record, table, file, or bulk-export changes (ECS audit JSON, `tablename`/`fieldname` record changes, JSON change envelopes, `OPERATION_TYPE` table ops, semicolon/action audits, file-write audits). Structured `outcome` (`success`, `failure`, `partial`, `unknown`); routine read/list/status ops skipped. |
| `app_authz_deny` | `app_audit.authz_deny` | `probing` | Explicit authorization or permission denials (failed audit records or warning/error app logs naming an actor or client IP plus denial evidence), grouped into episodes (`3600s` gap) with exact counts and `outcome = "failure"`. |
| `app_error_burst` | `app_audit.error_burst` | `follow` | Sustained `ERROR`/`CRITICAL`/`FATAL`/`SEVERE` bursts per `(source, component)` (`>= 5` distinct deduplicated error events within `300s` inter-event gap), preserving exception classes and `outcome = "failure"`. |

- **Storage & privacy:** Disk-backed SQLite deduplication (`plain`, `base64`, `url` views of the same event merge into one logical observation with all proof references preserved; no numeric caps). Session and request IDs are HMAC-scoped via `scoped()`; all stored display text is masked via `incident.evidence.mask`.
- **Facts:** Emitted only on confirmed `outcome == "success"` changes (`modified` to resource/component, and `granted-access-to` only on confirmed positive role/permission grants naming an explicit `target_account`, never on revokes or denials).

## Pinned public reuse

| Capability | Upstream source and pinned revision | Adapted here | Local contract / gap |
| --- | --- | --- | --- |
| Application API & IAM change vocabulary | `ocsf/ocsf-schema` `8f2d17b`: `events/application/api_activity.json`, `events/iam/{account_change,entity_management}.json` | Actor, target account, resource/object, action, and outcome vocabulary for application mutations and permission changes. | Excludes cloud/SaaS/IdP/vault shapes owned by Modules 1, 3, and 5. |
| Structured ECS application audit & error semantics | `elastic/integrations` `3b8ed43`: generic application & ECS `event.category` / `event.action` / `event.outcome` / `error.message` pipelines | Consumes `App` v25 canonical fields (`action`, `outcome`, `component`, `user`, `target_account`, `role`, `object`, `client_ip`, `error`, `level`, `message`). | Local read-only skip list, explicit positive grant set, and `300s`/`3600s` episode grouping. |
| Config/policy tampering, bulk export, and permission-denied patterns | `SigmaHQ/sigma` & `splunk/security_content` `7cb440e`: config tampering, bulk export, repeated authorization-denied patterns | High-severity classification for confirmed config/policy/role/export mutations and repeated permission denials. | Streaming SQLite deduplication and honest unconfirmed-attempt wording (`_NON_COMMAND_RULES`). |
