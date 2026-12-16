# Secrets & Privileged Access: preparation contract

One observation per evidence-bearing event in the existing family-reading pass. Keep the original raw event reference and field provenance; decoding is an alternate view, not a second event. Identify an audit operation or privilege event from its own typed evidence, not from metadata attached by a collector.

## Observation vocabulary

| Field | Type and meaning | Present evidence and gap |
| --- | --- | --- |
| `time`, `actor` | UTC instant and user/service principal scoped by authority; OCSF `time` and `actor.user` | App reads audit `time` and `auth.display_name` (`voyager/families/app.py:284`, `:796`); a display label alone does not establish a stable ID or principal kind. Unix header/program and actor for sudo (`voyager/families/unix.py:101`, `:195`); PAM su renders the target, not the actor. Windows subject aliases (`voyager/families/windows.py:126`); use the record timestamp when the reader has no native time field. Never infer a principal from collector metadata. |
| `object_ref`, `operation` | Masked, store-scoped object/path reference; read/list/create/update/rotate/delete/lease/renew/revoke or unknown | App projects `request.operation` and URI/path (`voyager/families/app.py:805`); OCSF Entity Management `entity` and activity Create/Read/Update/Delete. Preserve List and lease lifecycle as distinct local operations and map Rotate only when explicitly evidenced; an Update is not proof of rotation. Account Change Password Change/Reset applies to explicit account operations, not generic object updates. Mask paths in the observation; do not copy request/response bodies, route query parameters, values, or bearer tokens. |
| `phase`, `request_ref`, `outcome`, `failure_reason` | Request/response; store-scoped request correlation key; pending/success/failure/unknown and sanitized reason, analogous to OCSF `status_id` / `status_detail` | `type` and `request.id` are present in native records but not retained by App; it projects only nonempty error text. Match request/response by store and ID, not actor/time alone. A request without an error is not proof of completion. A response without outcome evidence is unknown unless its source contract guarantees success. Keep failed responses and do not count a pair as two completed operations. Nested `event.original` needs a verified audit unwrapping step; never use wrapper values instead. |
| `auth_method`, `session_ref`, `lease_ref` | Explicit auth method; optional opaque, masked correlation references (OCSF session context) | Native authentication route and mount method can establish method on the login request, not on arbitrary secret mounts or later token use. App does not expose it, lease IDs or non-bearer accessors; Unix does not project sudo `TSID`. Windows subject/target logon ID (`voyager/families/windows.py:134`) is host-scoped. Use scoped keyed references, not bearer material or direct identifiers, in the index/output. |
| `privilege_kind`, `granted_roles/groups/privileges` | sudo/su/explicit credentials, elevated token, special privileges assigned to a logon, or role/group grant | Unix can recognize sudo command vs PAM session (`voyager/families/unix.py:190`); 4624 captures `ElevatedToken`, and 4672 captures host/subject/logon ID but not `PrivilegeList` (`voyager/families/windows.py:107`, `:141`). 4648 identifies explicit credentials, **not** proof of elevation. Map a supported assignment to OCSF Authorize Session Assign Privileges/Groups/Roles; standing grant changes belong to Group/Role Management, not a new sign-in. |
| `target_host`, `target_account`, `source_ip` | Hosts, effective account or affected member/grantee, validated source IP; OCSF `dst_endpoint`, `user`, `src_endpoint` | Windows event 4728/4732 `TargetUserName` is the group, not the member; `MemberName`/`MemberSid` and structured App role/grantee are missing. Windows server and client aliases (`voyager/families/windows.py:143`), Unix host and PAM target, App audit `request.remote_address` (`voyager/families/app.py:810`). Sudo `USER` is the effective account, not the actor, and is currently not extracted separately. |

## Reuse and remaining work

| Capability | Pinned upstream file(s) | Adapted here | Custom gap and reason |
| --- | --- | --- | --- |
| Object and account operations | `ocsf/ocsf-schema` `8f2d17bfd332fd5c64cda7cb5f64b90712da2e0c`: `events/iam/entity_management.json`, `account_change.json` | Entity/create/read/update/delete and Account Change Password Change/Reset vocabulary; fixtures distinguish a secret read and an update from a rotation claim. | List and lease lifecycle are source-specific; credential contents never enter the observation. |
| Assignments | Same schema pin: `events/iam/authorize_session.json`, `group_management.json`, `role_management.json` | Session Assign Privileges/Groups/Roles; Group Add User / Assign Roles and role change semantics, scoped to the real grantee and role/group. | Link a privilege assignment to the actual session; standing membership does not prove a privilege was used. |
| Secrets-store audit | `elastic/integrations` `3b8ed43511c1772a2f2336d36f6cb99dc36b55ae`: `packages/<secrets-store>/data_stream/audit/elasticsearch/ingest_pipeline/default.yml`, `fields/fields.yml`, paired `_dev/test/pipeline/test-audit.log`, `test-faked-all-fields.log` and `-expected.json` files | Adapt time, `type`, `request.id/operation/path/remote_address`, `auth.display_name/accessor`, and top-level `error`; reuse the direct request/response and wrapped-original shapes with invented values. Existing App reader performs the overlapping extraction. | Do not copy upstream's unconditional success for a missing error into a request-phase observation. Require safe correlation and masking; reserve nested decoding for an explicitly supported wrapper. |
| Unix privilege evidence | Same Elastic pin: `packages/system/data_stream/auth/elasticsearch/ingest_pipeline/message.yml`, paired `_dev/test/pipeline/test-sudo-{no-tty,optional-fields,outcome}.log` and `-expected.json` files | Adapt invoking user before `:`, effective `USER`, optional `GROUP`/`TSID`, command and exit/outcome distinction, plus message parser's PAM session structure. Existing Unix reader keeps actor/command for sudo and target/action for su. | Typed actor/target and optional session/outcome need a supported projection; command logged does not imply execution succeeded. |
| Windows privileges and group grants | Same Elastic pin: `packages/system/data_stream/security/elasticsearch/ingest_pipeline/standard.yml`, paired `_dev/test/pipeline/test-security-windows2016-{4728,4732}.json` and `-expected.json` files | Adapt 4672 special-logon classification and 4728/4732 group evidence; use `SubjectUserName`/`SubjectLogonId`, group `TargetUserName`, and separate `MemberName`/`MemberSid`. KV fixture projects the same native fields. | `PrivilegeList` and member projection are absent. Do not populate them from namespace suffixes or arbitrary wrappers. |

Use the existing bounded decoder before parsing and assert public reader parity at integration (#29). The prep suite separately checks plain/Base64/URL views and positive family extraction; the nested revoke test asserts wrapper equivalence only until App supports that payload. Malformed and oversized wrappers yield no observation. No new store scan: activate only on relevant audit/elevation evidence and index by actor/time, masked object/session and request correlation. The main report should answer: Who read or changed which masked object, did it finish, and from where? Who gained or used privileges, to act as whom and on which target? Is the link to the secret operation supported by the same scoped session or other direct evidence?

## Integration (module 3)

Wired as the built-in typed module `voyager/analyzers/secrets` (4i). It reads the App and Windows families' records
through `read_view`, so plain, Base64 and URL-quoted copies read the same, and keeps its observations in the module
tables (`store_op`, `privilege`) with proof by the pull's own record, never a raw copy. No store-wide scan: it reads
only the records its prefilter admits.

**Prefilter (record shape).** A record may be the module's when it has one of these key combinations, each checked
anywhere in the text so key order and wrapping never matter:
- a store audit's phase (`"type": "request"` or `"response"`) together with a `"operation"` key, also inside a
  wrapper's escaped `event.original` text;
- an event, operation, action or category key whose value names a grant or an assignment;
- a Windows event 4672, 4728, 4732 or 4756 (`EventCode`, `EventID`, `event_id`, the XML `<EventID>`);
- a logon with `ElevatedToken` `Yes` (`%%1842`).

A key and its value are matched however the record is written: JSON compact or indented (any spacing around the
colon), escaped inside a wrapper, key=value, or an XML element's name attribute and its text.

The same pattern is the `unread_hint`: an event no family reads counts as "not read" (incomplete coverage) only when
it has that shape, so an unrelated line ("a lease to the queue", a bare `type`) never makes the coverage incomplete.

**What it reads.**
- *Secrets-store audit (App family, version 21).* `type` as the phase, `auth.display_name`, `request.id`,
  `request.operation`, `request.path`, `request.remote_address`, `error`. The outcome is a failure with a nonempty
  error and a success for a response without one; a request alone has no outcome (upstream's unconditional success
  applies to responses only). The sign-in method is the `mount_type` of a login request (a path under `auth/` ending
  in `/login`), never of another mount. The lease id (`response.secret.lease_id`, `request.data.lease_id`) and the
  token's accessor (`auth.accessor`, `response.auth.accessor`) are references, kept masked. A record with an
  `event.original` is read from that text alone: the wrapper's keys never stand for it, even
  when they look like an audit record (a collector's own operation), and a wrapper whose inner text is malformed or
  not an audit record is not read at all (it counts as not read, so the coverage is incomplete). The time is the
  audit record's own (inside a wrapper, the inner record's), else the event's time; never the wrapper's own time
  field (a collector's clock).
- *The path.* `request.path` is the secret's path; `request_uri` is the transport's and never stands for it: a
  record without a `request.path` is lacking (not read, so the coverage is incomplete). The
  path loses its query and fragment and its transport escaping is undone once (`example%2Fentry-01` is
  `example/entry-01`). The mount is its first segment when that is plainly a name followed by a slash; a malformed
  escape, a path still escaped after decoding (escaped twice) or a path with no mount gives none, and the secret is
  told without one ("read 1 secret"), never by a fragment.
- *Role grants (App family).* A grant or assignment event's role (`role`, `role_name`, `group`, `group_name`) and
  grantee (`target_account`, `target_user`, `grantee`, `member`), read only when the event's action names a grant.
  The actor is chosen from the user keys apart from the grantee's keys, so a grantee never stands for who granted;
  with no actor logged the grant is still read and told as "an unknown actor granted …". A grant whose event names a
  failure (`role.grant.denied`, `…failed`) or whose `outcome.result` is a failure word (`FAILURE`, `DENIED`,
  `REJECTED`) is no grant: "<actor> was refused granting role R to M", medium.
- *Windows (family version 12).* 4672's `PrivilegeList`; 4728/4732/4756's `MemberName` and `MemberSid` apart from
  the group (`TargetUserName`); 4624's `ElevatedToken`. The member is the first `CN=` of its DN; a DN without one
  (`UID=…,OU=…`) is told by its `MemberSid`, never as the DN.

**What makes a record lacking (incomplete, never a verified zero).** An audit record without an actor, operation,
path or time; a grant without its role or group, or member; a privilege event without its account. A record
whose address is not a valid IP keeps its other evidence and shows no address (IPv6 is told compressed). Windows'
own principals (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, `ANONYMOUS LOGON`, `DWM-n`, `UMFD-n`, a name ending
in `$`) are read and give no finding: no person used rights there.

**Pairing and linking.**
- A request and its responses are one operation when they share the store (index and source) and request id,
  whatever their order; never by actor or time. A request with no response logged has no outcome and is told as
  "asked to …, no response". Completed and pending operations are kept apart: the title counts only what
  completed ("read" when every one is a read, "accessed" when lists, leases or renewals are among them), and the
  requests with no response are their own part of the detail, with their mounts ("1 request with no response logged
  under pending/"). A record without a request id is an operation of its own, each occurrence apart: two
  identical rows are two, while the plain, Base64 and URL copies of one record are one (the shared text-only
  record key of v85 is unchanged).
- An operation succeeded at its earliest successful response, not at its request.
- A lease's renewal or revocation is of the secret its lease was taken on strictly before it (the lease's success
  time; a lease at the same instant or later is not its own): that secret and its mount, with the lease's records in
  its proof. Without one, or without a lease id, the secret is not known: no mount is told and each such operation
  is a secret of its own (the store's `sys/` lease endpoint is never a secret or its mount).
- An operation's sign-in is the latest successful login of the same masked accessor whose success is strictly
  before it, found by bisection; a login succeeding at the same instant or later gives none. When several logins
  succeed at that latest instant with different methods, the method is not known and none is told. The login's
  records are in the operation's proof.
- Episodes: one actor's operations of one class in one source more than an hour apart are separate findings (a
  time window, never a count).

**Findings, rules and phases.**

| Rule | Severity | Finding | Phase |
| --- | --- | --- | --- |
| `secrets.read` | low | `<actor> read N secrets under <mount>/`, or `accessed` with lists, leases or renewals (read, listed, leased, renewed; requests with no response; from; signed in with) | Credential access (T1552) |
| `secrets.change` | medium | `<actor> changed N secrets under <mount>/` (created, updated, rotated, deleted, revoked) | Credential access (T1552) |
| `secrets.denied` | medium | `<actor> was denied on N secrets under <mount>/` (an operation the audit logged as failed) | Probing and reconnaissance (T1595) |
| `secrets.grant` | high (medium when refused) | `<actor> granted role R to M`, `<actor> added M to group G on <host>`, `<actor> was refused granting …` | Account manipulation (T1098), as `win.group`; a system / directory change in the summary, never a command |
| `secrets.special` | low | `<account> logged on with special privileges on <host>` (its privileges, an elevated token, the number of logons by session: a 4672 and an elevated 4624 of one session are one logon; the count is the records) | as `win.privileges` (Initial access, T1078) |

A secret is named by its mount only (the first path segment) and counted by masked object reference; no path,
value, request id, lease id, accessor or body is shown or kept. A Windows finding on the same record as a Windows
rule's hit (`win.group`, `win.privileges`) joins that hit's episode through its proof. In one pass over the
episode's steps, each step counts only its records beyond the evidence rows an earlier step already holds: a proven
duplicate (the same records) adds nothing and its payload is shown once, under the rule's hit, while a distinct
record (another session's logon at the same instant) is still counted. The summary's system / directory changes fold
the same way.

**Boundary with Module 4.** Commands run as another account (sudo, su, setuid: "ran X as root via sudo") belong to
Module 4 (Linux & Unix Execution) and are not told here. The prep tests' sudo and su cases stay strict expected
failures owned by Module 4; `voyager/families/unix.py` is unchanged.

### Reuse (module 3)

| Capability | Upstream file and pinned revision | Reused | Custom work |
| --- | --- | --- | --- |
| Secrets-store audit | [elastic/integrations](https://github.com/elastic/integrations/tree/3b8ed43511c1772a2f2336d36f6cb99dc36b55ae) `3b8ed43511c1772a2f2336d36f6cb99dc36b55ae`: `packages/<secrets-store>/data_stream/audit/elasticsearch/ingest_pipeline/default.yml` | `request.id` as the event id, `request.operation` as the action, `remote_address` as the source, an error as the failure; the request/response and wrapped-original shapes for the invented fixtures | no outcome for a request alone; pairing by store and request id; the login-only sign-in method; masking |
| Windows privileges and group members | same pin: `packages/system/data_stream/security/elasticsearch/ingest_pipeline/standard.yml` | `PrivilegeList`; `MemberName`/`MemberSid` apart from the group's `TargetUserName`; 4624 `ElevatedToken` | member from the DN's first `CN=`; machine principals excluded |
| Operation, grant and privilege vocabulary | [ocsf/ocsf-schema](https://github.com/ocsf/ocsf-schema/tree/8f2d17bfd332fd5c64cda7cb5f64b90712da2e0c) `8f2d17bfd332fd5c64cda7cb5f64b90712da2e0c`: `events/iam/entity_management.json`, `authorize_session.json`, `group_management.json`, `role_management.json` | read/list/create/update/delete of an entity; special privileges assigned to a session; Add User to a group; Assign Roles | list and lease lifecycle as local operations; rotation only when the audit names it |
| Report | none | | episodes by an hour's gap, the sign-in link by masked accessor, the said-once fold with a rule's hit |

Tests: `tests/test_secrets_module.py` (the story through `Incident.analyze` in all three forms, pairing, linking,
coverage) and `tests/test_secrets_prep.py` (family extraction and parity).
