# Module 8: Directory & LDAP Activity (`directory`)

Built-in typed analyzer (4i) over `Directory` family records (`voyager/families/directory.py` v3: 389/OpenLDAP access logs, AD Event 1644 search diagnostics, and directory object change records). Eliminates the `directory` (`parsed, no analyzer`) gap so `family:directory` sources automatically move to `analyzer:yes`.

## Observation kinds, rules, and facts

| Kind | Rule | Phase | Meaning |
| --- | --- | --- | --- |
| `dir_bind` | `directory.bind_anomaly` | `guessing` | Explicitly anonymous binds (`dn=""`), named simple binds with unknown transport protection (never inferring cleartext), rolling 3600s failed-bind bursts (`>= 3` terminal failures per `(source, host, client_ip, dn)`, excluding non-terminal SASL `err=14` and unknown-client merges), and failed binds targeting privileged directory DNs; correlates connection lifetimes and unique in-lifetime `RESULT` codes. |
| `dir_search` | `directory.recon` | `probing` | LDAP `SRCH` and AD Event 1644 reconnaissance: sensitive credential/Kerberos/LAPS/delegation/admin filter or attribute queries (`servicePrincipalName`, `ms-Mcs-AdmPwd`, `msLAPS-*`, `userAccountControl`, `adminCount`, `sIDHistory`, `ntSecurityDescriptor`, `userPassword`, etc.) and broad subtree sweeps (`entries >= 100` or wildcard directory sweeps). Routine narrow lookups are ignored. |
| `dir_change` | `directory.object_change` | `account` | LDAP `ADD`/`MOD`/`DEL`/`MODRDN` operations (with correlated `RESULT` outcomes and connection actor/IP) and committed directory object change monitor mutations (`object add`/`modify`/`delete`/`update`, excluding passive `object record`/`object sync` snapshots). |

- **Storage & privacy:** Disk-backed SQLite deduplication merges `plain`, `base64`, and `url` views of the same record while preserving all proof references and repeated real events (no numeric caps). All stored display fields are masked via `incident.evidence.mask`.
- **Honest outcomes & facts:** LDAP mutations without a correlated `RESULT` remain `outcome = "unknown"` (never claimed confirmed). Graph facts (`modified`, `searched`) are emitted only on confirmed `outcome == "success"` operations.

## Pinned public reuse

| Capability | Upstream source and pinned revision | Adapted here | Local contract / gap |
| --- | --- | --- | --- |
| Directory auth & object-change vocabulary | `ocsf/ocsf-schema` `8f2d17b`: `events/iam/{authentication,account_change,group_management,entity_management}.json` | Bind authentication, actor DN/IP, object DN/class, and outcome vocabulary. | Correlates multi-line LDAP `conn`/`op` lifecycles (`connection` -> `BIND`/`SRCH`/`MOD` -> `RESULT`). |
| Directory / AD / LDAP field semantics | `elastic/integrations` `3b8ed43`: directory / AD / LDAP pipeline mappings | Consumes all canonical `Directory` v2 fields (`conn`, `op`, `operation`, `dn`, `base`, `scope`, `filter`, `attrs`, `result`, `entries`, `elapsed`, `client_ip`, `server_ip`, `account`, `sid`, `object_class`, `server`). | Removes `Directory.analyzer_status = "not_yet"` in the same commit. |
| Event 1644 & LDAP reconnaissance signatures | `SigmaHQ/sigma` & `splunk/security_content` `7cb440e`: AD Event 1644 and LDAP recon filter/attribute rules | Sensitive filter/attribute indicators (SPN, LAPS, UAC flags, delegation, `adminCount`, `sIDHistory`, ACL/password reads) and broad subtree sweeps. | Excludes routine narrow lookups (`(uid=jdoe)` returning few entries) and passive object snapshots. |
