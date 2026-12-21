# Module 10: Firewall, IPS & Non-DNS Flows (`firewall`)

Built-in typed analyzer (4i) over `Network` v5 family records (`voyager/families/network.py`: firewall KV/CEF/JSON/text session logs, IPS/threat-object alerts, martian drops, address-policy blocks, and Zeek connection logs). Covers the non-DNS half of `Network` v5 without duplicating Module 2 (`dns`).

## Observation kinds, rules, and facts

| Kind | Rule | Phase | Meaning |
| --- | --- | --- | --- |
| `fw_alert` | `firewall.threat_alert` | `network` | IPS/IDS threat actions (`alert`, `ips`, `ids`, `intrusion`, `threat`, `quarantine`, `reset`, `sinkhole`), high-risk domain/object threat records (`threat_object_type` + `risk_score >= 50`), kernel `martian` spoofed-source drops, and explicit threat/blocklist/IPS policy rules. |
| `fw_deny_burst` | `firewall.port_scan` | `probing` | Rolling 3600s vertical port scan (`>= 10` distinct `dest_port`s from one `src_ip` to one `dest_ip`) or horizontal host sweep (`>= 10` distinct `dest_ip`s from one `src_ip` on one `dest_port`) over firewall denials and Zeek scan/refused states (`S0`, `SH`, `RSTOS0`, `REJ`). |
| `fw_deny_burst` | `firewall.deny_burst` | `follow` | Rolling 3600s burst of `>= 10` policy denials (`deny`/`drop`/`reject`/`block`) per `(source, src_ip, dest_ip)` not already reported as a vertical port scan. |
| `direct_ip_flow` | `firewall.direct_ip_flow` | `follow` | Outbound external IP flow with no matching DNS answer in `dns` (`dns_answer` observations) and no `domain` field. Emitted only when DNS telemetry is present in the case (never claims DNS absence when DNS was not collected), and skips every destination owned by Module 2 (`dns`). |

- **Boundary with Module 2 (`dns`):** Pure DNS query/response records (`dns_type`/`dns_rcode`) are excluded. `direct_ip_flow` checks Module 2's `dns_answer` observations in `mapper.db` and skips any destination covered by a DNS answer within the join window, guaranteeing zero overlap with `dns.resolved_flow` and `dns.unattributed_flow`.
- **Honest outcomes & positive-only facts:** Policy `allow` without reply bytes/packets or an established Zeek `conn_state` (`SF`/`S1`-`S3`/`RSTO`/`RSTR`) stays `outcome = "unknown"` (low severity, zero graph facts). Blocked alerts, deny bursts, and scans are `outcome = "failure"` (zero graph facts). Graph facts (`connected-to`) are emitted only on confirmed `outcome == "success"` traffic.
- **Storage & publication privacy:** Disk-backed SQLite streaming (zero `fetchall()`, O(1)-amortized rolling 3600s windows, `<= 150` lines per function) merges `plain`, `base64`, and `url` views while preserving all proof references and repeated real events. Every dynamic value (`rule`, `domain`, `service`, custom `action`/`protocol`/`conn_state`) is emitted as a typed slot in `title_parts`/`detail_parts` so published digests and reports never leak raw values.

## Pinned public reuse

| Capability | Upstream source and pinned revision | Adapted here | Local contract / gap |
| --- | --- | --- | --- |
| Network flow & detection finding vocabulary | `ocsf/ocsf-schema` `8f2d17b`: `events/network/network_activity.json`, `events/findings/detection_finding.json` | Policy disposition vs lifecycle reachability, directionality, threat/risk metadata, and endpoint semantics. | Keeps policy `allow` distinct from confirmed bidirectional reachability. |
| Connection scan & refusal states | `zeek/zeek` `8cef11e`: `scripts/base/protocols/conn/main.zeek` | `conn_state` established (`SF`, `S1`-`S3`, `RSTO`, `RSTR`) vs unanswered/refused scan states (`S0`, `SH`, `RSTOS0`, `REJ`). | Drives O(1)-amortized rolling 3600s vertical scan and horizontal sweep detection. |
| Firewall/IPS field mappings & scan/block heuristics | `elastic/integrations` `3b8ed43` & `SigmaHQ/sigma`: firewall/IDS action, threat, and port-scan rules | Consumes `Network` v5 canonical fields across KV, CEF, JSON, Zeek, and text session logs. | Reads Module 2 `dns_answer` observations to suppress DNS-resolved destinations and avoids claiming DNS absence on DNS-less cases. |
