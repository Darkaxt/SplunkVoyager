# Module 2 preparation: DNS & Network Flows

Separate **resolved**, **attempted**, **allowed/denied by policy** and **traffic actually observed**. A DNS answer is not a connection. A firewall allow without traffic evidence, a TCP SYN without a reply, and an HTTP proxy response are not proof that the client exchanged application data with the destination. Answer: what name resolved, which client then attempted or reached an answered address, what the policy did, and how much traffic went each way? Report missing coverage rather than 'no traffic' when the source cannot answer.

## Observation vocabulary

All fields other than provenance are optional if the source cannot establish them. The type conversion belongs at the shared observation boundary; family parsing returns strings and their source key/text label (`voyager/families/base.py:128`).

| Observation / type | OCSF mapping | Current extraction and limits |
| --- | --- | --- |
| Provenance: raw event ID, source, field-to-key mapping, plain/decoded view kind; event time: UTC instant and clock role | `time`; DNS `query_time` / `response_time`; flow `traffic.start_time` / `end_time` where known | `voyager/families/network.py:84`: ISO `time`/`@timestamp` or Zeek decimal-epoch `ts`; syslog envelope fallback (`base.py:148`); proxy text `http.py:175`. Convert by producer semantics: Zeek conn `ts` is first packet, DNS `ts` is earliest message (not necessarily answer time); `ts + rtt` gives estimated answer time only with a matched query and reply. No UTC guess for year/zone-less syslog. |
| DNS query: hostname, RR type; reply: optional DNS rcode | `dns_activity.query.hostname/type`, `rcode`/`rcode_id`; Query=1, Response=2, Traffic=6 | `network.py:82`: `domain`/`dns_type`/`dns_rcode` from KV, `dns.question.*`/`dns.response_code` or Zeek `query`/`qtype_name`/`rcode_name`. Use DNS-source context; a bare `domain` is not a DNS query. Numeric-only variants and full query/reply timing/transaction adaptation are not supplied by these aliases. AAAA is distinct from A; NOERROR with no answer is not NXDOMAIN. |
| DNS answers: ordered `(owner hostname?, RR type?, rdata, ttl_seconds?)`; resolver/client: typed IP endpoints | `answers[].hostname/type/rdata/ttl`; `src_endpoint`/`dst_endpoint` for client-to-resolver roles | `network.py:70`: client/resolver endpoints in KV and structured DNS-shaped records; use producer roles, not port 53 alone. Grouped JSON RRs and Zeek values/TTL vectors remain strict xfails. Untyped string vectors do not establish CNAME owner/type or full chain even when a value looks like a hostname. |
| Flow tuple: two IPs, two uint16 ports, transport enum/ID; optional `direction` and `service` | `src_endpoint`/`dst_endpoint`, `connection_info.protocol_name/protocol_num`, `connection_info.direction`, `app_protocol_name` | `network.py:70`: KV/ECS-like/Zeek tuple aliases; `network.py:124`: existing text endpoints; `network.py:86`: explicit `network.direction`, `network.protocol` (application) or `service`. Do not infer inbound/outbound from packet direction, private IP, or missing locality. ICMP needs type/code rather than fabricated ports. DNS protocol fallback is a family label, not a transport value. |
| Flow policy: `allow`, `deny`, unknown with raw action; mechanism/state/history independently; proxy request authority/status | Policy verdict is separate from `network_activity.activity_id` (Open=1, Close=2, Reset=3, Fail=4, Refuse=5, Traffic=6, Listen=7); `connection_info.flag_history` for lifecycle history when semantics apply | `network.py:78` action aliases; normalize explicit allow/accept and deny/drop/reject only as policy where source confirms those meanings. `network.py:96` reads Zeek `conn_state` and `history`; SF is normal establishment/termination (transaction both ways for UDP), S0 no reply, REJ rejected attempt, not a firewall denial. History is case-sensitive and `^` flags a heuristic direction reversal. `http.py:175` reads CONNECT client, requested authority, status and response bytes but not the `HIER_*` peer; proxy authority is not a destination IP. |
| Flow volumes: optional nonnegative integer wire bytes and payload bytes in each direction, packets in each direction, source-reported total; elapsed duration | `traffic.bytes_out/in` and `data_bytes_out/in` (src→dst / dst→src), `packets_out/in`, `bytes`, `timespan` | `network.py:79,88`: keep totals, wire and payload counters separate; trust byte basis only if the producer defines it, keep zero distinct from unknown, never fill missing direction from a total. `event.duration` is ns; Zeek `duration` seconds (excludes some trailing TCP packets). Convert to a common unit only at the observation boundary. Native proxy bytes are not flow wire counters. |

## Join and report contract for integration

Emit compact typed observations from the existing parsing pass, only for DNS/flow evidence. Index answer IP/time by `(client identity, answer address, response time)`; query by actual initiator/destination and a bounded lookback. Require a positive response and an established mapping from the question through explicit CNAME owner→target edges to a terminal A/AAAA. Follow only within a bounded, cycle-checked chain; expiry is the minimum known TTL along it, further bounded by the investigation join window. Use `answer_time < flow_start < expiry` (strictly after: an answer at the flow's very instant is an alternative, not a cause); TTL zero gives no reusable interval. If TTL is unavailable use the conservative configured window and label time/TTL uncertainty; if client, usable response time or mapping is unknown do not make a client-specific join. An expired answer, different client, shared IP with competing valid names, NAT without explicit mapping, a query without reply or a DNS error must not supply a confident attribution. Keep plausible alternatives rather than choosing a domain by proximity. Denied attempts remain attempts even when they match an answer. One report links both evidence records, with no second full-store scan and no automatic pivots.

Family `read` and `Sampler` share the bounded `decoded_records` path (`voyager/families/base.py:196`). They prefer the original reading and use at most one recognized view per family and event; the original event is not mutated. At the observation boundary, retain the original record and field provenance; collapse equivalent observations by `(raw event ID, observation kind, normalized semantic key)`, not across different events. Decode inline encoded fields only after record extraction with the shared normalizer; use DNS-aware validation and canonical IDNA comparison (case/root-dot normalization) while preserving the original spelling. Invalid encoding or exhausted bounds must not become an observation. Observation-level deduplication, typed conversion, and the join are not implemented here.

## Integration (module 2)

Wired as the built-in typed module `voyager/analyzers/dns` (4i). It reads the network family's records through
`read_view`, so plain, Base64 and URL-quoted copies read the same. Its prefilter is the record shape. A record matches
on any one of three alternatives, each checked on its own anywhere in the text, so key order, line breaks and
indentation never matter:
- a DNS key written as a key (JSON `"key":`, `key=`, an XML element): `qt`, `qtype_name`, `rcode_name`,
  `response_code`, or `question` / `question.type`;
- a source-address key together with a policy, lifecycle or traffic key (`action`, `act`, `conn_state`, `bytes`,
  `orig_ip_bytes` and the like);
- the Zeek dns/conn TSV layout.

A line that only mentions "dns" or "connection" costs no reading and is not eligible. The module wants only readings
whose shape-giving field came from one of those keys, never from a word in the text, so every record it wants is one
its prefilter keeps.

A **DNS record** is one with a query type or a response code; a bare `domain` is not one.
- It needs a valid client IP, a time and a name that encodes. Without them, coverage is incomplete ("without the
  client, time, answer or address pair the module needs").
- A query with no reply logged is also incomplete, as is a Zeek answer without `rtt`. The Zeek `ts` is the query's
  time, so the answer's time is `ts + rtt`.
- An error rcode, or an empty positive reply (NODATA), is read and gives no address.
- The answer's addresses are taken only as follows:
  - from grouped `dns.answers` (owner, type, data, ttl), through explicit CNAME owner→target edges (cycle-checked,
    one target per owner) to a terminal A/AAAA whose address family matches its type. The TTL is the least along the
    chain;
  - from Zeek's `answers`/`TTLs` vectors. Their addresses answer the question, and when names are among them the
    chain is "not shown" and the TTL is the least of the vector.
- Values that are not IP addresses take no part. Addresses are normalised with `ipaddress` (IPv6 compressed).
- Names compare in their IDNA form, lower case and without the root dot, and are shown as the source spelled them
  (with transport quoting undone).

A **flow** is one with a valid source and destination. What it shows is, in order:
1. the policy's denial (deny, drop, reject, block);
2. the Zeek `conn_state`: SF, S1-S3, RSTO and RSTR reached; S0, SH and RSTOS0 attempted with no reply; REJ refused by
   the destination; any other state unclear;
3. traffic back from the destination (reached);
4. a policy allow with no reply seen.

Volumes are wire bytes each way, or payload bytes when only those are logged, or a total "direction not logged". Zero
is kept apart from unknown.

Both kinds are kept as `dns_answer` and `flow`, keyed by the client. A body holds the client, name, answer time,
addresses, TTLs and chain, or the flow's addresses, outcome and bytes, plus the source and a hash of the text read.
No copy of the record is kept: the proof is the pull's own record. A plain and a decoded copy of one record count
once, and two records never merge.

**Join.** A flow is tied to a name only when the same client's own answer gave its destination strictly before it and
the flow falls inside the answer's interval. That interval is the TTL bounded by an hour. A TTL of 0 gives none, and
an unknown TTL gives 60 s and says so. There must be exactly one such name. Everything else keeps its alternatives and
makes no claim:
- two names answered for the address within their TTL (a shared address);
- an answer at the very instant of the flow;
- an answer that had expired;
- an answer given to another client. A NAT without an explicit mapping shows up this way.

A DNS error or a query with no reply has no address, so it never supports a join. When several answers tie, the
latest is chosen by (time, source), so row order decides nothing.

**Findings.** There is one finding per DNS source and client, through `findings()`.
- `dns.resolved_flow` names the resolved name(s) in its title: "192.0.2.17 reached files.example.com after resolving
  it". The verb is the strongest outcome: reached, tried to reach, had a policy allow to, was denied going to. The
  severity is medium when a denial is among the flows, otherwise low.
- `dns.unattributed_flow` (low): "Flows from 192.0.2.17 to answered addresses not tied to one name".

The detail gives, per name and address: the chain, the TTL, and the counts per outcome with the bytes each way. For
example: "files.example.com → 198.51.100.27 (via edge.example.net, TTL 30 s): reached 2 times, 384 bytes sent and
1,462 received; denied by policy 1 time". It also lists the alternatives of the flows it could not tie. A DNS answer,
a policy allow or a SYN is never called a connection. Both rules are "what followed" in the chain. There are no facts
yet.

**Cost.** Each prefilter alternative starts at a key's own punctuation (a key-closing quote, `=` or `<`) and checks
the spelling behind it. A line of prose costs about 0.2 us and an unrelated JSON line about 3 us. Measured through
the pipeline gate (best of 3, us/event, main ecc76ba -> this):

| Pull | main ecc76ba | this |
| --- | --- | --- |
| No resolver or flow record | 49-53 | 51-56 |
| 1,000 lines mentioning "dns" or "connection" in prose | 21-24 | 22-24 |
| Resolver, firewall, flow and Zeek conn records, plain, Base64 and URL-quoted | 113-119 | 241-244 |

The last pull's records are now read; the shared reading is about half of that pull's time and the module's own
`observe` about a seventh.

**Gaps that stay.**
- Proxy CONNECT records (http family) are not read: the authority is not a destination IP and the hierarchy peer is
  not parsed.
- The Zeek TSV logs are counted as not read (incomplete coverage), because no family reads them without a trusted
  `#fields` header.
- Text-only firewall lines, whose policy word is read from prose, are not this module's records.

## Pinned reuse and custom gaps

Paths in the table are relative to the named upstream repo. Fixture values are invented; only layouts and semantics are adapted.

| Capability | Upstream file and pinned revision | Adaptation used here | Remaining custom work |
| --- | --- | --- | --- |
| DNS activity and network activity | [ocsf/ocsf-schema](https://github.com/ocsf/ocsf-schema/tree/8f2d17b) `8f2d17b`: `events/network/{dns_activity,network_activity}.json`, `objects/{dns_query,dns_resource_record,network_connection_info,network_traffic}.json` | Vocabulary ports query/response/traffic and connection lifecycle distinctions, RR record shape, and directional wire/payload counters; policy stays independent. | Voyager source clocks, raw provenance and bounded correlation are not schema rules. |
| Zeek lifecycle, DNS qtype and rcode | [zeek/zeek](https://github.com/zeek/zeek/tree/8cef11e) `8cef11e`: `scripts/base/protocols/{conn,dns}/main.zeek` | Adapted conn/dns record order for the TSV fixtures, `conn_state`/`history` extraction and interpretation, `qtype_name`/`rcode_name`, distinct payload/IP counters and timing semantics. | TSV requires trusted `#fields` schema (or explicit versioned layout); guessing columns from individual events is unsafe. |
| DNS ingestion | [elastic/integrations](https://github.com/elastic/integrations/tree/3b8ed43) `3b8ed43`: `packages/zeek/data_stream/dns/elasticsearch/ingest_pipeline/default.yml`; `_dev/test/pipeline/test-dns.log` and `.log-expected.json` under that stream | Adapted observed query/type/rcode/endpoint aliases and raw DNS response vector vs structured `dns.answers` fixture; KV projects the same scalars into an existing local format. | Keep type/owner/TTL grouped in structured answers; no equivalent complete chain can be reconstructed from flattened/untyped values alone. |
| Flow ingestion | `elastic/integrations` `3b8ed43`: `packages/zeek/data_stream/connection/elasticsearch/ingest_pipeline/default.yml` and `_dev/test/pipeline/test-conn.log` + `.log-expected.json`; `packages/netflow/data_stream/log/elasticsearch/ingest_pipeline/default.yml` and `_dev/test/pipeline/test-netflow-log-events.json` + `.json-expected.json` | Adapted wire counters `orig_ip_bytes`/`resp_ip_bytes` → `source.bytes`/`destination.bytes`, parallel packet mapping, direction and transport separation. Raw conn and normalized flow fixtures cover both shapes. | No inference from local endpoint flags without a known boundary. Keep original duration units until typed conversion. |
| Firewall and proxy | `elastic/integrations` `3b8ed43`: `packages/cef/data_stream/log/elasticsearch/ingest_pipeline/default.yml` and `_dev/test/pipeline/test-cef.json` + `.json-expected.json`; `packages/pfsense/data_stream/log/elasticsearch/ingest_pipeline/squid.yml` and `_dev/test/pipeline/test-pfsense-squid.log` + `.log-expected.json` | Adapted firewall extension endpoint/port/transport shape to an invented KV policy event inside a syslog envelope; proxy fixture adapts the native CONNECT authority/hierarchy-peer layout. | Existing HTTP parser stops before hierarchy peer; do not infer direct connection from CONNECT status. |

`tests/fixtures/dns/{records,encoded}.json` contains the synthetic records and both whole-record encodings. `tests/test_dns_prep.py` asserts plain/Base64/URL parity, provenance and empty results for malformed/oversized wrappers; strict expected failures track typed/flat answers, inline name normalization, DNS/conn TSV and proxy peer. Deferred work is owned by subsequent Module 2 integration; verify explicit chain, client, time/TTL, ambiguity and observation-level dedup using synthetic end-to-end report cases.
