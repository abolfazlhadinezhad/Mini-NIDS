# Detection rule catalog

All identities come from observed traffic. Course findings informed DNS
refinements and ARP-2. Alerts indicate suspicious behavior. All keys include
VLAN IDs (PCP/DEI excluded).

| Rule | Protocol justification and evidence | Similar benign behavior and mitigation |
|---|---|---|
| ARP-1 | At least 3 unsolicited, nongratuitous replies in 10 s conflict with an incumbent observed at least twice. ARP lacks sender authentication. Evidence includes claimed IP, old/new MAC, observations, count and threshold. | Failover, address reassignment and ARP cache repair can change mappings. Solicited and gratuitous announcements alone are excluded; require prior stability and repetition. Initial observation may itself be poisoned. |
| ARP-2 | At least 3 unsolicited conflicts in 60 s for the same claimed IP, incumbent, claimant and target. A separate mapping table expires after 30 minutes idle or 60 minutes active. An ARP-1 emission for the episode suppresses ARP-2. | Legitimate failover and reassignment can leave stale incumbents. Require two prior observations, exclude gratuitous and solicited replies and emit once per episode. |
| SCAN-TCP | At least 20 distinct destination ports per source/destination in 10 s; SYN retransmissions do not increase distinct count. Evidence includes ports, statuses and threshold. | NAT gateways, service discovery, browsers and management systems can fan out. Scope is one destination, count distinct ports, inspect follow-up and tune on benign baseline. This remains heuristic. |
| SCAN-1 | At least 20 probed open ports return SYN-ACK and receive initiator RST before a valid final ACK. | Health checks may intentionally perform half-open tests. Authorized scanning is indistinguishable by packet mechanics. |
| SCAN-2 | At least 20 probed ports complete a sequence-checked handshake. | Legitimate clients may use many services. The rule identifies connect-style probing, not intent; compare payload, duration and baseline before attribution. |
| SCAN-UDP | At least 20 distinct destination UDP ports in 10 s. Successfully decoded DNS responses are excluded because their destination ports belong to clients. Source port 53 alone does not exempt packets. | UDP is connectionless and silence means open OR filtered. Service discovery and dynamic media require baseline inspection. No claim that silence proves closure. |
| SCAN-3 | UDP scan with at least 20 ICMP type 3/code 3 responses matched to the quoted original source/destination IP and UDP ports. | Quoted packets are not fresh DNS/TCP traffic. ICMP rate limiting and asymmetric visibility lower confidence and recall. |
| SYN-1 | Destination-IP aggregation over a 10 s rolling counter; at least 100 unique observed SYN attempts/s and at least 0.8 estimated incomplete ratio. SYN-ACK/completion/reset counters and current flags, payload/wire size are exported. | Startup bursts and flash crowds can be large. Require both rate and completion asymmetry; deduplicate retained SYN retransmissions. Tune on the measured benign interval. Asymmetry and eviction can bias estimates. |
| DNS-1 | Two conflicting semantic answer sets in the same exact query transaction. Match VLAN/client IP+port/resolver IP+port/ID/all questions; ignore answer order and TTL changes. | ID reuse, load balancing and retransmissions do not alone prove spoofing. New queries reset completed transaction context; identical answers are suppressed. Genuine variable duplicate answers may still alert. |
| DNS-2 | A correlated DNS response differs from the query's Ethernet next hop when a stable ARP binding agrees with that hop, or follows a next hop with repeated, disputed unicast ARP claims for the resolver IP. | A new path by itself is insufficient. A response returning from the established path after a disputed query redirect is allowed. |
| DNS-3 | A response differs from the query's next hop and the history of two consistent prior transactions for that client and resolver, or follows a disputed next hop evidenced by targeted ARP replies. The latter also covers remote resolvers. | Scope path history to the client and resolver. Count each transaction once and exclude disputed paths from the baseline. Asymmetric capture and missing ARP evidence can reduce recall. |

A disputed next hop requires repeated unsolicited unicast claims addressed to
the querying client, plus a competing MAC for the claimed IP. The competing
MAC can come from the stable ARP incumbent or a reply to an observed ARP request.
A solicited reply is corroborating evidence and does not authenticate its sender.
The packet must match the DNS transaction and return to the query's source MAC
for DNS-2 and DNS-3. Both ARP evidence tables and the client path history use
the configured ARP expiry and the existing mapping capacity.

## Window, expiry and aggregation semantics

Scan items expire exactly when their last probe age reaches window_seconds.
ARP-2 uses a bounded queue of conflict timestamps per episode.
Counts for ARP-1 and SYN use 64 fixed buckets across window_seconds. A boundary
bucket can be dropped up to window_seconds/64 early. Counts therefore slightly
underestimate boundary activity. SYN rate divides by the full window even during
warm-up, preventing a one-packet startup spike.

The SYN completion ratio is an aggregate estimate, not a cohort-perfect backlog
measurement: completions near window boundaries may belong to older SYNs.
Incomplete retained flows and full flow timing are available for analyst review.
Evicting a flow can lose retransmission deduplication; all capacity losses are
reported. One cannot infer the victim's actual kernel backlog from this capture.

The first qualifying rule/key alert is written and flushed immediately.
Subsequent matches within alert_cooldown are summarized in alert_aggregates.csv;
alerts.csv remains immutable. Summary rows preserve first/last capture timestamps,
match counts and suppressed counts. A new period can emit a new alert. Changing
TCP classification has its own rule ID and may emit additional supporting alerts.

## Default resource limits

- 20,000 bidirectional flows; 60 s idle / 300 s active timeout.
- 4,096 ARP mappings and requests; mappings 300 s idle / 600 s active.
- 10,000 DNS transactions; 10 s fixed lifetime. Repeated pending queries do not
  extend it. A new query after a completed transaction starts a fresh lifetime.
- 1,024 keys per detector table / aggregation table.
- 256 distinct ports per scan key, 64 count buckets per rate/conflict key.
- 4,096 source and destination keys in summary statistics; overflow observations
  are counted separately, so top lists are explicitly bounded approximations.
- 1 MiB maximum captured record; 1,024 DNS questions+records; four VLAN tags.

No threshold uses checksums, a memorized attacker address, a public resolver list
or a static gateway MAC. Idle and active expiration use a monotonic capture
watermark; packet output retains the original timestamp. Timestamps going backward
are counted. Sparse time-series buckets use that watermark and omit empty gaps.

DNS state retains SHA-256 fingerprints of the complete ordered question vector
and canonical answer set/rcode. It does not retain arbitrary full message content
per outstanding query. A previous-answer sample is limited to eight records with
256 value characters each; complete records are streamed to dns.csv. Fingerprint
collisions are a theoretical residual risk, not a truncation-based equality test.
