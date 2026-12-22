# University capture accuracy evaluation

The tables below describe the baseline before the DNS rule changes. See the
[DNS before-and-after evaluation](COURSE_DNS_COMPARISON.md) for the rerun.

The seven original course files contain 3,677,637 packets. This review uses the
complete saved course analysis with its default detector configuration. The
original capture SHA-256 values from tshark review and course inventory match.
No instructor-supplied exhaustive incident labels accompanied the files.

## Independent reference method

Tshark 4.6.10 exports frame numbers, epoch timestamps, Ethernet and IP addresses,
ARP claims, TCP flags and ports, UDP ports, and DNS query/response fields directly
from the original captures. The review makes explicit observations and preserves
the source and export hashes. The detector outputs are used only for comparison.

- ARP: separate target-specific campaigns, using replies claiming the gateway IP
  from the conflicting MAC. References cover two targets in the ARP capture and
  nine in the DNS capture. Each reference retains exact reply timestamps.
- DNS: the ARP claimant impersonates four resolver IPs and sends correlated
  responses, predominantly redirecting answers to a local address. Label one
  observed resolver/client pair per campaign (12 references). Match exact
  response timestamps. DNS-2/3 on a correlated nonredirected A answer or decoded
  PTR, AAAA, or HTTPS response from the established gateway MAC count as false
  classifications of forged responses.
  Such alerts may still be contextual evidence of changed ARP/DNS state.
- SYN: one high-volume, single-port campaign with 1,066,071 observed SYN packets
  and 216,005 reverse SYN-ACK packets, from frames 45668 through 1545359. Match
  the victim and observed onset/end so the detector's aggregate source identity
  need not equal a packet source IP.
- Scan: two distinct TCP scanning bursts (997 and 998 destination ports) and
  one UDP scanning interval (83 destination ports). The target returned 138,751
  RST/ACK and 704 SYN/ACK packets. SYN-flood alerts during those TCP bursts are
  evaluated as scan/flood misclassifications. All 87 reversed UDP packets match
  forward probes with the same two ports within 1 ms, consistent with mirrored
  copies. Tshark independently identified DNS responses responsible for UDP
  response-port fanout. Their `QR=1` packets are negative scan references.

The two specified benign captures are presumed-negative baselines. They informed
an earlier detector correction and are therefore development evidence, not held-out
validation. These baseline runs predate the [Slowloris detector](COURSE_SLOWLORIS.md).

## Results with the default thresholds

| Attack | True alerts | False alerts | Unreviewed | Detected / reviewed incidents | Reviewed precision | Incident recall | Median delay |
|---|---:|---:|---:|---:|---:|---:|---:|
| ARP Spoofing | 7 | 0 | 0 | 7 / 11 | 100.0% | 63.6% | 2.023 s |
| Port Scan | 20 | 109 | 26 | 3 / 3 | 15.5% | 100.0% | 3.348 ms |
| SYN Flood | 12 | 18 | 0 | 1 / 1 | 40.0% | 100.0% | 150.102 ms |
| DNS Spoofing | 175 | 503 | 0 | 10 / 12 | 25.8% | 83.3% | 0 s |
| **Total** | **214** | **630** | **26** | **21 / 27** | **25.4%** | **77.8%** | **3.348 ms** |

Review coverage is 844/870 emitted alerts (97.0%). The conditional alert precision
is 214/844 (25.4%). If every unresolved alert is false, full precision is 24.6%;
if every unresolved alert is true, it is 27.6%. Exact full-capture precision is
undefined without adjudicating those remaining alerts. Recall is 21/27 (77.8%)
for the reviewed incidents. Four ARP and two DNS references remain undetected.
No true-negative packet denominator exists for these partially annotated captures,
so conventional packet-classification accuracy is unavailable. F1 would combine
alert precision with incident recall, which use different units.

Alert delay is measured in capture time from the first independently observed
attack packet to the first matching alert, with zero evaluation margin. Repeated
rule alerts can each count as true alerts while detecting one reference incident.
A zero delay means the first reviewed packet itself caused an alert.

## Cross-family errors and threshold sensitivity

Of the 630 adjudicated false alerts, 503 are DNS-2/3 on established-path DNS
responses, 109 are UDP scan alerts on DNS response packets in the scan capture,
and 18 are SYN-flood alerts during the independently identified TCP scans.
The 26 unresolved alerts are SCAN-UDP episodes in the DNS capture with high
destination-port fanout from UDP source port 55719 to four remote hosts. Their
application purpose and malicious intent remain uncertain.

The scan capture has 135,810 truncated packets. Tshark can expose the DNS response
flag even when the core's complete DNS parser cannot validate the entire payload.
This helps explain the observed scan false positives.

| Scan port threshold | True scan alerts | False scan alerts | Unreviewed | Incidents detected | Recall | Median delay |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 31 | 139 | 1 | 3 / 3 | 100.0% | 0.799 ms |
| 20 (default) | 20 | 109 | 0 | 3 / 3 | 100.0% | 3.348 ms |
| 40 | 19 | 82 | 0 | 2 / 3 | 66.7% | 4.491 ms |

The threshold experiment shows a recall/false-alert tradeoff. No detector
threshold was changed during this evaluation, and held-out calibration remains
future work.

## Reproduce

With the original files in `DataSet/`, run the following from the project root.
Use fresh output paths for each invocation.

```powershell
python -m tools.course_review --tshark "C:/Program Files/Wireshark/tshark.exe" --out outputs/course-review-new
python -m tools.course_labels --review outputs/course-review-new --out outputs/course-references-new.json
python -m tools.course_dataset --out outputs/course-new
python -m tools.course_accuracy --references outputs/course-references-new.json --course-run outputs/course-new --out outputs/course-accuracy-new.json
```

The review tool writes field exports locally and the label builder records the
reviewed evidence. `tools.course_accuracy` validates the original hashes, packet
counts, complete run status, frozen configuration, and CSV alert totals. It
produces the capture/attack confusion counts, per-incident outcomes, delays,
unreviewed counts and threshold comparison.

The checked-in [reference catalog](evidence/course-references.json) and
[baseline results](evidence/course-accuracy-baseline.json) are also available
without the full dataset. The dashboard's **Course evaluation** page displays
the latest saved results and supports filtering the incident references and
downloading the JSON.
