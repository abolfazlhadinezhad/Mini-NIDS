# Packet evidence for the 60 alerts outside the original course labels

The [review records](evidence/course-alert-review.json), dashboard and
[PDF tables](Mini-NIDS-Hybrid-Comparison.pdf) use IDs R01 through R60.
Open the original capture in Wireshark and use **Go to Packet** with the
frame number shown for the alert. Frame numbers are local to each capture.

| Finding | IDs | Alerts |
|---|---|---:|
| Slowloris behavior supported | R01–R34 | 34 |
| Likely false UDP scan alerts | R36–R38, R40–R42, R44–R46, R48–R50, R52–R54, R56–R58 | 18 |
| Scan-like UDP activity, intent unresolved | R35, R39, R43, R47, R51, R55, R59, R60 | 8 |

These are retrospective assessments of emitted alerts. The 27 original
incident references, detector behavior and model scores are unchanged.
The [original precision calculation](COURSE_PRECISION.md) excludes these
60 alerts. Its 100% measured precision applies only to the 283 originally
matched alerts. The new review cannot establish exact full precision.

## HTTP evidence

TShark extracted TCP streams from DoS-slowloris-stu.pcap. The review
reassembled contiguous client bytes using relative sequence numbers,
discarded duplicate bytes and checked for missing header termination.
Each trigger had at least two identical header extensions, at least
60 seconds of elapsed time and a subsequent acknowledgment of the new
bytes. The server later returned HTTP 400. Each trigger overlapped at
least eight streams with this pattern. The 34 alerts came from 18 distinct
triggering streams. A single campaign can produce many alerts.

The retrospective stream count includes later server evidence and uses
observed closure times. It can differ from the live detector count, which
uses bounded state and expires old streams.

## UDP evidence

For each SCAN-UDP alert in DNSspoofing-stu.pcap, the review counted
destination ports in the ten seconds ending at the alert. It matched
reverse endpoint and port pairs to sends within two seconds. ICMP port
refusals had to quote the corresponding UDP tuple and length. Review
windows overlap, so their counts cannot be added to count unique ports.

For 18 alerts, at least 75% of ports shared the same request and reply
length combination and no matched refusals were seen. These consistent
exchanges suggest application traffic. The other eight alerts involved
one destination with 20,434 ports, no UDP replies and 60 ICMP port
refusals across the approximately 82-second review period. The first
alert had no matched refusal in its own window. Its assessment relies on
the wider pattern. Neither response rates nor port counts establish intent.
Endpoint process logs or instructor scenario labels would resolve whether
the traffic was expected. The thresholds are review heuristics selected
on these captures.

## Reproduction

Use the original files in `DataSet` and the [V2.1 replay](COURSE_PRECISION.md).
The following command assumes a fresh replay directory with its own inventory.
For the recorded run, the inventory was reused from
`outputs/course-dns-precision-final/inventory.json`.

```powershell
python -m tools.course_alert_review --inventory outputs/course-precision-v3/inventory.json --analysis outputs/course-precision-v3/analysis --tshark tshark.exe --out outputs/course-precision-v3/packet-review.json
```

Supply a full path to TShark when it is outside PATH. The tool checks the
source hashes and baseline metrics and requires one unique frame per reviewed
alert. Only derived evidence is stored in the published file. Add
`--alert-review reports/evidence/course-alert-review.json` to the engineering
report command to include Appendix K.
