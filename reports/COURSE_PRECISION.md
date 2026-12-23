# Hybrid V2.1 precision audit

The [dashboard comparison](Mini-NIDS-Hybrid-Comparison.pdf) and Appendix J
of the [engineering report](Mini-NIDS-Engineering-Report.pdf) use the
[paired evaluation](evidence/course-precision.json). Both runs processed
3,677,637 packets from the same seven captures. The 27 reviewed incidents
cover ARP spoofing, DNS spoofing, SYN flood and port scans.

| Measure | Hybrid V2 | Hybrid V2.1 |
|---|---:|---:|
| Incidents detected by rules | 27/27 | 27/27 |
| Emitted alerts | 470 | 343 |
| Matched alerts | 283 | 283 |
| Reviewed false alerts | 127 | 0 |
| Unreviewed alerts | 60 | 60 |
| Precision among reviewed alerts | 69.0% | 100.0% |
| Bounds on full precision | 60.2–73.0% | 82.5–100.0% |

Only the scan capture changed. Its 147 alerts fell to 20, including 19 TCP
and one UDP alert. The three reviewed scan incidents kept their first
detection timestamps. SCAN-UDP excluded 109 false alarms caused by partial
DNS replies. SYN-1 removed 18 false alarms on broad sweeps of closed ports.
The SYN flood capture retained its 12 alerts. See the [rules](../docs/RULES.md)
for criteria and limitations.

The 60 alerts outside the reference labels include 26 UDP scan alerts in the DNS capture and
34 Slowloris alerts. A [follow-up packet review](COURSE_ALERT_REVIEW.md) assessed
all 60 separately. Slowloris lacks labeled incidents. The two benign files
had zero rule alerts. Model flag files were identical between versions.
The same captures guided development. Independent validation requires
new labeled data.

## Reproduction

Use the original files in DataSet, Python 3.11+, Wireshark editcap and fresh
output paths. To reproduce the baseline in a separate checkout of revision
`934686e`, run `python -m tools.course_dataset --out outputs/course-hybrid-final`
from that checkout. Keep its input files available and pass the absolute path
to its analysis directory as `--baseline-analysis` if it is outside this tree.
The measured replay reused the inventory and six normalized inputs from
`outputs/course-dns-precision-final` and the original Slowloris PCAP.

For a fresh run in the current checkout with a local baseline, use

```powershell
python -m tools.course_dataset --out outputs/course-precision-v3
python -m tools.course_precision --inventory outputs/course-precision-v3/inventory.json --baseline-analysis outputs/course-hybrid-final/analysis --analysis outputs/course-precision-v3/analysis --out outputs/course-precision-v3/comparison.json
```

The evaluator verifies the baseline against frozen V2 evidence and compares
capture hashes, model flags, reference identities and per-rule counts.
Restart the dashboard after creating local runs. The checked-in comparison
is available without local capture data. Add
`--precision-results reports/evidence/course-precision.json` to the engineering
report command alongside the earlier appendices.
