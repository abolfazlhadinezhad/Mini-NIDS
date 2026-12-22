# DNS rule evaluation before and after

Both evaluations use the same seven original course captures, 3,677,637 packets,
frozen thresholds, and independent reference catalog. The captures also informed
the rule changes, so this is a paired regression evaluation on the course data.

## Rule changes

The baseline produced false alarms when normal replies returned on the gateway
MAC after the detector had learned the conflicting MAC. DNS-2 and DNS-3 now
correlate the response with the querying client's Ethernet path. A path conflict
requires corroboration from resolver-specific ARP evidence, prior transactions
for that client/resolver, or directed conflicting ARP replies. An additional
bounded record of solicited ARP replies helps when the ordinary ARP incumbent was
relearned from the conflicting sender. See the [rule catalog](../docs/RULES.md).

## Measured results

| DNS Spoofing metric | Before | After |
|---|---:|---:|
| Reviewed false alerts | 503 | 0 |
| Reviewed true alerts | 175 | 240 |
| Unreviewed DNS alerts | 0 | 0 |
| Alert precision | 25.8% | 100.0% |
| Reference incidents detected | 10 / 12 | 12 / 12 |
| Incident recall | 83.3% | 100.0% |
| Median detection delay | 0 ms | 0 ms |

DNS-2 moved from 28 true and 496 false alerts to 60 true and zero false alerts.
DNS-3 moved from 147 true and seven false alerts to 180 true and zero false
alerts. DNS-1 emitted no alerts in either course run. After the change, each
reviewed DNS incident had a match on its first referenced packet. Capture-time
delay excludes processing time. Synthetic tests continue to exercise all three
DNS rules, including the legitimate path change and repeated response cases.

These measurements describe the reviewed course files. The 26 unresolved
cross-family UDP scan alerts in the DNS capture remain unresolved. The detector
can still miss spoofing when the capture lacks the query or supporting path and
ARP evidence. Validation on independent captures remains open.

## Reproduce

With the original captures in `DataSet/`, run from the project root.

```powershell
python -m tools.course_dataset --out outputs/course-dns-precision-final
python -m tools.course_accuracy --references reports/evidence/course-references.json --course-run outputs/course-dns-precision-final --out outputs/course-accuracy-after.json
python -m tools.compare_course_dns --before reports/evidence/course-accuracy-baseline.json --after outputs/course-accuracy-after.json --out outputs/course-dns-comparison.json
```

The [before-and-after JSON](evidence/course-dns-comparison.json) includes the
per-rule counts and per-incident delays. The **Course evaluation** page displays
the comparison and the [updated course metrics](evidence/course-accuracy.json).
