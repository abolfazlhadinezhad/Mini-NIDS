# Hybrid V2 on the university captures

The [V2 baseline](evidence/course-hybrid.json) predates the
[V2.1 precision update](COURSE_PRECISION.md). Reproduce V2 at revision
`934686e`. Appendix I of the
[engineering report](Mini-NIDS-Engineering-Report.pdf) follows the V1 baseline
in Appendix H.

## Results on 3,677,637 packets

| Reviewed family | Incidents | Forest V1 / V2 | Rules V1 / V2 | Union V1 / V2 |
|---|---:|---:|---:|---:|
| ARP spoofing | 11 | 0 / 7 | 7 / 11 | 7 / 11 |
| DNS spoofing | 12 | 0 / 0 | 12 / 12 | 12 / 12 |
| SYN flood | 1 | 1 / 1 | 1 / 1 | 1 / 1 |
| Port scan | 3 | 2 / 3 | 3 / 3 | 3 / 3 |
| Total | 27 | 3 / 11 | 23 / 27 | 23 / 27 |

The 27 incidents have partial packet-level review. The references exclude
Slowloris. An incident counts once regardless of how many windows or rules
match. A model flag overlaps a reference when the observed span, endpoints
and protocol satisfy the [V1 matching criteria](COURSE_ANOMALY.md).
The forest assigns no attack class.

ARP-2 detected all four previously missed incidents. Three of these
(`dns-arp-158`, `dns-arp-28`, `dns-arp-4`) also overlapped V2 flags.
The remaining incident (`arp-arp-179`) required ARP-2. The original rules
plus V2 flags therefore covered 26 incidents for review. Updated rules
alone covered 27. The forest contributed no additional reviewed incident
beyond those rules.

V2 emitted 470 rule alerts. Review classified 283 as true and 127 as false.
The other 60 remain unreviewed. Reviewed precision is 69.0%, with full
precision bounded by 60.2% and 73.0%. The 27/27 figure measures incident
recall on these references. Both benign files had zero rule alerts.

## Decisions and workload

For each eligible directional 30-second UTC window, the engine keeps the IDs
of rules that emitted on packets in that window. The forest uses 19 numeric
features, including timing, TCP completion, partial HTTP headers, DNS answer
changes and ARP conflicts. Rule IDs, IP addresses, MAC addresses, filenames
and review labels are excluded from the input vector.

| hybrid.csv decision | Evidence | Windows |
|---|---|---:|
| rule | One or more emitted rules | 87 |
| corroborated | Emitted rule and model flag in the same window | 134 |
| review | Model flag alone, for investigation | 1,212 |

Windows with neither signal are omitted. Alert counts and window counts have
different units. Several alerts can share a window. An overlap does not
establish that a particular packet caused the model flag. Across 110,030
scored windows, the forest flagged 153 in V1 and 1,346 in V2. The additional
workload is significant. The model still missed every reviewed DNS incident.

## Development and limitations

Both versions fit 100 isolation trees with seed 42 on 10,474 windows from
the first 70% of benign1 by time. The later 4,395 windows supply calibration
scores. V2 initially used their global 99.9th percentile. That run overlapped
8 reviewed incidents and flagged 28 TCP windows on benign2. V2 now uses the
higher of the two periods' 99.9th percentiles for each protocol with at least
256 windows per period. Other protocols retain the calibration cutoff.
The comparison is strictly greater than the selected cutoff. V2 flagged
4 of 14,753 benign2 windows, up from 2 in V1.

Only benign1 supplied fit samples and numeric thresholds. Earlier missed
incidents influenced ARP-2 and the initial benign2 results influenced the
choice of protocol cutoffs. The course captures are development data.
Measure generalization on independently labeled new captures before deployment.

## Reproduction

Use Python 3.11+, the original seven files in `DataSet`, Wireshark editcap
and a fresh output directory. The checked-in model supports standard-library
inference. The V1 baseline is frozen at revision `2ba17b7`.

```powershell
python -m tools.course_dataset --out outputs/course-hybrid-final
python -m tools.course_hybrid --inventory outputs/course-hybrid-final/inventory.json --analysis outputs/course-hybrid-final/analysis --out outputs/course-hybrid-final/comparison.json
```

The measured replay reused the six normalized files and the inventory in
`outputs/course-dns-precision-final` plus the original Slowloris PCAP.
The evaluator verifies source and analysis hashes, packet counts, run
settings, model identity, feature losses, hybrid decisions and flag rows.
It compares incident identities and capture populations to the frozen V1
results. Restart the dashboard after creating the local analyses. The summary
and comparison PDF also work without the original captures.

To refit the portable model in a separate file, run the following after
preparing the captures. The exporter checks calibration scores against
scikit-learn.

```powershell
python -m pip install -e ".[training]"
python -m tools.train_anomaly --pcap outputs/course-hybrid-final/normalized/benign-1.pcap --out outputs/course-hybrid-final/retrained.json.gz
```

Pass `--anomaly-results reports/evidence/course-anomaly.json` and
`--hybrid-results reports/evidence/course-hybrid.json` to the engineering
report builder to include both appendices.
