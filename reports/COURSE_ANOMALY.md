# V1 Isolation Forest and rule coverage

These are historical results. Run the reproduction commands with revision
`2ba17b7`. For the current implementation see [Hybrid V2](COURSE_HYBRID.md).

All seven course files were analyzed with the packaged model and current rules.
Their 3,677,637 packets produced 110,030 directional windows, 153 model flags
and 466 rule alerts. The rule alert CSVs matched the pre-model Slowloris runs
byte for byte. No late or over-capacity packet losses occurred in feature extraction.

| Reviewed family | References | Rules | Model overlap | Either |
| --- | ---: | ---: | ---: | ---: |
| ARP spoofing | 11 | 7 | 0 | 7 |
| DNS spoofing | 12 | 12 | 0 | 12 |
| SYN flood | 1 | 1 | 1 | 1 |
| Port scan | 3 | 3 | 2 | 3 |
| Total | 27 | 23 | 3 | 23 |

The model overlapped both TCP scan bursts and the SYN flood. All three had
rule detections. The four missed ARP incidents remained uncovered. No reviewed
Slowloris interval exists. The 104 flags in that file measure review workload.
Anomaly scores rank unusual traffic. Identifying an attack and measuring model
precision would require individual adjudication.

## Experiment

The model uses a chronological split within benign1. The first 10,474 windows
trained 100 trees with 256 samples per tree and seed 42. The next 4,395
windows set the cutoff at the empirical 99.9th percentile (higher order
statistic). Scores strictly above 0.7784291848669284 are flagged. The portable
tree scorer matched scikit-learn on every calibration sample.

The model used benign2 only for testing. Its 1,798.94 seconds yielded two flags
across 14,753 windows (4.00 per hour) and zero rule alerts. This short
presumed-benign sample gives a limited workload estimate. Both benign files
had informed earlier rule development.

Each 30-second UTC bucket groups traffic by VLAN, protocol and directional
endpoints. ARP uses sender MAC and target IP. IPv4 uses source and destination IP.
The nine features count packets, wire bytes, distinct source and destination ports,
TCP SYN attempts, TCP resets, DNS responses, ARP replies and mean packet size.
Only feature values enter the forest. The detector skips malformed packets and
IPv4 fragments and scores partial first and last windows. The 20,000-group limit
and 1,024-port caps per direction bound state. The summary records packets
arriving for closed buckets and traffic excluded at capacity.

The evaluator checks original and normalized hashes, model identity, counts and
run settings. Rule outcomes use the frozen packet review. A model window must
match the reference protocol, destination and source where specified. Its observed
packet span must contain a reviewed timestamp for ARP or DNS, or intersect the
reviewed scan or flood interval. A SYN flood match also needs a SYN attempt.
Each incident contributes at most once to combined coverage.

## Reproduction

The runtime loads the data-only forest bundled with the Python package.
Run these commands from the repository root with the original course files,
Wireshark editcap and a fresh output directory. Restart the dashboard after
creating the local analyses.

```powershell
python -m tools.course_dataset --out outputs/course-forest
python -m tools.course_anomaly --inventory outputs/course-forest/inventory.json --analysis outputs/course-forest/analysis --out outputs/course-forest/comparison.json
```

For the recorded run, the six normalized inputs came from the earlier
`course-dns-precision-final` inventory. Slowloris used its original PCAP.
The corresponding analysis hashes were checked against that inventory.

To reproduce training independently, use the normalized first benign capture.

```powershell
python -m pip install -e ".[training]"
python -m tools.train_anomaly --pcap outputs/course-forest/normalized/benign-1.pcap --out outputs/course-forest/retrained.json.gz
```

[Measured results and incident-level outcomes](evidence/course-anomaly.json)
