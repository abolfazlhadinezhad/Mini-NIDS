# Changelog

## Unreleased - 2026-12-13

- Use the seven university captures in DataSet/ as required course inputs;
  ignore the entire directory and exclude it from source archives.
- Add a reproducible course runner with SHA-256 inventory, PCAPNG normalization,
  lossless snaplen-header repair, complete per-capture outputs and scan sweeps.
- Keep missing incident labels distinct from labeled benign captures; unknown
  ground truth produces null accuracy metrics instead of invented false alerts.
- Record real-capture findings, independent dissection and largest-file performance.
- Exclude decoded DNS responses from UDP probe fanout after inspecting a false
  scan alert in the university benign capture; preserve generic UDP scan detection.

## 0.1.0 - 2026-11-26

- Manual Ethernet/VLAN, ARP, IPv4, ICMP, TCP, UDP and DNS parsers.
- Single-pass classic PCAP reader with exact original timestamps.
- Bounded bidirectional flow/TCP, ARP and DNS state and capture-time windows.
- Contextual ARP spoofing, typed vertical TCP/UDP scans, destination SYN floods
  and three DNS spoofing rules at distinct layers.
- CLI, alert aggregation, DNS/flow/statistics exports and reference evaluation.
- Independent tshark comparison, deterministic synthetic suite, capacity tests,
  benchmark tooling and Windows/Linux CI.
- Engineering report and explicit pending course-dataset validation.
- Optional live capture and Slowloris deferred.
