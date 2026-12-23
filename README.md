# Mini-NIDS

Streaming Python intrusion detection for Ethernet PCAP files. All seven protocol
parsers use `struct`; bounded state and contextual rules detect ARP spoofing,
vertical TCP/UDP scans, SYN floods and DNS spoofing.

**University dataset:** the seven supplied captures in ignored `DataSet/` are
the required project inputs. The course runner preserves their originals,
normalizes disguised PCAPNG files and records hashes and full analysis outputs.
The [independent course evaluation](reports/COURSE_ACCURACY.md) compares
the detector with reviewed packet evidence, including uncertain alert outcomes.
See the [DNS rule reevaluation](reports/COURSE_DNS_COMPARISON.md) for before-and-after results.
See the [Slowloris course results](reports/COURSE_SLOWLORIS.md) for the HTTP-1 rerun.
Held-out calibration remains pending. Live capture is available through the
dashboard with a supported local adapter.

## Visual walkthrough

The PowerShell screenshots show a local Mini-NIDS run on the project's
synthetic captures. Wireshark shows the same benign input before analysis.

![Mini-NIDS Persian presentation cover](docs/images/mini-nids-cover.png)

[Download the complete 16-slide Persian presentation (PDF)](reports/Mini-NIDS-Visual-Presentation-FA.pdf).

### Inside the analyzer

Mini-NIDS reads one capture record at a time, decodes supported protocol fields,
updates bounded state and statistics, applies the detection rules, and writes
the results to disk. The [architecture notes](ARCHITECTURE.md) map each step
to its Python modules.

![Mini-NIDS processing pipeline from capture records to output files](docs/images/processing-pipeline.png)

### Input files and packet inspection

The university inputs and the configuration manifest are local files. The course
runner normalizes copies for the classic Ethernet PCAP reader and preserves the
originals. The Wireshark screenshot shows ARP, DNS and TCP packets from the
16-packet synthetic benign example used in the terminal demo.

![PowerShell listing the seven university captures and the configuration files](docs/images/input-files.png)

![Synthetic benign PCAP open in Wireshark with the packet list, frame details and raw bytes](docs/images/wireshark-input.png)

### Command-line interface and analysis

The command takes a PCAP path and a fresh output directory. A JSON configuration
override is optional. In the demo the benign capture produced no alerts across
16 packets, and the synthetic DNS capture produced three alerts across 19 packets.

![Mini-NIDS version and command-line help in PowerShell](docs/images/terminal-help.png)

![Mini-NIDS analyzing two sample captures and listing the seven output files](docs/images/terminal-analysis.png)

### Alerts, transactions and traffic statistics

The DNS demo records three rule IDs in `alerts.csv` and summarizes matches and
suppressed repeats in `alert_aggregates.csv`. The next views show DNS query
matching, bidirectional flow fields, run status, summary statistics and the
per-second counts exported by the analyzer.

![Alert timestamps, DNS rule IDs and repeat counts](docs/images/alert-outputs.png)

![DNS transactions with matched queries and latency, alongside a UDP flow record](docs/images/dns-and-flows.png)

![Run status, packet and DNS counts, and the exported per-second time series](docs/images/run-and-stats.png)

### University results and validation

The seven university captures contain 3,677,637 packets in total. The saved
course runs report alert counts and parser comparisons. A partial independent
review covers 27 incidents. [Hybrid V2](reports/COURSE_HYBRID.md) covers 27/27
compared with 23/27 in [V1](reports/COURSE_ANOMALY.md). ARP-2 detected the
four earlier misses. Forest overlap rose from 3 to 11 incidents.
[Hybrid V2.1](reports/COURSE_PRECISION.md) retained all 27 detections while
reviewed false alerts fell from 127 to zero under the original labels.
A [separate packet review](reports/COURSE_ALERT_REVIEW.md) of 60 alerts outside
those labels found 34 with Slowloris evidence, 18 likely false alarms and
8 scan-like alerts of uncertain intent. See the [comparison and evidence tables](reports/Mini-NIDS-Hybrid-Comparison.pdf).
See the [course results](reports/COURSE_DATASET.md)
and [engineering report](reports/Mini-NIDS-Engineering-Report.pdf).

![University capture results with packet and emitted-alert counts](docs/images/course-results.png)

![PowerShell showing 136 passing tests and successful Ruff lint and format checks](docs/images/validation.png)

## Web dashboard

An optional React/TypeScript dashboard and local Node.js/Express API provide
PCAP upload and offline analysis, traffic charts, searchable alert evidence,
and PDF reports, plus a course evaluation page with reviewed precision, recall,
and per-incident evidence. The dashboard includes a small synthetic example and can open
the saved university results when available. See the [dashboard guide](dashboard/README.md)
for installation and usage.

**Live monitor** streams traffic from a selected local adapter through Wireshark's
`dumpcap` into the same Python analyzer. The page shows the current packet rate
and emitted alerts. After a session ends, open its saved results and export a PDF.
Windows needs Npcap and a capture-capable adapter. Linux and macOS need local
capture permissions. See the [live monitoring setup](dashboard/README.md#live-monitoring).

## Installation and analysis

Python 3.11+. Offline runtime requires only the standard library.

```powershell
cd E:\PROJECTS\NETWORK
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,report]"
.\.venv\Scripts\python.exe -m tools.course_dataset --out outputs/course-run-1
.\.venv\Scripts\python.exe nids.py --pcap outputs/course-run-1/normalized/arp.pcap --out outputs/arp-run-1
.\.venv\Scripts\mini-nids.exe --pcap outputs/course-run-1/normalized/syn.pcap --out outputs/syn-run-1 --config config/default.json
```

On Linux/macOS, create the venv with `python3` and use `.venv/bin/python`.
Runtime-only installation: `python -m pip install .`. Another entry point is
`python -m mininids`.

Use a fresh output directory each run; existing output files are never
overwritten. Exit codes: 0 complete, 2 invalid input/configuration or failed run,
130 interrupted. A failed/interrupted run retains partial output and records its
status in run.json after processing has started.

Classic PCAP 2.4 with Ethernet linktype 1, both byte orders, micro/nanosecond
timestamps and VLAN/QinQ work. PCAPNG and non-Ethernet linktypes are rejected;
convert explicitly with `editcap -F pcap input.pcapng output.pcap`.

## Outputs per capture

| File | Contents |
|---|---|
| alerts.csv | Triggering timestamp, rule_id, attack, src, dst, JSON evidence |
| anomalies.csv | Flagged 30-second windows, traffic features, endpoints and Isolation Forest scores |
| hybrid.csv | Windows with an emitted rule or a model flag, decision, rule IDs, score, cutoff and features |
| alert_aggregates.csv | First/last timestamp, matches and suppressed repeats |
| dns.csv | Full questions, typed answers/TTL, query match, response code, RTT |
| flows.jsonl | Bidirectional tuples, directional counts/bytes, flags, TCP state/timing |
| timeseries.csv | Sparse packet/wire-byte/SYN counts per capture-watermark second |
| stats.json | Duration, hierarchy, sizes, flags, talkers, errors and resource losses |
| run.json | Input, version, full configuration, processing status and policies |

The first alert is flushed immediately. Repeats are summarized by rule/key;
new TCP classification evidence may produce another supporting rule alert.
See [RULES.md](docs/RULES.md) for thresholds, evidence and benign analogues.

## Reproduce validation

These utilities only write local files and transmit no packets.

```powershell
.\.venv\Scripts\python.exe -m tools.generate_fixtures --out outputs/fixtures-1
.\.venv\Scripts\python.exe -m tools.evaluate_suite --manifest outputs/fixtures-1/manifest.json --out outputs/evaluation-1
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
```

Every detector runs against every generated capture. Scan threshold sensitivity
uses 10, 20 and 40 ports. Synthetic reference intervals are fixed before analysis;
synthetic accuracy does not establish real-network accuracy.

Independent comparison, using your installed tshark executable:

```powershell
.\.venv\Scripts\python.exe -m tools.compare_tshark --tshark "C:/Program Files/Wireshark/tshark.exe" --pcap outputs/fixtures-1/benign.pcap outputs/fixtures-1/parser-reference.pcap --out outputs/comparison-1.json
```

This compares timestamps, capture/wire lengths and supported parsed fields,
including raw TCP sequence numbers. CI also compares every attack fixture.

## Course evaluation, benchmark and package

Keep the exact instructor files in ignored DataSet/; config/course-manifest.json
lists all seven. Install Wireshark's editcap separately (or pass --editcap PATH).
The course runner detects format by magic bytes, converts five disguised PCAPNG
inputs to nanosecond PCAP, and repairs an understated ARP snaplen in a copy.
It analyzes every capture with all mandatory rules and repeats the scan capture
at thresholds 10 and 40 alongside the default 20. Original SHA-256 hashes are
verified again afterward. Full outputs stay in ignored outputs/.

No reference interval is inferred from filenames or detector alerts. First
inspect captures independently in Wireshark/tshark and write reference intervals
as described in [DATASETS.md](docs/DATASETS.md). Add reference paths to a copy of
the prepared manifest, or adapt config/course-manifest.example.json. An omitted
reference means unknown ground truth; an explicit empty array means a labeled
negative capture.

```powershell
.\.venv\Scripts\python.exe -m tools.course_dataset --out outputs/course-run-2 --editcap .tools/wireshark/App/Wireshark/editcap.exe
.\.venv\Scripts\python.exe -m mininids.evaluation --alerts outputs/arp-run-1/alerts.csv --reference DataSet/arp.reference.json --out outputs/arp-metrics-1.json
.\.venv\Scripts\python.exe -m tools.benchmark --pcap DataSet/DoS-slowloris-stu.pcap --out outputs/course-benchmark-1
.\.venv\Scripts\python.exe -m tools.benchmark --generate-packets 100000 --out outputs/benchmark-1
.\.venv\Scripts\python.exe -m build
```

Metrics distinguish alert-level precision from incident-level recall; undefined
ratios are null. Delay uses capture time. The benchmark includes output I/O and
allocation tracing, reports Python allocation peak and process peak RSS, and
does not claim live line rate. Benchmark the largest supplied capture for the
academic requirement.

## Engineering documents

- [Requirements/traceability](REQUIREMENTS.md), [plan](PROJECT_PLAN.md), [architecture](ARCHITECTURE.md)
- [Implementation status](IMPLEMENTATION_STATUS.md), [validation evidence](reports/VALIDATION.md)
- [University capture findings](reports/COURSE_DATASET.md)
- [Rules](docs/RULES.md), [datasets](docs/DATASETS.md), [limitations](docs/LIMITATIONS.md)
- [Report source](docs/REPORT.md), reports/Mini-NIDS-Engineering-Report.pdf
- [Git workflow](GIT_WORKFLOW.md)

Core code is in mininids/; each rule has a separate mininids/rules/ module. Tests
are separate from the runtime package. Scapy is used for independent fixtures,
and ReportLab for the engineering report.

Checksums are retained without attack verdicts. IPv4 fragments are counted but
not reassembled. IPv6 dissection, DNS-over-TCP and encrypted DNS are unsupported.
Hard memory bounds trade detection context for safety; output disk usage grows.
