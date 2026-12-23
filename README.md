# Mini-NIDS

**A small network intrusion detector with a local dashboard.** Mini-NIDS reads recorded network traffic or monitors an adapter you are allowed to use. It shows which packets triggered a warning and saves evidence you can inspect later. It does not block connections.

[Final report · 38 pages](reports/Mini-NIDS-Final-Report.pdf) · [Results and review tables](reports/Mini-NIDS-Hybrid-Comparison.pdf) · [Persian slides](reports/Mini-NIDS-Visual-Presentation-FA.pdf)

The final report combines the illustrated walkthrough and engineering results. Start on page 8 for the demo, page 17 for the course results or pages 26–28 for all 60 packet review records.

![Mini-NIDS dashboard showing traffic and detection results](docs/images/guide/overview.png)

[Run the demo](#run-the-demo) · [Follow a DNS alert](#follow-a-dns-alert) · [How detection works](#how-detection-works) · [Course results](#course-results) · [Review the evidence](#review-the-evidence) · [Verify the results](#verify-the-results)

## Run the demo

Use Python 3.11 or newer. The dashboard also needs Node.js 22.12 or newer and npm. Run these PowerShell commands from the repository root. The small DNS example comes with the project.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,report]"
.\.venv\Scripts\python.exe -m mininids --pcap dashboard/sample/dns.pcap --out outputs/demo
```

Use a fresh output directory for each run. On Linux or macOS, use `python3` to create the environment and `.venv/bin/python` to run the commands. The offline detector itself uses only the Python standard library.

![Formatted PowerShell transcript of the 19-packet DNS example](docs/images/guide/terminal.png)

Start the dashboard in the same folder.

```powershell
npm --prefix dashboard ci
npm --prefix dashboard run build
npm --prefix dashboard start
```

Open [the dashboard](http://127.0.0.1:4317/) and select the bundled DNS sample. If that port is busy, set `$env:MININIDS_PORT = "4323"` before starting the server and use that port in the URL. See the [dashboard guide](dashboard/README.md) for development mode and Python settings.

## Follow a DNS alert

A DNS query asks for the address of a name. Suppose a client receives two different answers to the same question. Which reply came first? Did the answers disagree? Did the detector see the original question?

1. Open **Overview** for the DNS sample. It has **19 packets and 3 alerts**.
2. Open **Alert explorer**. Filter by `DNS-2` and inspect the evidence. Clear the filter to compare the other rules.
3. Match replies to the query using the transaction ID, name and endpoints. Compare the times and answer records. Several rules can describe a single exchange, so three alerts need not mean three attacks.
4. Choose **Export PDF** to save the matching alerts across all result pages. Choose **Final report** in the sidebar to download the complete project report.

![Alert explorer with evidence filters](docs/images/guide/alerts.png)

![Expanded evidence for a DNS alert](docs/images/guide/detail.png)

## How detection works

![Flowchart from capture input through packet decoding, rules and model scoring to saved results](docs/images/guide/pipeline.png)

The **Python engine** reads packets in order. It remembers recent activity such as DNS questions and TCP connections. The **Node.js API** starts analyses and reads their output files. The **React dashboard** displays the results, lets you filter the evidence and requests PDF exports.

| Traffic pattern | What the detector looks for | What to check next |
|---|---|---|
| ARP spoofing | Conflicting device addresses for a local IP | Did a device or gateway change? |
| DNS spoofing | Unexpected or conflicting replies | Was the full question and answer captured? |
| SYN flood | Many connection attempts with limited completion | Can we see traffic in both directions? |
| Port scan | One source contacting many ports | Could these packets be replies to earlier requests? |
| Slowloris | HTTP connections that stay open with incomplete headers | Does the stream show continued partial requests? |

The [rule guide](docs/RULES.md) explains the thresholds and exceptions. Repeated matches can be grouped. The first alert and the repeat count are saved separately.

### What the model adds

The Isolation Forest looks for unusual traffic. It uses 19 features from 30-second windows. The course model used 10,474 windows for training and 4,395 for calibration. Its 100 trees give each window a score. A rare pattern can be legitimate, so a model flag alone goes into a review queue.

| Decision in V2.1 | Windows | How to read it |
|---|---:|---|
| Rule only | 86 | A rule found suspicious behavior even though the score was ordinary. |
| Rule and model | 53 | Both methods drew attention to the same window. |
| Model only | 1,293 | Inspect the traffic before assigning an attack type. |

Out of 110,030 windows, the model flagged 1,346. One window can contain several alerts. One incident can span several windows. Open **Hybrid detection → Window explorer** to inspect a score, its cutoff and the features behind it.

## Course results

The seven course recordings contain **3,677,637 packets**. The original review identified 27 incidents across four families. Slowloris was assessed separately.

![Course capture breakdown](docs/images/guide/bars.png)

| Version | Rule alerts | Reviewed incidents detected by rules | Incidents overlapping a model flag |
|---|---:|---:|---:|
| V1 | 466 | 23 / 27 | 3 / 27 |
| V2 | 470 | 27 / 27 | 11 / 27 |
| V2.1 | 343 | 27 / 27 | 11 / 27 |

**What changed?** The updated ARP rule caught four previously missed incidents. The V2 model overlapped seven ARP incidents, one SYN flood and three scans. It missed all twelve reviewed DNS incidents. The updated rules already covered all eleven incidents the model highlighted.

V2.1 removed 127 reviewed false alerts from the scan recording. Partial DNS replies explained 109, and broad sweeps of closed ports explained 18. The same 283 alerts still matched reference incidents. The other 60 alerts were outside the original labels.

**27 / 27 measures recall on the reviewed incidents.** It cannot tell us whether every alert in the dataset was correct. Read the [paired comparison](reports/COURSE_PRECISION.md) and [model evaluation](reports/COURSE_HYBRID.md) for the matching criteria.

![Incident comparison in the dashboard](docs/images/guide/matrix.png)

## Review the evidence

Open **Hybrid detection → Packet review**. Select a finding and expand a review ID. Open the corresponding recording in Wireshark and use **Go to Packet** with the listed frame number. Each recording has its own frame numbers.

| Follow-up finding | Alerts | Interpretation |
|---|---:|---|
| Slowloris behavior supported | 34 | HTTP stream evidence supports the warning. |
| Likely false UDP scan | 18 | The packet history suggests a different explanation. |
| Scan-like UDP activity | 8 | The pattern is visible. Intent remains unclear. |

![Review of the 60 alerts outside the original labels](docs/images/guide/review.png)

These findings describe alerts, not 60 separate incidents. The [packet review](reports/COURSE_ALERT_REVIEW.md) links each finding to its evidence. The eight unresolved cases prevent an exact full precision claim.

## Analyze your own traffic

**Recorded traffic.** Choose **New analysis** and upload an Ethernet PCAP or PCAPNG file up to 1 GiB. The Node service uses Wireshark's `editcap` for PCAPNG. The Python CLI reads classic Ethernet PCAP directly. To convert a file yourself, run `editcap -F pcap input.pcapng output.pcap`.

**Live traffic.** On Windows, install Wireshark with `dumpcap` and Npcap. In **Live monitor**, select an authorized adapter, choose a duration from 5 to 300 seconds and start capture. Watch the packet count and rate. Zero alerts can be normal. The session stops at the time limit or 250,000 packets. The image shows setup before capture.

![Live monitor setup](docs/images/guide/live.png)

The dashboard runs locally. Uploaded analyses keep results in `outputs/dashboard/runs/<id>/results/`. Live packets pass through a pipe without saving a separate raw recording. Exports can contain addresses and DNS names. Review them before sharing.

### Files saved for each analysis

| File | What it tells you |
|---|---|
| `run.json` | Input, settings, version and completion status |
| `stats.json` | Packet counts, protocols, errors and resource limits |
| `timeseries.csv` | Packets, bytes and SYN counts over time |
| `alerts.csv` | When each rule fired, endpoints and evidence |
| `alert_aggregates.csv` | First and last matches and suppressed repeats |
| `dns.csv` | Questions, answers, response codes and timing |
| `flows.jsonl` | Traffic in both directions and TCP state |
| `anomalies.csv` | Flagged windows, features and model scores |
| `hybrid.csv` | Decisions, rule IDs, scores and cutoffs |

## Verify the results

### Small local checks

Generate example captures, evaluate the detectors against known intervals and run the test suite. These commands create local files without sending network traffic.

```powershell
.\.venv\Scripts\python.exe -m tools.generate_fixtures --out outputs/fixtures-1
.\.venv\Scripts\python.exe -m tools.evaluate_suite --manifest outputs/fixtures-1/manifest.json --out outputs/evaluation-1
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
```

For an independent parser check, install TShark and adjust its path if needed. The comparison checks timestamps, lengths and supported fields.

```powershell
.\.venv\Scripts\python.exe -m tools.compare_tshark --tshark "C:/Program Files/Wireshark/tshark.exe" --pcap outputs/fixtures-1/benign.pcap outputs/fixtures-1/parser-reference.pcap --out outputs/comparison-1.json
```

### Course recordings

The dashboard includes saved results. To run the analysis again, place the seven original files listed in the [course manifest](config/course-manifest.json) under `DataSet/`. Install `editcap` and use a fresh destination. The runner prepares copies as needed, checks the original file hashes and compares scan thresholds of 10, 20 and 40 ports.

```powershell
.\.venv\Scripts\python.exe -m tools.course_dataset --out outputs/course-precision-v3
.\.venv\Scripts\python.exe -m tools.benchmark --pcap DataSet/DoS-slowloris-stu.pcap --out outputs/course-benchmark-1
```

Restart the dashboard to load `outputs/course-precision-v3/analysis/`. The [paired replay instructions](reports/COURSE_PRECISION.md#reproduction) explain how to reproduce the older baseline separately. The benchmark includes file output and memory tracing. It measures offline processing speed.

### Limits

The engine counts IPv4 fragments without reassembling them. It does not decode IPv6, DNS over TCP or encrypted DNS. Missing packets and bounded history can hide earlier activity. The same recordings guided development and evaluation. Testing on new, independently labeled traffic is the next way to measure generalization.

## Project map

| Start here | Read more |
|---|---|
| [Python engine](mininids/engine.py) and [rules](mininids/rules/) | [Architecture](ARCHITECTURE.md) · [Rule details](docs/RULES.md) · [Limits](docs/LIMITATIONS.md) |
| [React interface](dashboard/src/) and [Node API](dashboard/server/) | [Dashboard setup](dashboard/README.md) · [PDF exporter](dashboard/server/report.js) |
| [Tests](tests/) and [evaluation tools](tools/) | [Validation](reports/VALIDATION.md) · [Data preparation](docs/DATASETS.md) · [Course findings](reports/COURSE_DATASET.md) |
| [DNS changes](reports/COURSE_DNS_COMPARISON.md) and [Slowloris](reports/COURSE_SLOWLORIS.md) | [First model](reports/COURSE_ANOMALY.md) · [Hybrid comparison](reports/COURSE_HYBRID.md) · [Review records](reports/evidence/course-alert-review.json) |
| [Requirements](REQUIREMENTS.md) and [plan](PROJECT_PLAN.md) | [Implementation status](IMPLEMENTATION_STATUS.md) · [Git workflow](GIT_WORKFLOW.md) |
| [Final report source](docs/guide/index.html) and [print styles](docs/guide/print.css) | [Final PDF](reports/Mini-NIDS-Final-Report.pdf) |

To print the illustrated report again, install the dashboard dependencies for the local font, open `docs/guide/index.html` in Chrome and choose **Save as PDF**. Enable background graphics, use no margins and turn off browser headers and footers. The screenshots document the recorded examples and stay fixed when you analyze a new file.
