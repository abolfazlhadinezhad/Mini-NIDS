![Mini-NIDS · A query for victim.test receives different answers after 10 and 100 milliseconds](docs/images/readme/cover.png)

# Mini-NIDS

Mini-NIDS is a network intrusion detection system for studying packet captures. Run it in a **terminal** to get CSV and JSON files, or use the **local dashboard** to inspect alerts, compare results and export a PDF. It observes traffic without blocking connections.

[**Final report · 38 pages**](reports/Mini-NIDS-Final-Report.pdf)　·　[Comparison and review tables](reports/Mini-NIDS-Hybrid-Comparison.pdf)　·　[Persian presentation](reports/Mini-NIDS-Visual-Presentation-FA.pdf)

## Choose a starting point

| I want to… | Start here | In the report |
|---|---|---|
| Run a small example with Python | [Terminal walkthrough](#run-the-demo) | Page 8 |
| Explore the same packets in a browser | [Dashboard tour](#dashboard-tour) | Page 9 |
| Understand why three alerts fired | [DNS case study](#follow-a-dns-alert) | Pages 10–14 |
| See how the rules and model work together | [Detection pipeline](#how-detection-works) | Pages 3–7 and 15–16 |
| Compare the detector versions | [Course results](#course-results) | Pages 17–23 |
| Check a warning against the original packets | [Evidence review](#review-the-evidence) | Pages 24–28 |
| Load my own file or monitor an adapter | [Recorded and live traffic](#analyze-your-own-traffic) | Pages 29–30 |
| Reproduce the measurements | [Verification](#verify-the-results) · [Troubleshooting](#troubleshooting) | Pages 31–37 |

**The short version.** The current rules detected all 27 reviewed incidents in seven course recordings. A separate review found 18 likely false alarms among 60 alerts outside those labels. The examples below show why counting alerts alone would give a misleading result.

## Run the demo

The [bundled recording](dashboard/sample/dns.pcap) contains 19 synthetic packets. You can finish the first example offline with **Python 3.11+**. No driver, administrator access or course dataset is needed.

Extract the ZIP or clone the repository. Open a terminal in the folder containing `pyproject.toml`. The examples use PowerShell. On macOS or Linux, use `python3` if that is the name of your Python executable.

### Read the recording

```powershell
python -m mininids --pcap dashboard/sample/dns.pcap --out outputs/readme-run
Import-Csv outputs/readme-run/alerts.csv | Format-Table rule_id,attack,src,dst
```

![PowerShell output from the sample run with DNS-2 and DNS-3 followed by DNS-1](docs/images/readme/run.png)

You should see **19 packets and 3 alerts**. All three warnings show traffic from `10.0.0.1` to `10.0.0.10`. This tells you the visible endpoints. The answer records and device addresses explain why the rules fired.

The terminal images in this guide are formatted transcripts of the sample run. Use a fresh output folder each time. If you choose a different name, use it in the later commands too.

<details>
<summary>Using Bash or another shell? Read the same files with Python.</summary>

```bash
python3 -m mininids --pcap dashboard/sample/dns.pcap --out outputs/readme-run
python3 - <<'PY'
import csv
import json
from pathlib import Path

folder = Path("outputs/readme-run")
with (folder / "alerts.csv").open(newline="") as stream:
    for row in csv.DictReader(stream):
        evidence = json.loads(row["evidence"])
        print(row["rule_id"], evidence["transaction_id"], evidence["answers"])
PY
```

</details>

### Check the capture and a TCP connection

```powershell
Get-Content outputs/readme-run/stats.json -Raw | ConvertFrom-Json |
    Format-List packets,wire_bytes,duration_seconds,malformed_packets

Get-Content outputs/readme-run/flows.jsonl | ConvertFrom-Json |
    Where-Object protocol -eq 6 |
    Format-List src_port,dst_port,state,handshake_seconds,packets
```

![The sample spans 20.1 seconds and includes a finished TCP connection with five packets](docs/images/readme/flow.png)

- **1,302 wire bytes** describes the recorded frames. The file also has PCAP headers.
- **20.1 seconds** is the interval covered by the recording. The analyzer can process it much faster.
- **Protocol 6** selects TCP. The connection from port `42000` to port `80` completed its handshake in 0.2 seconds. The two directions carried three and two packets.
- **FINISHED** means both directions sent a FIN. This connection is part of the ordinary traffic before the disputed DNS replies.

## Dashboard tour

Install **Node.js 22.12+** and npm alongside Python. From the same project folder, run the following commands. The first command downloads the packages listed in the lockfile.

```powershell
npm --prefix dashboard ci
npm --prefix dashboard run build
npm --prefix dashboard start
```

Open [127.0.0.1:4317](http://127.0.0.1:4317/) and select **dns.pcap · Synthetic example**. Keep the terminal open while you use the dashboard. Press `Ctrl+C` to stop the server.

![Overview of the bundled DNS sample with 19 packets, three alerts and the traffic chart](docs/images/readme/sample.png)

**Read the protocol counts together.** The sample has 4 ARP, 5 TCP and 10 UDP packets. Nine of those UDP packets also contain DNS. Adding the DNS row again would double-count them. The dashboard rounds the duration to 20 seconds.

| View | Try this | What you learn |
|---|---|---|
| **Overview** | Select the sample and compare the chart with `stats.json`. | When packets arrived and which protocols were present |
| **Alert explorer** | Select `DNS-1` and open the row. | Which answers disagreed and how far apart they arrived |
| **Course evaluation** | Expand the DNS before-and-after table. | How changing two rules affected earlier results |
| **Hybrid detection** | Compare versions, then open **Packet review**. | Which warnings have supporting packet evidence |
| **Live monitor** | Choose a permitted interface for a short session. | How the same engine handles incoming packets |

**Which files come with the project?** A fresh clone includes the small DNS example and saved evaluation summaries. The course submission ZIP also contains the nine exports for each of the seven recordings under `outputs/course-precision-v3/analysis/`. The browser reads these when the server starts. Neither package includes the original university recordings.

### Choose the right PDF

| Control | Contents |
|---|---|
| **Final report** in the sidebar | The complete illustrated project report, including implementation and results |
| **Export PDF** for a capture | Protocol counts, traffic chart and all alerts matching the current filters, even on other pages |
| **Comparison PDF** in Hybrid detection | The paired comparison and packet evidence for R01–R60 |

## Follow a DNS alert

The client `10.0.0.10:45000` asks `10.0.0.1:53` for an IPv4 address for `victim.test.`. In **Alert explorer**, choose **DNS-1**. Open the arrow beside the remaining row.

![DNS-1 filter applied to the three sample alerts](docs/images/guide/alerts.png)

| Time from query | What the capture shows | What the engine knows |
|---|---|---|
| 0 ms | Query 500 leaves through the device ending in `:01`. | The engine stores the query and its route. |
| 10 ms | The first answer is `198.51.100.99`. Its device address ends in `:99`. | **DNS-2** sees a conflict with ARP evidence. **DNS-3** sees a conflict with earlier replies for this client and resolver. |
| 100 ms | A second answer gives `203.0.113.5` from the device ending in `:01`. | **DNS-1** can now compare the two different answers. |

![Expanded DNS-1 evidence, including the current and previous answers](docs/images/guide/detail.png)

### Verify the same evidence in PowerShell

```powershell
$row = Import-Csv outputs/readme-run/alerts.csv | Where-Object rule_id -eq DNS-1
$row.evidence | ConvertFrom-Json |
    Format-List transaction_id,questions,previous_mac,response_mac,response_gap_seconds
```

![Transaction 500 in alerts.csv shows two different MAC addresses and a gap of 0.09 seconds](docs/images/readme/evidence.png)

The **90 ms gap** is the difference between the two replies. The engine cannot raise DNS-1 when the first reply arrives. At that point it only has the path evidence. This is how one exchange produces three alerts. A trusted source is still needed to establish which answer was correct.

<details>
<summary>Check the original DNS rows and the model decision</summary>

```powershell
Import-Csv outputs/readme-run/dns.csv |
    Where-Object transaction_id -eq 500 |
    Format-Table timestamp,src,dst,response,matched_query,rtt_seconds

Import-Csv outputs/readme-run/hybrid.csv |
    Format-Table protocol,decision,model_flag,rules,packets
```

![One rule-only DNS window contains two reply packets and all three rule IDs](docs/images/readme/decision.png)

In this sample the response window scored about **0.328**, below its **0.595** cutoff. The model assigned no flag. The engine kept the three rule IDs in one directional window covering the two replies. The query traveled in the opposite direction.

</details>

## How detection works

![Flowchart from capture input through packet decoding, rules and model scoring to saved results](docs/images/guide/pipeline.png)

The **Python engine** reads packets in order. It remembers recent activity such as DNS questions and TCP connections. The **Node.js API** starts analyses and reads their output files. The **React dashboard** displays the results, lets you filter the evidence and requests PDF exports.

### What the engine remembers

1. **Decode the frame.** Python reads classic PCAP records one at a time. The parser checks length boundaries before reading Ethernet, VLAN, ARP, IPv4, ICMP, TCP, UDP and DNS fields.
2. **Connect related packets.** A flow joins the two directions of a connection. ARP history links an IP address to an observed device. DNS history keeps the question, both endpoints, ports, transaction ID and VLAN together.
3. **Apply the rules.** A rule can use earlier evidence immediately. Repeated matches are grouped. An expired entry may mean the next packet has less context.
4. **Save the evidence.** The engine writes alerts as it works and exports flows as they expire or the file ends. Model decisions appear as windows close. The dashboard reads these files.

### What causes an alert?

| Traffic pattern | What the detector looks for | What to check next |
|---|---|---|
| ARP spoofing | Conflicting device addresses for a local IP | Did a device or gateway change? |
| DNS spoofing | Unexpected or conflicting replies | Was the full question and answer captured? |
| SYN flood | Many connection attempts with limited completion | Can we see traffic in both directions? |
| Port scan | One source contacting many ports | Could these packets be replies to earlier requests? |
| Slowloris | HTTP connections that stay open with incomplete headers | Does the stream show continued partial requests? |

<details>
<summary>Default thresholds and how to interpret them</summary>

| Rule | Starting point |
|---|---|
| ARP-1 and ARP-2 | Three unsolicited conflicts in ten seconds can trigger ARP-1. ARP-2 groups repeated conflicts by target over 60 seconds and keeps stable mappings longer. |
| DNS-1, DNS-2 and DNS-3 | Compare answers within a transaction, check ARP evidence and consult earlier reply paths. A TTL change alone does not trigger DNS-1. |
| SCAN-TCP and SCAN-UDP | Count 20 distinct destination ports for one source and destination in ten seconds. Follow-up rules check connection outcomes and ICMP evidence. |
| SYN-1 | At least 100 attempts per second over ten seconds and an estimated incomplete ratio of at least 80%. Verified refusals across many ports can change this decision. |
| HTTP-1 | At least eight simultaneous incomplete plaintext request headers. Each must last at least 20 seconds and gain new bytes at least twice. |

</details>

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

### Why the dashboard shows different totals

**Course evaluation** preserves earlier experiments. In the DNS comparison, the same files and labels were used before and after the change. The two revised path rules reduced reviewed DNS false alerts from 503 to zero. Detection rose from 10 to 12 of the 12 reviewed DNS incidents.

![Course evaluation shows matched DNS alerts rising from 175 to 240 and reviewed false alerts falling from 503 to zero](docs/images/readme/course.png)

**Hybrid detection** compares the later versions across all attack families. The table counts a reviewed incident only once, even if several rules fired.

| Version | Rule alerts | Reviewed incidents detected by rules | Incidents overlapping a model flag |
|---|---:|---:|---:|
| V1 | 466 | 23 / 27 | 3 / 27 |
| V2 | 470 | 27 / 27 | 11 / 27 |
| V2.1 | 343 | 27 / 27 | 11 / 27 |

**What changed?** The updated ARP rule caught four previously missed incidents. The V2 model overlapped seven ARP incidents, one SYN flood and three scans. It missed all twelve reviewed DNS incidents. The updated rules already covered all eleven incidents the model highlighted.

V2.1 removed 127 reviewed false alerts from the scan recording. Partial DNS replies explained 109, and broad sweeps of closed ports explained 18. The same 283 alerts still matched reference incidents. The other 60 alerts were outside the original labels.

**27 / 27 measures recall on the reviewed incidents.** It cannot tell us whether every alert in the dataset was correct. Read the [paired comparison](reports/COURSE_PRECISION.md) and [model evaluation](reports/COURSE_HYBRID.md) for the matching criteria.

![Incident comparison in the dashboard](docs/images/guide/matrix.png)

<details>
<summary>See the workload for each recording in V2.1</summary>

| Recording | Packets | Rule alerts | Model flags |
|---|---:|---:|---:|
| Benign 1 | 109,689 | 0 | 5 |
| Benign 2 | 103,417 | 0 | 4 |
| ARP | 192,845 | 2 | 41 |
| DNS | 593,288 | 275 | 481 |
| SYN flood | 1,545,418 | 12 | 12 |
| Port scan | 583,766 | 20 | 331 |
| Slowloris | 549,214 | 34 | 472 |
| **Total** | **3,677,637** | **343** | **1,346** |

The nine flags in the two benign recordings illustrate the review effort that a sensitive model can create. A filename describes the exercise. A recording can also contain traffic from other families.

</details>

## Review the evidence

Open **Hybrid detection → Packet review**. Select a finding and expand a review ID. Open the corresponding recording in Wireshark and use **Go to Packet** with the listed frame number. Each recording has its own frame numbers.

| Follow-up finding | Alerts | Interpretation |
|---|---:|---|
| Slowloris behavior supported | 34 | HTTP stream evidence supports the warning. |
| Likely false UDP scan | 18 | The packet history suggests a different explanation. |
| Scan-like UDP activity | 8 | The pattern is visible. Intent remains unclear. |

![Review of the 60 alerts outside the original labels](docs/images/guide/review.png)

These findings describe alerts, not 60 separate incidents. The [packet review](reports/COURSE_ALERT_REVIEW.md) links each finding to its evidence. The eight unresolved cases prevent an exact full precision claim.

### Walk through R01

In `DoS-slowloris-stu.pcap`, frame **192497** carried more bytes for an incomplete HTTP request. Frame **192510** acknowledged those bytes. The server later returned HTTP 400 in frame **534036**. The repeated extensions and overlapping connections help explain the warning. A single HTTP error would be weak evidence on its own.

![R01 packet evidence in the dashboard](docs/images/guide/evidence.png)

For the UDP review, compare **R35** and **R36** in the [review tables](reports/Mini-NIDS-Hybrid-Comparison.pdf). Both windows reached 20 ports. R35 saw no UDP replies. In R36, 19 ports showed the same request and reply sizes. That difference is why the latter looks more like regular application traffic.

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

### Set up the test environment

The sample runs with the standard library. The test tools also use development dependencies such as pytest and Scapy. Install them in a separate environment.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,report]"
```

On Linux or macOS, use `python3 -m venv .venv` and replace `.\.venv\Scripts\python.exe` with `.venv/bin/python` in the commands below.

### Small local checks

Generate example captures, evaluate the detectors against known intervals and run the test suite. These commands create local files without sending network traffic.

```powershell
.\.venv\Scripts\python.exe -m tools.generate_fixtures --out outputs/fixtures-1
.\.venv\Scripts\python.exe -m tools.evaluate_suite --manifest outputs/fixtures-1/manifest.json --out outputs/evaluation-1
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
```

The recorded project run passed **164 tests**. The suite covers truncated frames, DNS compression, TCP state changes, resource limits and the attack rules. The fixtures have known intervals. Matching them checks expected behavior on controlled examples.

For an independent parser check, install TShark and adjust its path if needed. The comparison checks timestamps, lengths and supported fields.

```powershell
.\.venv\Scripts\python.exe -m tools.compare_tshark --tshark "C:/Program Files/Wireshark/tshark.exe" --pcap outputs/fixtures-1/benign.pcap outputs/fixtures-1/parser-reference.pcap --out outputs/comparison-1.json
```

<details>
<summary>What did the independent checks measure?</summary>

| Check | Packets | Compared fields | Recorded differences |
|---|---:|---:|---:|
| Synthetic fixtures | 1,270 | 27,652 | 0 |
| Course recordings | 3,677,637 | 78,250,701 | 0 |

Only supported fields were compared. A match with TShark validates packet reading. It cannot establish whether a warning was correct. See the [validation notes](reports/VALIDATION.md) for the recorded environment.

![Wireshark view of the separate benign test recording](docs/images/wireshark-input.png)

This image shows a different file from the 19-packet demo. In `benign.pcap`, frames 5 and 6 show a normal query and reply. Compare the transaction ID and the reversed endpoints.

</details>

### Course recordings

To run the analysis again, place the seven original files listed in the [course manifest](config/course-manifest.json) under `DataSet/`. Install `editcap` and use a fresh destination. The runner prepares copies as needed, checks the original file hashes and compares scan thresholds of 10, 20 and 40 ports.

```powershell
.\.venv\Scripts\python.exe -m tools.course_dataset --out outputs/course-precision-v3
.\.venv\Scripts\python.exe -m tools.benchmark --pcap DataSet/DoS-slowloris-stu.pcap --out outputs/course-benchmark-1
```

If the submission already has this directory, choose `outputs/course-replay` for a separate run. Restart the dashboard to load results from `outputs/course-precision-v3/analysis/`. The [paired replay instructions](reports/COURSE_PRECISION.md#reproduction) explain how to reproduce the older baseline separately. The benchmark includes file output and memory tracing. It measures offline processing speed.

### Limits

The engine counts IPv4 fragments without reassembling them. It does not decode IPv6, DNS over TCP or encrypted DNS. Missing packets and bounded history can hide earlier activity. The same recordings guided development and evaluation. Testing on new, independently labeled traffic is the next way to measure generalization.

## Troubleshooting

| Symptom | First check |
|---|---|
| Python cannot find `mininids` | Run the command from the folder containing `pyproject.toml`. Check `python --version`. |
| The output folder already exists | Choose a fresh `--out` path. Keep the older results for comparison. |
| The API starts but the page is missing | Run `npm --prefix dashboard run build` after `npm --prefix dashboard ci`. |
| Port 4317 is busy | Set `$env:MININIDS_PORT = "4323"` before starting the server and open [port 4323](http://127.0.0.1:4323/). |
| The dashboard uses the wrong Python | Set `$env:MININIDS_PYTHON` to the full executable path before starting Node. |
| Only the sample appears in the selector | A clone contains summary data. See [course recordings](#course-recordings) to create the full per-file runs. |
| A file named .pcap is rejected | Check its actual format. PCAPNG needs conversion, and the engine expects Ethernet frames. |
| No live adapters appear | On Windows check Npcap, Wireshark and capture permissions. Set `MININIDS_DUMPCAP` for a custom installation path. |
| The live chart moves but there are no alerts | A packet count confirms traffic is arriving. Normal traffic may trigger no rules. Use the bundled recording to check alert display. |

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

[Back to the guide](#choose-a-starting-point)
