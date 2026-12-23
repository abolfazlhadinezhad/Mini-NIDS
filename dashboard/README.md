# Mini-NIDS dashboard

Browser interface for the existing offline network intrusion detector.

## Requirements and launch

- Python 3.11 or newer (the runtime detector uses only the standard library).
- Node.js 22.12 or newer and npm.
- Wireshark's `editcap` is needed when uploading PCAPNG captures. Classic Ethernet PCAPs work directly.

From the repository root:

```powershell
cd dashboard
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite serves the React client and proxies `/api` to the Node.js API on port 4317.

For a single-server production build:

```powershell
npm run build
npm start
```

Open `http://127.0.0.1:4317`. Both configurations bind to the local machine. If the project has a `.venv`, the server uses its Python by default. Set `MININIDS_PYTHON` to the executable path to choose another installation. `MININIDS_PORT` can override the API port.

## Usage

1. Choose an existing capture using the selector. A synthetic DNS capture is bundled with the dashboard. The server prioritizes completed university analyses in `outputs/course-precision-v3/analysis/` and falls back to earlier runs when available.
2. Select **New analysis** to upload a PCAP or PCAPNG (maximum 1 GiB). The server prepares the capture, runs the Python detector in a subprocess and displays results when it completes.
3. Use **Alert explorer** to search the alert fields and evidence, filter by attack type or detection rule, and view detailed evidence. Pagination applies to the complete matching set.
4. Select **Export PDF** to download a capture summary with packet and protocol statistics, a traffic chart, rule counts and every alert matching the current filters, including alerts on other pages.
5. Select **Course evaluation** to see the DNS before-and-after comparison, independent packet review, metrics by capture and attack, threshold comparison, and incident evidence. The page uses the checked-in results and supports JSON download.
6. Open **Hybrid detection** to compare false alerts in V2 and V2.1. Expand **False alerts by rule** for the breakdown or use **Comparison PDF** to download results. The incident grid compares V1 with the current release. Under **Window explorer**, choose a completed analysis, switch between hybrid decisions and model flags, or search for a rule such as `ARP-2`. Open a row for its features and cutoff. Live monitoring updates the counts as windows close. See [evaluation and reproduction](../reports/COURSE_PRECISION.md).

7. In **Hybrid detection**, use **Packet review** to filter the 60 alerts outside the original labels. Open the arrow beside an ID for its packet evidence. The two tables in **Comparison PDF** use the same IDs and original frame numbers. See the [review method](../reports/COURSE_ALERT_REVIEW.md).

Each uploaded analysis writes its results to `outputs/dashboard/runs/<id>/results/` for later review. Uploads are temporary, and retained results can include large flow and DNS exports. The original capture on the user's computer is unaffected. The dashboard runs one uploaded capture at a time and uses the detector's existing thresholds. Alerts are rule-based indicators of suspicious activity.

## Implementation

- `src/` — React and TypeScript UI; Recharts displays actual detector time-series data.
- `server/index.js` — Express API, upload handling, run status and Python execution.
- `server/data.js` — streams detector CSV outputs, builds bounded chart buckets and filters alerts.
- `server/report.js` — creates PDF reports with PDFKit.
- `analyze.py` — uses the existing Python capture preparation routines and detector CLI.
- `sample/` — small synthetic DNS capture and corresponding saved results from the project fixture generator.

The original detector CLI also works independently of the web dashboard.

## Live monitoring

1. Make Wireshark's `dumpcap` available. On Windows, install Wireshark with Npcap.
   On Linux and macOS, configure capture access according to the Wireshark installation
   for that platform. For a custom path, set `MININIDS_DUMPCAP` before starting the server.
2. Open **Live monitor** in the local dashboard. Select a local Ethernet-capable adapter,
   set the duration (5–300 seconds), and select **Start capture**.
3. Use **Stop capture** when done, then **Open saved results** to inspect alerts, filter
   evidence and export a PDF. Sessions also stop automatically at the duration or after
   250,000 packets. The dashboard handles one active analysis at a time.

The monitor requests non-promiscuous capture and an Ethernet link type. `dumpcap`
streams classic PCAP over a pipe to `mininids.live`. The engine writes its usual
analysis exports locally and the dashboard keeps the latest 60 traffic samples and 30
alerts in memory. The raw live PCAP is streamed without a separate capture file.
Drop counts and loss rate appear when the capture backend reports final counters.
Packet-to-alert latency uses the local capture timestamp and time of emission. It
includes buffering and processing and differs from incident onset delay.

The stream, start/stop flow, alert updates and result export were verified with a
local synthetic PCAP stream. Capture on a physical adapter still needs validation
on a machine with a supported capture driver and capture access.
