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

1. Choose an existing capture using the selector. A synthetic DNS capture is bundled with the dashboard. For university captures the server uses completed reruns in `outputs/course-dns-precision-final/analysis/` when available, with `outputs/course-final-2026-12-13/analysis/` as a fallback.
2. Select **New analysis** to upload a PCAP or PCAPNG (maximum 1 GiB). The server prepares the capture, runs the Python detector in a subprocess and displays results when it completes.
3. Use **Alert explorer** to search the alert fields and evidence, filter by attack type or detection rule, and view detailed evidence. Pagination applies to the complete matching set.
4. Select **Export PDF** to download a capture summary with packet and protocol statistics, a traffic chart, rule counts and every alert matching the current filters, including alerts on other pages.
5. Select **Course evaluation** to see the DNS before-and-after comparison, independent packet review, metrics by capture and attack, threshold comparison, and incident evidence. The page uses the checked-in results and supports JSON download.

Each uploaded analysis writes its results to `outputs/dashboard/runs/<id>/results/` for later review. Uploads are temporary, and retained results can include large flow and DNS exports. The original capture on the user's computer is unaffected. The dashboard runs one uploaded capture at a time and uses the detector's existing thresholds. Alerts are rule-based indicators of suspicious activity.

## Implementation

- `src/` — React and TypeScript UI; Recharts displays actual detector time-series data.
- `server/index.js` — Express API, upload handling, run status and Python execution.
- `server/data.js` — streams detector CSV outputs, builds bounded chart buckets and filters alerts.
- `server/report.js` — creates PDF reports with PDFKit.
- `analyze.py` — uses the existing Python capture preparation routines and detector CLI.
- `sample/` — small synthetic DNS capture and corresponding saved results from the project fixture generator.

The original detector CLI also works independently of the web dashboard.
