import { useEffect, useState } from "react";
import {
  ArrowDownToLine, ArrowRight, ChevronLeft, ChevronRight, Search,
} from "lucide-react";
import { api, bytesLabel, fmt, percent, utc, type Run } from "./shared";
import { Modal } from "./Modal";
import "./anomaly.css";

type Incident = {
  id: string;
  attack: string;
  rules: boolean;
  model: boolean;
  matching_windows: number;
};
type Coverage = {
  references: number;
  rules: number;
  model: number;
  combined: number;
  model_only: number;
};
type Capture = {
  capture: string;
  file: string;
  windows: number;
  flagged: number;
  rule_alerts: number;
};
type Comparison = {
  incidents: Incident[];
  overall: Coverage;
  by_attack: Record<string, Coverage>;
  model: {
    trees: number;
    fit_windows: number;
    calibration_windows: number;
    threshold: number;
    quantile: number;
  };
  captures: Capture[];
  benign_test: Capture & { flagged_per_hour: number; duration_seconds: number };
};
type WindowRow = Record<string, string>;
type WindowPage = {
  summary: {
    windows: number;
    flagged: number;
    threshold: number;
    late_packets: number;
    overflow_packets: number;
  } | null;
  items: WindowRow[];
  total: number;
  limit: number;
};

const methods = [
  ["rules", "Rules"],
  ["model", "Isolation Forest"],
  ["combined", "Either method"],
] as const;

function ComparisonPanel({ data }: { data: Comparison }) {
  const { model, overall, incidents, benign_test: test } = data;
  const [detail, setDetail] = useState<Incident>();
  return (
    <section className="panel forest-comparison">
      <div className="panel-heading">
        <div>
          <h2>Coverage of {overall.references} reviewed incidents</h2>
          <p>Each column is one incident. Select a square to see the evidence.</p>
        </div>
      </div>
      <div className="forest-matrix">
        {methods.map(([key, label]) => (
          <div className={`forest-row forest-${key}`} key={key}>
            <strong>{label}</strong>
            <div className="forest-cells">
              {incidents.map((incident) => {
                const hit = key === "combined"
                  ? incident.rules || incident.model
                  : incident[key];
                const description = `${incident.attack} · ${incident.id} · ${label} · ${hit ? "Covered" : "Missed"}`;
                return (
                  <button
                    key={incident.id}
                    className={hit ? "covered" : ""}
                    aria-label={description}
                    title={description}
                    onClick={() => setDetail(incident)}
                  />
                );
              })}
            </div>
            <span>{overall[key]} / {overall.references}</span>
            <strong>{percent(overall[key] / overall.references)}</strong>
          </div>
        ))}
      </div>
      <div className="forest-findings">
        <div>
          <strong>{overall.model_only} additional incidents</strong>
          <p>Flagged windows overlapped {overall.model} reviewed incidents.
            Rules already covered {overall.model - overall.model_only} of them.</p>
        </div>
        <div>
          <strong>{test.flagged} flagged windows in benign traffic</strong>
          <p>{test.file} · {(test.duration_seconds / 60).toFixed(1)} min ·{" "}
            {test.flagged_per_hour.toFixed(1)} windows/hour · {test.rule_alerts} rule alerts</p>
        </div>
      </div>
      <details>
        <summary>Coverage by attack family and evaluation method</summary>
        <div className="table-scroll">
          <table>
            <thead>
              <tr><th>Family</th><th>Reviewed</th><th>Rules</th><th>Model</th><th>Either</th></tr>
            </thead>
            <tbody>
              {Object.entries(data.by_attack).map(([name, row]) => (
                <tr key={name}>
                  <td>{name}</td><td>{row.references}</td><td>{row.rules}</td>
                  <td>{row.model}</td><td>{row.combined}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="forest-note">
          We trained {model.trees} trees on {fmt(model.fit_windows)} windows from
          benign1 and calibrated the {percent(model.quantile)} cutoff on the next{" "}
          {fmt(model.calibration_windows)} windows. The model flags scores above{" "}
          {model.threshold.toFixed(5)}. We reserved benign2 for testing.
        </p>
        <p className="forest-note">
          Overlap requires matching endpoints, protocol and time. A window can
          coincide with an incident without identifying the attack. Slowloris
          has no reviewed reference intervals.
        </p>
      </details>
      {detail && (
        <Modal title={detail.attack} onClose={() => setDetail(undefined)}>
          <p className="muted">{detail.id}</p>
          <dl className="detail-grid">
            <div><dt>Rule detection</dt><dd>{detail.rules ? "Detected" : "Missed"}</dd></div>
            <div><dt>Model overlap</dt><dd>{detail.matching_windows} windows</dd></div>
          </dl>
        </Modal>
      )}
    </section>
  );
}

function WindowExplorer({ run }: { run: Run }) {
  const [result, setResult] = useState<WindowPage>();
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [detail, setDetail] = useState<WindowRow>();
  useEffect(() => {
    const controller = new AbortController();
    setResult(undefined);
    setError("");
    const params = new URLSearchParams({ page: String(page), search });
    const timer = window.setTimeout(() => {
      api<WindowPage>(`/api/runs/${run.id}/anomalies?${params}`, { signal: controller.signal })
        .then(setResult)
        .catch((failure) => {
          if (!controller.signal.aborted) setError(failure.message);
        });
    }, 140);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [run.id, page, search]);

  if (error) return <p className="error-message" role="alert">{error}</p>;
  if (result && !result.summary) {
    return <p className="forest-note">This analysis predates the model. Upload the capture again to score it.</p>;
  }
  const summary = result?.summary;
  return (
    <>
      <div className="forest-controls">
        <div aria-live="polite">
          {summary && (
            <>
              <strong>{fmt(summary.flagged)} of {fmt(summary.windows)} windows flagged</strong>
              <p>Score above {summary.threshold.toFixed(5)} · 30-second UTC windows</p>
            </>
          )}
        </div>
        <label className="search-input">
          <Search size={16} />
          <input
            aria-label="Search anomalies by address or protocol"
            placeholder="Address or protocol"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
          />
        </label>
      </div>
      {summary && summary.late_packets + summary.overflow_packets > 0 && (
        <p className="forest-note">
          Excluded {fmt(summary.late_packets)} late packets and{" "}
          {fmt(summary.overflow_packets)} packets over capacity.
        </p>
      )}
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Start (UTC)</th><th>Protocol</th><th>Source</th>
              <th>Destination</th><th>Score</th><th>Details</th>
            </tr>
          </thead>
          <tbody>
            {result?.items.map((item, index) => (
              <tr key={index}>
                <td className="timestamp">{utc(item.start).slice(0, 19)}</td>
                <td>{item.protocol}</td><td>{item.src}</td><td>{item.dst}</td>
                <td><strong>{Number(item.score).toFixed(5)}</strong></td>
                <td>
                  <button className="icon-button details-button"
                    aria-label={`Inspect ${item.protocol} window from ${item.src}`}
                    onClick={() => setDetail(item)}>
                    <ArrowRight size={17} />
                  </button>
                </td>
              </tr>
            ))}
            {!result?.items.length && (
              <tr><td className="table-empty" colSpan={6}>
                {!result ? "Loading…" : search ? "No matching windows." : "No windows crossed the cutoff."}
              </td></tr>
            )}
          </tbody>
        </table>
      </div>
      {result && result.total > result.limit && (
        <div className="table-footer">
          <span>{fmt(result.total)} matching windows</span>
          <div className="pagination">
            <button className="icon-button" disabled={page === 1}
              aria-label="Previous windows" onClick={() => setPage(page - 1)}>
              <ChevronLeft size={17} />
            </button>
            <span>Page {page}</span>
            <button className="icon-button" disabled={page * result.limit >= result.total}
              aria-label="Next windows" onClick={() => setPage(page + 1)}>
              <ChevronRight size={17} />
            </button>
          </div>
        </div>
      )}
      {detail && (
        <Modal title="Anomaly evidence" onClose={() => setDetail(undefined)}>
          <strong>{detail.src} → {detail.dst} · {detail.protocol}</strong>
          <p className="muted">{utc(detail.start)} UTC · VLAN {detail.vlan || "untagged"}</p>
          <dl className="detail-grid">
            {[
              ["Anomaly score", Number(detail.score).toFixed(6)],
              ["Packets", fmt(Number(detail.packets))],
              ["Traffic", bytesLabel(Number(detail.wire_bytes))],
              ["Mean packet size", bytesLabel(Number(detail.mean_size))],
              ["Source ports", detail.source_ports],
              ["Destination ports", detail.destination_ports],
              ["SYN attempts", detail.syn_attempts], ["Resets", detail.resets],
              ["DNS responses", detail.dns_responses], ["ARP replies", detail.arp_replies],
            ].map(([label, value]) => (
              <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
            ))}
          </dl>
          <p className="muted">Higher scores indicate more unusual activity. Port counts are capped at 1,024.</p>
        </Modal>
      )}
    </>
  );
}

export function AnomalyDetection({ runs, selected, selectRun }: {
  runs: Run[];
  selected: string;
  selectRun: (id: string) => void;
}) {
  const [comparison, setComparison] = useState<Comparison>();
  const [error, setError] = useState("");
  const run = runs.find((item) => item.id === selected);
  useEffect(() => {
    const controller = new AbortController();
    api<Comparison>("/api/evaluation/anomaly", { signal: controller.signal })
      .then(setComparison)
      .catch((failure) => {
        if (!controller.signal.aborted) setError(failure.message);
      });
    return () => controller.abort();
  }, []);
  return (
    <main id="anomalies" className="content forest">
      <section className="page-heading">
        <div>
          <h1>Anomaly detection</h1>
          <p>Isolation Forest and rule results on the university captures.</p>
        </div>
        {comparison && (
          <a className="secondary-button" href="/api/evaluation/anomaly/report" download>
            <ArrowDownToLine size={17} /> Comparison PDF
          </a>
        )}
      </section>
      {error && <div className="error-message" role="alert">{error}</div>}
      {comparison ? <ComparisonPanel data={comparison} />
        : !error && <p role="status">Loading comparison…</p>}
      <section className="panel" id="flagged-windows">
        <div className="panel-heading">
          <h2>Flagged windows</h2>
          <select aria-label="Capture for anomaly review" value={selected}
            onChange={(event) => selectRun(event.target.value)}>
            {runs.map((item) => (
              <option key={item.id} value={item.id} disabled={item.status !== "complete"}>
                {item.name}
              </option>
            ))}
          </select>
        </div>
        {run?.status === "complete" ? <WindowExplorer key={run.id} run={run} />
          : <p className="forest-note">Select a completed capture.</p>}
      </section>
      {comparison && (
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>All university captures</h2>
              <p>Rule alerts count emitted warnings. Model flags count unusual traffic windows.</p>
            </div>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr><th>Capture</th><th>Rule alerts</th><th>Windows</th><th>Flagged</th></tr>
              </thead>
              <tbody>
                {comparison.captures.map((item) => (
                  <tr key={item.capture}>
                    <td>{item.file}</td>
                    <td>{fmt(item.rule_alerts)}</td>
                    <td>{fmt(item.windows)}</td>
                    <td><strong>{fmt(item.flagged)}</strong></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </main>
  );
}
