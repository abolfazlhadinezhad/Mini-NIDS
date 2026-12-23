import { useEffect, useState } from "react";
import {
  ArrowDownToLine,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Search,
} from "lucide-react";
import { api, bytesLabel, fmt, percent, utc, type Run } from "./shared";
import { Modal } from "./Modal";
import { PacketReview, type Review } from "./PacketReview";
import "./anomaly.css";

type Incident = {
  id: string;
  attack: string;
  rules: boolean;
  model: boolean;
  matching_windows: number;
  previous_rules: boolean;
  previous_model: boolean;
  first_alert: string | null;
  arp_history: boolean;
  recovered: boolean;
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
  previous_flagged: number;
  previous_rule_alerts: number;
  baseline_rule_alerts: number;
};
type Metrics = {
  emitted_alerts: number;
  true_alerts: number;
  false_alerts: number;
  unreviewed_alerts: number;
  true_positive_intervals: number;
  reference_intervals: number;
  precision_reviewed: number | null;
  precision_lower_bound: number | null;
  precision_upper_bound: number | null;
};
type Comparison = {
  review?: Review;
  incidents: Incident[];
  overall: Coverage & {
    recovered: number;
    old_rules_v2: number;
    arp_recovered: number;
  };
  by_attack: Record<string, Coverage>;
  before: { overall: Coverage; by_attack: Record<string, Coverage> };
  rule_metrics: Metrics;
  precision: {
    baseline: Metrics;
    lost_incidents: string[];
    false_by_rule: Record<string, { before: number; after: number }>;
  };
  model: {
    trees: number;
    fit_windows: number;
    calibration_windows: number;
    threshold: number;
    protocol_thresholds: Record<string, number>;
    features: string[];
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
    decisions?: Record<string, number>;
  } | null;
  items: WindowRow[];
  total: number;
  limit: number;
};

function PrecisionPanel({ data }: { data: Comparison }) {
  // Both bars share one scale so removing alerts also shortens the total bar.
  const { baseline, false_by_rule, lost_incidents } = data.precision;
  const current = data.rule_metrics;
  const population = Math.max(
    1,
    baseline.emitted_alerts,
    current.emitted_alerts,
  );
  const series = [
    ["true_alerts", "Confirmed"],
    ["false_alerts", "False"],
    ["unreviewed_alerts", "Unreviewed"],
  ] as const;
  return (
    <section
      className="panel precision-panel"
      aria-label="Rule precision comparison"
    >
      <div className="panel-heading">
        <div>
          <h2>
            Original reference labels · {baseline.false_alerts} →{" "}
            {current.false_alerts} false alerts
          </h2>
          <p>
            Same seven captures and reviewed labels. Only the UDP scan and SYN
            flood rules changed.
          </p>
        </div>
        <strong className="retained-count">
          {current.true_positive_intervals} / {current.reference_intervals}{" "}
          incidents detected
        </strong>
      </div>
      <div className="precision-bars">
        {(
          [
            ["V2", baseline],
            ["V2.1", current],
          ] as const
        ).map(([label, row]) => (
          <div className="precision-row" key={label}>
            <strong>{label}</strong>
            <div className="precision-track" aria-hidden="true">
              {series.map(([key]) => (
                <span
                  key={key}
                  className={key}
                  style={{ width: (100 * row[key]) / population + "%" }}
                />
              ))}
            </div>
            <strong>{fmt(row.emitted_alerts)} alerts</strong>
          </div>
        ))}
        <div className="precision-legend">
          {series.map(([key, name]) => (
            <span key={key}>
              <i className={key} />
              {name}{" "}
              <strong>
                {baseline[key]} → {current[key]}
              </strong>
            </span>
          ))}
        </div>
      </div>
      <div className="forest-findings">
        <div>
          <strong>
            Reviewed precision · {percent(baseline.precision_reviewed)} →{" "}
            {percent(current.precision_reviewed)}
          </strong>
          <p>
            The original labels omit {current.unreviewed_alerts} alerts. Full
            precision under those labels ranges from{" "}
            {percent(current.precision_lower_bound)} to{" "}
            {percent(current.precision_upper_bound)}.
          </p>
        </div>
        <div>
          <strong>
            Incident coverage · {baseline.true_positive_intervals}/
            {baseline.reference_intervals} → {current.true_positive_intervals}/
            {current.reference_intervals}
          </strong>
          <p>
            {lost_incidents.length} previously detected incidents lost. These
            captures informed tuning. Model flags are unchanged and counted
            separately.
          </p>
        </div>
      </div>
      <details>
        <summary>False alerts by rule</summary>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Rule</th>
                <th>Before</th>
                <th>After</th>
                <th>Change</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(false_by_rule).map(([rule, counts]) => (
                <tr key={rule}>
                  <td>{rule}</td>
                  <td>{counts.before}</td>
                  <td>{counts.after}</td>
                  <td>
                    {rule === "SCAN-UDP"
                      ? "Recognize truncated DNS replies"
                      : rule === "SYN-1"
                        ? "Account for refused connections across many ports"
                        : "Unchanged"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  );
}

function ComparisonPanel({ data }: { data: Comparison }) {
  const { model, overall, incidents, before } = data;
  const test = data.captures.find(
    (item) => item.capture === data.benign_test.capture,
  )!;
  const [detail, setDetail] = useState<Incident>();
  const methods: [string, string, number, (i: Incident) => boolean][] = [
    ["Model V1", "model", before.overall.model, (i) => i.previous_model],
    ["Model V2", "model", overall.model, (i) => i.model],
    ["Rules V1", "rules", before.overall.rules, (i) => i.previous_rules],
    ["Rules + ARP-2", "rules", overall.rules, (i) => i.rules],
    [
      "Combined V1",
      "combined",
      before.overall.combined,
      (i) => i.previous_model || i.previous_rules,
    ],
    ["Hybrid V2.1", "combined", overall.combined, (i) => i.model || i.rules],
  ];
  return (
    <section className="panel forest-comparison">
      <div className="panel-heading">
        <div>
          <h2>
            V1 to current · {before.overall.combined} → {overall.combined} of{" "}
            {overall.references} incidents
          </h2>
          <p>
            Each column is one incident. Select a square to inspect the match.
            Outlines mark newly covered incidents.
          </p>
        </div>
      </div>
      <div className="forest-matrix">
        {methods.map(([label, kind, total, match]) => (
          <div className={`forest-row forest-${kind}`} key={label}>
            <strong>{label}</strong>
            <div className="forest-cells">
              {incidents.map((incident) => {
                const hit = match(incident);
                const recovered = incident.recovered && label === "Hybrid V2.1";
                const description = `${incident.attack} · ${incident.id} · ${label} · ${hit ? "Covered" : "Missed"}${recovered ? " · Newly covered" : ""}`;
                return (
                  <button
                    key={incident.id}
                    className={
                      recovered ? "covered recovered" : hit ? "covered" : ""
                    }
                    aria-label={description}
                    title={description}
                    onClick={() => setDetail(incident)}
                  />
                );
              })}
            </div>
            <span>
              {total} / {overall.references}
            </span>
            <strong>{percent(total / overall.references)}</strong>
          </div>
        ))}
      </div>
      <div className="forest-findings">
        <div>
          <strong>
            ARP-2 detected {overall.arp_recovered} previously missed incidents
          </strong>
          <p>
            With the original rules, V2 model flags would cover{" "}
            {overall.old_rules_v2} of {overall.references} for review. After
            ARP-2, the model adds {overall.model_only} unique incidents.
          </p>
        </div>
        <div>
          <strong>
            {test.previous_flagged} → {test.flagged} flags on {test.file}
          </strong>
          <p>
            {fmt(test.windows)} windows in{" "}
            {(data.benign_test.duration_seconds / 60).toFixed(1)} minutes ·{" "}
            {test.rule_alerts} rule alerts. Model flags indicate unusual
            activity and need review.
          </p>
        </div>
      </div>
      <p className="forest-note">
        Incident coverage measures recall on partial labels. Slowloris has no
        reviewed intervals.
      </p>
      <details>
        <summary>Coverage by attack family and evaluation method</summary>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Family</th>
                <th>Reviewed</th>
                <th>Model V1 → V2</th>
                <th>Rules V1 → V2.1</th>
                <th>Combined V1 → V2.1</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(data.by_attack).map(([name, row]) => (
                <tr key={name}>
                  <td>{name}</td>
                  <td>{row.references}</td>
                  {(["model", "rules", "combined"] as const).map((key) => (
                    <td key={key}>
                      {before.by_attack[name][key]} → {row[key]}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="forest-note">
          {model.trees} trees use {model.features.length} features. The first{" "}
          {fmt(model.fit_windows)} windows of benign1 trained the forest. The
          next {fmt(model.calibration_windows)} provided calibration scores.
          Protocol cutoffs use the higher {percent(model.quantile)} quantile of
          the two periods when both have at least 256 windows.{" "}
          {Object.entries(model.protocol_thresholds)
            .map(([key, value]) => key + " " + value.toFixed(5))
            .join(" · ")}
          {" · "}Fallback {model.threshold.toFixed(5)}.
        </p>
        <p className="forest-note">
          Model overlap requires matching endpoints, protocol and time. It does
          not identify an attack type. Earlier misses and benign2 results
          informed development. An independent test would require new traffic.
        </p>
      </details>
      {detail && (
        <Modal title={detail.attack} onClose={() => setDetail(undefined)}>
          <p className="muted">
            {detail.id}
            {detail.recovered && " · Newly covered"}
          </p>
          <dl className="detail-grid">
            <div>
              <dt>Rules V1</dt>
              <dd>{detail.previous_rules ? "Detected" : "Missed"}</dd>
            </div>
            <div>
              <dt>Rules V2.1</dt>
              <dd>
                {detail.arp_history
                  ? "Detected by ARP-2"
                  : detail.rules
                    ? "Detected"
                    : "Missed"}
              </dd>
            </div>
            <div>
              <dt>Model overlap V1</dt>
              <dd>{detail.previous_model ? "Yes" : "No"}</dd>
            </div>
            <div>
              <dt>Model overlap V2</dt>
              <dd>{detail.matching_windows} windows</dd>
            </div>
            {detail.first_alert && (
              <div>
                <dt>First rule alert (UTC)</dt>
                <dd>{utc(detail.first_alert)}</dd>
              </div>
            )}
          </dl>
        </Modal>
      )}
    </section>
  );
}

function WindowExplorer({ run }: { run: Run }) {
  // Hybrid includes rule-only rows. Model mode shows just the flagged windows.
  const [mode, setMode] = useState("hybrid");
  const [result, setResult] = useState<WindowPage>();
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [detail, setDetail] = useState<WindowRow>();
  useEffect(() => {
    const controller = new AbortController();
    setResult(undefined);
    setError("");
    const params = new URLSearchParams({ page: String(page), search, mode });
    const timer = window.setTimeout(() => {
      api<WindowPage>(`/api/runs/${run.id}/anomalies?${params}`, {
        signal: controller.signal,
      })
        .then(setResult)
        .catch((failure) => {
          if (!controller.signal.aborted) setError(failure.message);
        });
    }, 140);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [run.id, page, search, mode]);

  if (error)
    return (
      <p className="error-message" role="alert">
        {error}
      </p>
    );
  if (result && !result.summary) {
    return (
      <p className="forest-note">
        This analysis predates the model. Upload the capture again to score it.
      </p>
    );
  }
  const summary = result?.summary;
  return (
    <>
      <div className="forest-controls">
        <div aria-live="polite">
          {summary && (
            <>
              <strong>
                Model flagged {fmt(summary.flagged)} of {fmt(summary.windows)}{" "}
                windows
              </strong>
              <p>
                {summary.decisions
                  ? `${fmt(summary.decisions.rule ?? 0)} rule only · ${fmt(summary.decisions.corroborated ?? 0)} both · ${fmt(summary.decisions.review ?? 0)} model only`
                  : `V1 cutoff ${summary.threshold.toFixed(5)}`}{" "}
                · 30-second windows
              </p>
            </>
          )}
        </div>
        {summary?.decisions && (
          <select
            aria-label="Window source"
            value={mode}
            onChange={(event) => {
              setMode(event.target.value);
              setPage(1);
              setSearch("");
            }}
          >
            <option value="hybrid">Hybrid decisions</option>
            <option value="model">Model flags only</option>
          </select>
        )}
        <label className="search-input">
          <Search size={16} />
          <input
            aria-label="Search windows by address, protocol, decision or rule"
            placeholder={
              mode === "hybrid" && summary?.decisions
                ? "Address, protocol or rule"
                : "Address or protocol"
            }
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
              <th>Start (UTC)</th>
              <th>Protocol</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Decision</th>
              <th>Score / cutoff</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {result?.items.map((item, index) => (
              <tr key={index}>
                <td className="timestamp">{utc(item.start).slice(0, 19)}</td>
                <td>{item.protocol}</td>
                <td>{item.src}</td>
                <td>{item.dst}</td>
                <td>
                  {!item.decision
                    ? "Model flag"
                    : item.decision === "corroborated"
                      ? "Both"
                      : item.decision === "rule"
                        ? "Rule"
                        : "Review"}
                  {item.rules && <div className="muted">{item.rules}</div>}
                </td>
                <td>
                  <strong>{Number(item.score).toFixed(5)}</strong> /{" "}
                  {Number(item.threshold ?? summary?.threshold).toFixed(5)}
                </td>
                <td>
                  <button
                    className="icon-button details-button"
                    aria-label={`Inspect ${item.protocol} window from ${item.src}`}
                    onClick={() => setDetail(item)}
                  >
                    <ArrowRight size={17} />
                  </button>
                </td>
              </tr>
            ))}
            {!result?.items.length && (
              <tr>
                <td className="table-empty" colSpan={7}>
                  {!result
                    ? "Loading…"
                    : search
                      ? "No matching windows."
                      : "No windows to review."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {result && result.total > result.limit && (
        <div className="table-footer">
          <span>{fmt(result.total)} matching windows</span>
          <div className="pagination">
            <button
              className="icon-button"
              disabled={page === 1}
              aria-label="Previous windows"
              onClick={() => setPage(page - 1)}
            >
              <ChevronLeft size={17} />
            </button>
            <span>Page {page}</span>
            <button
              className="icon-button"
              disabled={page * result.limit >= result.total}
              aria-label="Next windows"
              onClick={() => setPage(page + 1)}
            >
              <ChevronRight size={17} />
            </button>
          </div>
        </div>
      )}
      {detail && (
        <Modal title="Window evidence" onClose={() => setDetail(undefined)}>
          <strong>
            {detail.src} → {detail.dst} · {detail.protocol}
          </strong>
          <p className="muted">
            {utc(detail.start)} UTC · VLAN {detail.vlan || "untagged"}
          </p>
          <dl className="detail-grid">
            {[
              ["Anomaly score", Number(detail.score).toFixed(6)],
              [
                "Score cutoff",
                Number(detail.threshold ?? summary?.threshold).toFixed(6),
              ],
              ...(detail.decision
                ? [
                    ["Decision", detail.decision],
                    ["Rules", detail.rules || "None"],
                  ]
                : []),
              ["Packets", fmt(Number(detail.packets))],
              ["Traffic", bytesLabel(Number(detail.wire_bytes))],
              ["Mean packet size", bytesLabel(Number(detail.mean_size))],
              ["Source ports", detail.source_ports],
              ["Destination ports", detail.destination_ports],
              ["SYN attempts", detail.syn_attempts],
              ["Resets", detail.resets],
              ["DNS responses", detail.dns_responses],
              ["ARP replies", detail.arp_replies],
              ...(detail.threshold
                ? [
                    ["Mean gap (ms)", Number(detail.mean_gap_ms).toFixed(2)],
                    [
                      "Max flow age (ms)",
                      Number(detail.max_flow_age_ms).toFixed(2),
                    ],
                    ["Handshakes", detail.handshakes],
                    [
                      "Completion ratio",
                      percent(Number(detail.completion_ratio)),
                    ],
                    ["Partial HTTP segments", detail.incomplete_http_segments],
                    ["DNS answer changes", detail.dns_answer_changes],
                    ["Unsolicited replies", detail.unsolicited_replies],
                    ["MAC changes", detail.mac_changes],
                    ["Mapping observations", detail.max_mapping_observations],
                    ["Conflicts in 60s", detail.max_conflicts_60s],
                  ]
                : []),
            ].map(([label, value]) => (
              <div key={label}>
                <dt>{label}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
          <p className="muted">
            Higher scores indicate more unusual activity. Port counts are capped
            at 1,024.
          </p>
        </Modal>
      )}
    </>
  );
}

export function AnomalyDetection({
  runs,
  selected,
  selectRun,
}: {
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
      .then((result) => {
        if (!result.precision)
          throw new Error(
            "Restart the dashboard server to load the updated rule comparison.",
          );
        setComparison(result);
      })
      .catch((failure) => {
        if (!controller.signal.aborted) setError(failure.message);
      });
    return () => controller.abort();
  }, []);
  return (
    <main id="anomalies" className="content forest">
      <section className="page-heading">
        <div>
          <h1>Hybrid detection</h1>
          <p>
            Hybrid V2.1 · Rule precision and Isolation Forest coverage on
            university traffic.
          </p>
        </div>
        {comparison && (
          <a
            className="secondary-button"
            href="/api/evaluation/anomaly/report"
            download
          >
            <ArrowDownToLine size={17} /> Comparison PDF
          </a>
        )}
      </section>
      {error && (
        <div className="error-message" role="alert">
          {error}
        </div>
      )}
      {comparison?.review && <PacketReview review={comparison.review} />}
      {comparison && !comparison.review && (
        <p role="alert">Restart the local API to load packet evidence.</p>
      )}
      {comparison ? (
        <>
          <PrecisionPanel data={comparison} />
          <ComparisonPanel data={comparison} />
        </>
      ) : (
        !error && <p role="status">Loading comparison…</p>
      )}
      <section className="panel" id="flagged-windows">
        <div className="panel-heading">
          <h2>Window explorer</h2>
          <select
            aria-label="Capture for anomaly review"
            value={selected}
            onChange={(event) => selectRun(event.target.value)}
          >
            {runs.map((item) => (
              <option
                key={item.id}
                value={item.id}
                disabled={item.status !== "complete"}
              >
                {item.name}
              </option>
            ))}
          </select>
        </div>
        {run?.status === "complete" ? (
          <WindowExplorer key={run.id} run={run} />
        ) : (
          <p className="forest-note">Select a completed capture.</p>
        )}
      </section>
      {comparison && (
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>All university captures</h2>
              <p>
                Rule alerts count emitted warnings. Model flags count unusual
                traffic windows.
              </p>
            </div>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Capture</th>
                  <th>Rule alerts V1 → V2 → V2.1</th>
                  <th>Windows</th>
                  <th>Flags V1 → V2</th>
                </tr>
              </thead>
              <tbody>
                {comparison.captures.map((item) => (
                  <tr key={item.capture}>
                    <td>{item.file}</td>
                    <td>
                      {fmt(item.previous_rule_alerts)} →{" "}
                      {fmt(item.baseline_rule_alerts)} → {fmt(item.rule_alerts)}
                    </td>
                    <td>{fmt(item.windows)}</td>
                    <td>
                      {fmt(item.previous_flagged)} →{" "}
                      <strong>{fmt(item.flagged)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <th>Total</th>
                  <th>
                    {fmt(
                      comparison.captures.reduce(
                        (n, c) => n + c.previous_rule_alerts,
                        0,
                      ),
                    )}{" "}
                    → {fmt(comparison.precision.baseline.emitted_alerts)} →{" "}
                    {fmt(comparison.rule_metrics.emitted_alerts)}
                  </th>
                  <th>
                    {fmt(
                      comparison.captures.reduce((n, c) => n + c.windows, 0),
                    )}
                  </th>
                  <th>
                    {fmt(
                      comparison.captures.reduce(
                        (n, c) => n + c.previous_flagged,
                        0,
                      ),
                    )}{" "}
                    →{" "}
                    {fmt(
                      comparison.captures.reduce((n, c) => n + c.flagged, 0),
                    )}
                  </th>
                </tr>
              </tfoot>
            </table>
          </div>
        </section>
      )}
    </main>
  );
}
