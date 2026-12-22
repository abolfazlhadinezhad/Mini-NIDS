import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowDownToLine,
  ChartNoAxesCombined,
  CheckCircle2,
  CircleHelp,
  Clock3,
  FlaskConical,
  LoaderCircle,
  Target,
} from "lucide-react";
import { api, duration, fmt, percent, utc } from "./shared";
import { DnsComparison } from "./DnsComparison";
import { SlowlorisResults } from "./SlowlorisResults";
import "./evaluation.css";

export type Metrics = {
  true_alerts: number;
  false_alerts: number;
  unreviewed_alerts: number;
  emitted_alerts: number;
  true_positive_intervals: number;
  false_negative_intervals: number;
  reference_intervals: number;
  precision_reviewed: number | null;
  precision_alert_level: number | null;
  precision_lower_bound: number | null;
  precision_upper_bound: number | null;
  reviewed_alert_coverage: number | null;
  recall_incident_level: number | null;
  median_detection_delay_seconds: number | null;
};

type Incident = {
  incident_id: string;
  attack: string;
  start: string;
  end: string;
  src: string | null;
  dst: string | null;
  evidence: string;
  first_frame: number;
  last_frame: number;
  observed_packets: number;
  detected: boolean;
  first_alert_timestamp: string | null;
  delay_seconds: number | null;
};

type Capture = {
  capture: string;
  file: string;
  scenario: string;
  packets: number;
  review_filter: string;
  metrics: Metrics;
  incidents: Incident[];
  false_alert_reasons: {
    attack: string;
    rule: string;
    reason: string;
    count: number;
  }[];
};

type Evaluation = {
  reference_tool: string;
  overall: Metrics;
  by_attack: Record<string, Metrics>;
  captures: Capture[];
  scan_threshold_sensitivity: (Metrics & { scan_ports: number })[];
  limitations: string[];
};

const attacks = ["ARP Spoofing", "Port Scan", "SYN Flood", "DNS Spoofing"];

function CourseMetrics({ data }: { data: Evaluation }) {
  const m = data.overall;
  const reviewed = m.true_alerts + m.false_alerts;
  return (
    <div className="evaluation-metrics">
      <article className="metric eval-card">
        <div className="metric-top">
          Incident recall{" "}
          <span className="metric-icon">
            <Target size={19} />
          </span>
        </div>
        <strong>{percent(m.recall_incident_level)}</strong>
        <small>
          {m.true_positive_intervals} of {m.reference_intervals} reviewed
          incidents detected
        </small>
      </article>
      <article className="metric eval-card">
        <div className="metric-top">
          Reviewed alert precision{" "}
          <span className="metric-icon">
            <ChartNoAxesCombined size={19} />
          </span>
        </div>
        <strong>{percent(m.precision_reviewed)}</strong>
        <small>
          {fmt(m.true_alerts)} true of {fmt(reviewed)} adjudicated alerts
        </small>
      </article>
      <article className="metric eval-card">
        <div className="metric-top">
          Alert review coverage{" "}
          <span className="metric-icon">
            <CheckCircle2 size={19} />
          </span>
        </div>
        <strong>{percent(m.reviewed_alert_coverage)}</strong>
        <small>
          {fmt(reviewed)} of {fmt(m.emitted_alerts)} emitted alerts reviewed
        </small>
      </article>
      <article className="metric eval-card metric-alert">
        <div className="metric-top">
          Missed incidents{" "}
          <span className="metric-icon">
            <AlertTriangle size={19} />
          </span>
        </div>
        <strong>{m.false_negative_intervals}</strong>
        <small>
          Of {m.reference_intervals} independently reviewed incidents
        </small>
      </article>
    </div>
  );
}

function AttackBreakdown({ data }: { data: Evaluation }) {
  const maxAlerts = Math.max(
    1,
    ...attacks.map((attack) => data.by_attack[attack].emitted_alerts),
  );
  return (
    <section className="evaluation-grid">
      <article className="panel evaluation-panel">
        <div className="panel-heading">
          <div>
            <h2>Alert outcomes by attack</h2>
            <p>Count of emitted rule alerts</p>
          </div>
        </div>
        <div className="evaluation-legend">
          <span>
            <i className="outcome-true" />
            True
          </span>
          <span>
            <i className="outcome-false" />
            False
          </span>
          <span>
            <i className="outcome-unknown" />
            Unreviewed
          </span>
        </div>
        <div className="outcome-list">
          {attacks.map((attack) => {
            const m = data.by_attack[attack];
            return (
              <div key={attack} className="outcome-row">
                <div>
                  <strong>{attack}</strong>
                  <span>{fmt(m.emitted_alerts)}</span>
                </div>
                <div
                  className="outcome-track"
                  aria-label={`${m.true_alerts} true, ${m.false_alerts} false, ${m.unreviewed_alerts} unresolved`}
                >
                  <div
                    title={`${m.true_alerts} true`}
                    className="outcome-true"
                    style={{ width: `${(m.true_alerts / maxAlerts) * 100}%` }}
                  />
                  <div
                    title={`${m.false_alerts} false`}
                    className="outcome-false"
                    style={{ width: `${(m.false_alerts / maxAlerts) * 100}%` }}
                  />
                  <div
                    title={`${m.unreviewed_alerts} unreviewed`}
                    className="outcome-unknown"
                    style={{
                      width: `${(m.unreviewed_alerts / maxAlerts) * 100}%`,
                    }}
                  />
                </div>
                <small>
                  {fmt(m.true_alerts)} true · {fmt(m.false_alerts)} false ·{" "}
                  {fmt(m.unreviewed_alerts)} unreviewed
                </small>
              </div>
            );
          })}
        </div>
      </article>
      <article className="panel evaluation-panel">
        <div className="panel-heading">
          <div>
            <h2>Incident detection</h2>
            <p>Matched independent reference intervals</p>
          </div>
          <Target size={19} className="muted" />
        </div>
        <div className="outcome-list incident-list">
          {attacks.map((attack) => {
            const m = data.by_attack[attack];
            return (
              <div key={attack} className="outcome-row">
                <div>
                  <strong>{attack}</strong>
                  <span>{percent(m.recall_incident_level)}</span>
                </div>
                <div className="outcome-track">
                  <div
                    className="outcome-true"
                    style={{
                      width: `${(m.recall_incident_level ?? 0) * 100}%`,
                    }}
                  />
                </div>
                <small>
                  {m.true_positive_intervals} detected ·{" "}
                  {m.false_negative_intervals} missed
                </small>
              </div>
            );
          })}
        </div>
      </article>
    </section>
  );
}

function AttackMetrics({ data }: { data: Evaluation }) {
  return (
    <section className="panel evaluation-panel">
      <div className="panel-heading">
        <div>
          <h2>Detection performance</h2>
          <p>Alert-level precision and incident-level recall</p>
        </div>
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Attack family</th>
              <th>True alerts</th>
              <th>False alerts</th>
              <th>Unreviewed</th>
              <th>Reviewed precision</th>
              <th>Recall</th>
              <th>Median delay</th>
            </tr>
          </thead>
          <tbody>
            {attacks.map((attack) => {
              const m = data.by_attack[attack];
              return (
                <tr key={attack}>
                  <td className="eval-name">{attack}</td>
                  <td className="positive-text">{fmt(m.true_alerts)}</td>
                  <td className="negative-text">{fmt(m.false_alerts)}</td>
                  <td>{fmt(m.unreviewed_alerts)}</td>
                  <td>{percent(m.precision_reviewed)}</td>
                  <td>{percent(m.recall_incident_level)}</td>
                  <td>{duration(m.median_detection_delay_seconds)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function CaptureResults({ data }: { data: Evaluation }) {
  return (
    <section className="panel evaluation-panel">
      <div className="panel-heading">
        <div>
          <h2>Baseline university capture results</h2>
          <p>
            {data.captures.length} original files ·{" "}
            {fmt(
              data.captures.reduce((sum, capture) => sum + capture.packets, 0),
            )}{" "}
            analyzed packets
          </p>
        </div>
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Capture / scenario</th>
              <th>Packets</th>
              <th>Alerts</th>
              <th>True</th>
              <th>False</th>
              <th>Unreviewed</th>
              <th>Incidents found</th>
            </tr>
          </thead>
          <tbody>
            {data.captures.map((capture) => {
              const m = capture.metrics;
              return (
                <tr key={capture.capture}>
                  <td>
                    <strong className="eval-name">{capture.file}</strong>
                    <small className="capture-scenario">
                      {capture.scenario}
                    </small>
                  </td>
                  <td>{fmt(capture.packets)}</td>
                  <td>{fmt(m.emitted_alerts)}</td>
                  <td className="positive-text">{fmt(m.true_alerts)}</td>
                  <td className="negative-text">{fmt(m.false_alerts)}</td>
                  <td>{fmt(m.unreviewed_alerts)}</td>
                  <td>
                    {m.reference_intervals
                      ? `${m.true_positive_intervals} / ${m.reference_intervals}`
                      : "—"}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function IncidentExplorer({ data }: { data: Evaluation }) {
  const [capture, setCapture] = useState("");
  const [status, setStatus] = useState("all");
  const incidents = data.captures
    .filter((item) => !capture || item.capture === capture)
    .flatMap((item) =>
      item.incidents.map((incident) => ({ ...incident, file: item.file })),
    )
    .filter(
      (incident) =>
        status === "all" || incident.detected === (status === "detected"),
    );
  return (
    <section className="panel evaluation-panel">
      <div className="panel-heading">
        <div>
          <h2>Reference incidents</h2>
          <p>
            Independent packet evidence and the first matching detector alert
          </p>
        </div>
        <span className="chart-unit">{incidents.length} incidents</span>
      </div>
      <div className="evaluation-filters">
        <label>
          Capture
          <select
            value={capture}
            onChange={(event) => setCapture(event.target.value)}
          >
            <option value="">All captures</option>
            {data.captures
              .filter((item) => item.incidents.length)
              .map((item) => (
                <option key={item.capture} value={item.capture}>
                  {item.file}
                </option>
              ))}
          </select>
        </label>
        <label>
          Outcome
          <select
            value={status}
            onChange={(event) => setStatus(event.target.value)}
          >
            <option value="all">All outcomes</option>
            <option value="detected">Detected</option>
            <option value="missed">Missed</option>
          </select>
        </label>
      </div>
      <div className="reference-list">
        {incidents.map((incident) => (
          <details className="reference-item" key={incident.incident_id}>
            <summary>
              <div>
                <strong>{incident.attack}</strong>
                <span className="capture-scenario">
                  {incident.file} · {incident.dst ?? "Any destination"}
                </span>
              </div>
              <span
                className={`incident-badge ${incident.detected ? "detected" : "missed"}`}
              >
                {incident.detected ? "Detected" : "Missed"}
              </span>
              <span className="reference-delay">
                {duration(incident.delay_seconds)}
              </span>
            </summary>
            <div className="reference-detail">
              <p>{incident.evidence}</p>
              <dl>
                <div>
                  <dt>First frame / last frame</dt>
                  <dd>
                    {fmt(incident.first_frame)} / {fmt(incident.last_frame)}
                  </dd>
                </div>
                <div>
                  <dt>Evidence packets</dt>
                  <dd>{fmt(incident.observed_packets)}</dd>
                </div>
                <div>
                  <dt>Source</dt>
                  <dd>{incident.src ?? "Any observed source"}</dd>
                </div>
                <div>
                  <dt>Target</dt>
                  <dd>{incident.dst ?? "Any"}</dd>
                </div>
                <div>
                  <dt>Start (UTC)</dt>
                  <dd>{utc(incident.start)}</dd>
                </div>
                <div>
                  <dt>End (UTC)</dt>
                  <dd>{utc(incident.end)}</dd>
                </div>
                <div>
                  <dt>First matching alert (UTC)</dt>
                  <dd>
                    {incident.first_alert_timestamp
                      ? utc(incident.first_alert_timestamp)
                      : "No matching alert"}
                  </dd>
                </div>
              </dl>
            </div>
          </details>
        ))}
        {!incidents.length && (
          <p className="evaluation-empty">No incidents match these filters.</p>
        )}
      </div>
    </section>
  );
}

function ThresholdReview({ data }: { data: Evaluation }) {
  return (
    <section className="panel evaluation-panel">
      <div className="panel-heading">
        <div>
          <h2>Port scan threshold sensitivity</h2>
          <p>Same reviewed incidents across three distinct-port thresholds</p>
        </div>
        <FlaskConical size={19} className="muted" />
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Threshold</th>
              <th>True alerts</th>
              <th>False alerts</th>
              <th>Unreviewed</th>
              <th>Incidents detected</th>
              <th>Recall</th>
            </tr>
          </thead>
          <tbody>
            {data.scan_threshold_sensitivity.map((item) => (
              <tr key={item.scan_ports}>
                <td>
                  {item.scan_ports} ports{" "}
                  {item.scan_ports === 20 && (
                    <span className="default-tag">Default</span>
                  )}
                </td>
                <td className="positive-text">{item.true_alerts}</td>
                <td className="negative-text">{item.false_alerts}</td>
                <td>{item.unreviewed_alerts}</td>
                <td>
                  {item.true_positive_intervals} / {item.reference_intervals}
                </td>
                <td>{percent(item.recall_incident_level)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function FalseAlertReview({ data }: { data: Evaluation }) {
  const reasons = data.captures.flatMap((capture) =>
    capture.false_alert_reasons.map((reason) => ({
      ...reason,
      file: capture.file,
    })),
  );
  return (
    <section className="panel evaluation-panel">
      <div className="panel-heading">
        <div>
          <h2>Reviewed false alerts</h2>
          <p>Packet evidence explaining incorrect classifications</p>
        </div>
        <AlertTriangle className="negative-text" size={19} />
      </div>
      <div className="false-reason-list">
        {reasons.map((reason, index) => (
          <div key={`${reason.file}-${reason.rule}-${index}`}>
            <div>
              <span className="rule-badge">{reason.rule}</span>{" "}
              <strong>{reason.file}</strong>
              <p>{reason.reason}</p>
            </div>
            <strong className="negative-text">{fmt(reason.count)}</strong>
          </div>
        ))}
      </div>
    </section>
  );
}

export function CourseEvaluation({ openSlowlorisAlerts, openHybrid }: {
  openSlowlorisAlerts: (runId: string, rule: string) => void;
  openHybrid: () => void;
}) {
  const [data, setData] = useState<Evaluation | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    api<Evaluation>("/api/evaluation", { signal: controller.signal })
      .then(setData)
      .catch((problem) => {
        if (!controller.signal.aborted) setError(problem.message);
      });
    return () => controller.abort();
  }, []);
  return (
    <main id="evaluation" className="content evaluation-content">
      <section className="page-heading">
        <div>
          <h1>Course evaluation</h1>
          <p>Historical rule evaluation before Hybrid V2.</p>
          <button className="forest-link" onClick={openHybrid}>View Hybrid V2.1 precision and false alerts →</button>
        </div>
        {data && (
          <a
            className="secondary-button report-button"
            href="/api/evaluation"
            download="course-accuracy.json"
          >
            <ArrowDownToLine size={17} />
            Download results
          </a>
        )}
      </section>
      {error && (
        <div className="error-message" role="alert">
          {error}
        </div>
      )}
      {!data && !error && (
        <section className="empty-panel">
          <LoaderCircle size={30} className="spin" />
          <h2>Loading course evaluation</h2>
        </section>
      )}
      {data && (
        <>
          <div className="evaluation-notice">
            <CircleHelp size={21} />
            <div>
              <strong>Partial independent reference review</strong>
              <p>
                {fmt(data.overall.unreviewed_alerts)} alerts remain unreviewed.
                Full alert precision is bounded by{" "}
                {percent(data.overall.precision_lower_bound)}–
                {percent(data.overall.precision_upper_bound)}. Recall measures
                the {data.overall.reference_intervals} reviewed incidents.
              </p>
            </div>
            <span>tshark evidence</span>
          </div>
          <DnsComparison />
          <SlowlorisResults openAlerts={openSlowlorisAlerts} />
          <CourseMetrics data={data} />
          <AttackBreakdown data={data} />
          <AttackMetrics data={data} />
          <CaptureResults data={data} />
          <ThresholdReview data={data} />
          <FalseAlertReview data={data} />
          <IncidentExplorer data={data} />
          <section className="panel evaluation-panel methodology-panel">
            <div className="panel-heading">
              <div>
                <h2>Evaluation method and scope</h2>
                <p>
                  Original capture hashes verified against reviewed and analyzed
                  inputs
                </p>
              </div>
              <Clock3 size={19} className="muted" />
            </div>
            <div className="methodology-content">
              <ul>
                {data.limitations.map((limit) => (
                  <li key={limit}>{limit}</li>
                ))}
              </ul>
              <p className="muted">Independent tool: {data.reference_tool}</p>
            </div>
          </section>
        </>
      )}
    </main>
  );
}
