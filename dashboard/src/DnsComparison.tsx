import { useEffect, useState } from "react";
import { ArrowDownToLine } from "lucide-react";
import type { Metrics } from "./CourseEvaluation";
import { api, duration, fmt, percent } from "./shared";

const endpoint = "/api/evaluation/dns-comparison";

type AlertCounts = { true: number; false: number; unreviewed: number };
type Comparison = {
  captures: number;
  packets: number;
  dns: { before: Metrics; after: Metrics };
  rules: { rule: string; before: AlertCounts; after: AlertCounts }[];
  incidents: {
    id: string;
    resolver: string;
    client: string;
    before_delay_seconds: number | null;
    after_delay_seconds: number | null;
  }[];
};

const detected = (m: Metrics) =>
  `${m.true_positive_intervals} / ${m.reference_intervals}`;

export function DnsComparison() {
  const [data, setData] = useState<Comparison>();
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    api<Comparison>(endpoint, { signal: controller.signal })
      .then(setData)
      .catch((problem) => {
        if (!controller.signal.aborted) setError(problem.message);
      });
    return () => controller.abort();
  }, []);

  const rows = [
    ["False alerts", (m: Metrics) => fmt(m.false_alerts)],
    ["True alerts", (m: Metrics) => fmt(m.true_alerts)],
    ["Unreviewed alerts", (m: Metrics) => fmt(m.unreviewed_alerts)],
    ["Reviewed alert precision", (m: Metrics) => percent(m.precision_reviewed)],
    ["Detected incidents", detected],
    ["Incident recall", (m: Metrics) => percent(m.recall_incident_level)],
    [
      "Median detection delay",
      (m: Metrics) => duration(m.median_detection_delay_seconds),
    ],
  ] as const;
  return (
    <section
      className="panel evaluation-panel dns-comparison"
      id="dns-comparison"
    >
      <div className="panel-heading">
        <div>
          <h2>DNS detection before and after</h2>
          <p>
            Changes to DNS-2 and DNS-3 using the same reviewed incidents and
            thresholds.
          </p>
        </div>
        {data && (
          <a
            className="icon-button"
            href={endpoint}
            download="course-dns-comparison.json"
            aria-label="Download DNS comparison JSON"
          >
            <ArrowDownToLine size={17} />
          </a>
        )}
      </div>
      {!data && (
        <p className="evaluation-empty" role={error ? "alert" : "status"}>
          {error || "Loading DNS comparison…"}
        </p>
      )}
      {data && (
        <>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>DNS Spoofing metric</th>
                  <th>Before</th>
                  <th>After</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(([label, render]) => (
                  <tr key={label}>
                    <th scope="row">{label}</th>
                    <td>{render(data.dns.before)}</td>
                    <td>
                      <strong>{render(data.dns.after)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <details>
            <summary>Alert counts by DNS rule</summary>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>True before</th>
                    <th>True after</th>
                    <th>False before</th>
                    <th>False after</th>
                    <th>Unreviewed before</th>
                    <th>Unreviewed after</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rules.map(({ rule, before, after }) => (
                    <tr key={rule}>
                      <th scope="row">{rule}</th>
                      <td>{fmt(before.true)}</td>
                      <td>{fmt(after.true)}</td>
                      <td>{fmt(before.false)}</td>
                      <td>{fmt(after.false)}</td>
                      <td>{fmt(before.unreviewed)}</td>
                      <td>{fmt(after.unreviewed)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
          <details>
            <summary>Detection delay by reference incident</summary>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Resolver</th>
                    <th>Client</th>
                    <th>Before</th>
                    <th>After</th>
                  </tr>
                </thead>
                <tbody>
                  {data.incidents.map((incident) => (
                    <tr key={incident.id}>
                      <td>{incident.resolver}</td>
                      <td>{incident.client}</td>
                      <td>
                        {incident.before_delay_seconds === null
                          ? "Missed"
                          : duration(incident.before_delay_seconds)}
                      </td>
                      <td>
                        {incident.after_delay_seconds === null
                          ? "Missed"
                          : duration(incident.after_delay_seconds)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
          <p className="dns-comparison-scope">
            Both runs used {data.captures} course captures ({fmt(data.packets)}{" "}
            packets). The course captures also informed the rule change.
          </p>
        </>
      )}
    </section>
  );
}
