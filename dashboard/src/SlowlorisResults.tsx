import { useEffect, useState } from "react";
import { ArrowDownToLine } from "lucide-react";
import { api, fmt, utc } from "./shared";

type Results = {
  rule: string;
  alert_run_id: string | null;
  captures: {
    capture: string;
    file: string;
    packets: number;
    http_alerts: number;
    first_alert_timestamp: string | null;
    max_concurrent_incomplete_headers_in_alerts: number | null;
  }[];
};

export function SlowlorisResults({
  openAlerts,
}: {
  openAlerts: (runId: string, rule: string) => void;
}) {
  const [results, setResults] = useState<Results>();
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    api<Results>("/api/evaluation/slowloris", { signal: controller.signal })
      .then(setResults)
      .catch((problem) => {
        if (!controller.signal.aborted) setError(problem.message);
      });
    return () => controller.abort();
  }, []);
  const target = results?.captures.find(({ capture }) => capture === "slowloris");
  const runId = results?.alert_run_id;

  return (
    <section className="panel evaluation-panel" id="slowloris-results">
      <div className="panel-heading">
        <div>
          <h2>Slowloris detection</h2>
          <p>
            Alert counts from the university captures. Measuring precision and
            recall requires labeled incidents and adjudicated alerts.
          </p>
        </div>
        {results && (
          <a
            className="icon-button"
            href="/api/evaluation/slowloris"
            download="course-slowloris.json"
            aria-label="Download Slowloris results JSON"
          >
            <ArrowDownToLine size={17} />
          </a>
        )}
      </div>
      {!results && (
        <p className="evaluation-empty" role={error ? "alert" : "status"}>
          {error || "Loading Slowloris results…"}
        </p>
      )}
      {results && (
        <>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Capture</th>
                  <th scope="col">Packets</th>
                  <th scope="col">HTTP-1 alerts</th>
                </tr>
              </thead>
              <tbody>
                {results.captures.map((item) => (
                  <tr key={item.capture}>
                    <th scope="row">{item.file}</th>
                    <td>{fmt(item.packets)}</td>
                    <td>{fmt(item.http_alerts)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {(target?.first_alert_timestamp || runId) && (
            <div className="methodology-content">
              {target?.first_alert_timestamp && (
                <p className="muted">
                  First alert {utc(target.first_alert_timestamp)} ·{" "}
                  Peak of {target.max_concurrent_incomplete_headers_in_alerts}{" "}
                  concurrent incomplete headers in the recorded alerts
                </p>
              )}
              {runId && (
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => openAlerts(runId, results.rule)}
                >
                  View Slowloris alerts
                </button>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
