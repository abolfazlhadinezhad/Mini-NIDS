import { useEffect, useState } from "react";
import { Activity, CircleStop, Play, Radio, RefreshCw } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, bytesLabel, fmt, percent, utc } from "./shared";
import "./live.css";

type Adapter = { id: string; label: string };
type InterfaceList = { interfaces: Adapter[]; error: string | null };
type Progress = {
  anomalies?: number;
  hybridWindows?: number;
  packets: number;
  wireBytes: number;
  alerts: number;
  packetsPerSecond: number;
};
type LiveAlert = {
  timestamp: string;
  rule_id: string;
  attack: string;
  src: string;
  dst: string;
};
type Session = {
  id: string;
  interfaceLabel: string;
  status:
    | "starting"
    | "running"
    | "stopping"
    | "stopped"
    | "complete"
    | "failed";
  progress: Progress;
  samples: (Progress & { elapsedSeconds: number })[];
  alerts: LiveAlert[];
  captureDrops: number | null;
  dropRate: number | null;
  meanLatencyMs: number | null;
  error?: string;
};

export function LiveMonitor({
  onResults,
}: {
  onResults: (id: string) => Promise<void>;
}) {
  const [interfaces, setInterfaces] = useState<InterfaceList>();
  const [adapter, setAdapter] = useState("");
  const [duration, setDuration] = useState("30");
  const [session, setSession] = useState<Session | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [statusError, setStatusError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const active =
    session && ["starting", "running", "stopping"].includes(session.status);
  const ready = session?.status === "stopped" || session?.status === "complete";

  useEffect(() => {
    const controller = new AbortController();
    api<InterfaceList>("/api/live/interfaces", { signal: controller.signal })
      .then((result) => {
        setInterfaces(result);
        setAdapter((current) =>
          result.interfaces.some((item) => item.id === current) ? current : "",
        );
      })
      .catch((failure) => {
        if (!controller.signal.aborted)
          setInterfaces({ interfaces: [], error: failure.message });
      });
    return () => controller.abort();
  }, [refresh]);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number;
    async function poll() {
      try {
        setSession(
          await api<Session | null>("/api/live/status", {
            signal: controller.signal,
          }),
        );
        setStatusError("");
      } catch (failure) {
        if (!controller.signal.aborted)
          setStatusError((failure as Error).message);
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(poll, 750);
      }
    }
    void poll();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, []);

  async function changeSession(action: "start" | "stop") {
    setPending(true);
    setError("");
    try {
      const state = await api<Session>(`/api/live/${action}`, {
        method: "POST",
        ...(action === "start" && {
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            interfaceId: adapter,
            duration: Number(duration),
          }),
        }),
      });
      setSession(state);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setPending(false);
    }
  }

  const progress = session?.progress;
  const metrics = [
    ["Packets analyzed", fmt(progress?.packets ?? 0)],
    ["Security alerts", fmt(progress?.alerts ?? 0)],
    ["Traffic received", bytesLabel(progress?.wireBytes ?? 0)],
    [
      "Capture drops",
      session?.captureDrops == null
        ? "—"
        : `${fmt(session.captureDrops)} (${percent(session.dropRate)})`,
    ],
  ];
  return (
    <main id="live" className="content live-monitor">
      <section className="page-heading">
        <div>
          <h1>Live monitor</h1>
          <p>
            Analyze traffic from a local Ethernet capture adapter as it arrives.
          </p>
        </div>
        {session && (
          <span
            className={`run-status ${ready ? "complete" : session.status === "failed" ? "failed" : ""}`}
            role="status"
          >
            <Radio size={15} />
            {session.status}
          </span>
        )}
      </section>
      <section className="panel live-panel">
        <div className="panel-heading">
          <div>
            <h2>Capture setup</h2>
            <p>Select an adapter you are authorized to monitor.</p>
          </div>
        </div>
        <form
          className="live-controls"
          onSubmit={(event) => {
            event.preventDefault();
            void changeSession("start");
          }}
        >
          <label>
            Capture adapter
            <select
              value={adapter}
              onChange={(event) => setAdapter(event.target.value)}
              disabled={!!active || pending || !interfaces?.interfaces.length}
            >
              <option value="">
                {interfaces ? "Choose an adapter" : "Checking adapters…"}
              </option>
              {interfaces?.interfaces.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Duration (seconds)
            <input
              type="number"
              min="5"
              max="300"
              step="1"
              required
              value={duration}
              onChange={(event) => setDuration(event.target.value)}
              disabled={!!active || pending}
            />
          </label>
          <button
            type="button"
            className="secondary-button"
            title="Refresh capture adapters"
            aria-label="Refresh capture adapters"
            disabled={!!active || pending}
            onClick={() => {
              setInterfaces(undefined);
              setRefresh((n) => n + 1);
            }}
          >
            <RefreshCw size={17} />
          </button>
          {active ? (
            <button
              type="button"
              className="secondary-button"
              disabled={pending || session.status === "stopping"}
              onClick={() => void changeSession("stop")}
            >
              <CircleStop size={17} />
              Stop capture
            </button>
          ) : (
            <button
              className="primary-button"
              disabled={pending || !!statusError || !adapter}
            >
              <Play size={16} />
              Start capture
            </button>
          )}
        </form>
        {interfaces?.error && (
          <div className="live-notice" role="status">
            <strong>Capture adapters unavailable</strong>
            <p>{interfaces.error}</p>
          </div>
        )}
        {(error || statusError || session?.error) && (
          <div className="error-message live-error" role="alert">
            {error || statusError || session?.error}
          </div>
        )}
        {ready && (
          <button
            className="secondary-button live-results"
            onClick={() =>
              onResults(session.id).catch((failure) =>
                setError(failure.message),
              )
            }
          >
            Open saved results
          </button>
        )}
      </section>
      <div className="metrics live-metrics">
        {metrics.map(([label, value]) => (
          <article className="metric" key={label}>
            <div className="metric-top">{label}</div>
            <strong>{value}</strong>
          </article>
        ))}
      </div>
      <section className="panel live-panel">
        <div className="panel-heading">
          <div>
            <h2>Traffic rate</h2>
            {progress?.anomalies != null && (
              <p>Isolation Forest flagged {fmt(progress.anomalies)} completed windows.
                {progress.hybridWindows != null && ` Hybrid selected ${fmt(progress.hybridWindows)} windows in total.`}</p>
            )}
            <p>
              {session
                ? `${session.interfaceLabel} · ${fmt(Math.round(progress?.packetsPerSecond ?? 0))} packets/s at the latest sample`
                : "Packet rate appears after capture starts."}
            </p>
          </div>
          <Activity size={19} className="muted" />
        </div>
        {!!session?.samples.length && (
          <div className="live-chart">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={session.samples}
                margin={{ left: 3, right: 20, top: 8 }}
              >
                <CartesianGrid stroke="#e5eeee" vertical={false} />
                <XAxis
                  type="number"
                  dataKey="elapsedSeconds"
                  tickFormatter={(value) => `${Math.round(value)}s`}
                  minTickGap={22}
                />
                <YAxis allowDecimals={false} />
                <Tooltip
                  labelFormatter={(value) =>
                    `${Number(value).toFixed(1)} s elapsed`
                  }
                  formatter={(value) => [
                    fmt(Math.round(Number(value))),
                    "Packets/s",
                  ]}
                />
                <Area
                  type="linear"
                  dataKey="packetsPerSecond"
                  stroke="#236d74"
                  fill="#d5eaea"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
        {session?.meanLatencyMs != null && (
          <p className="live-note">
            Mean packet-to-alert latency {session.meanLatencyMs.toFixed(2)} ms
          </p>
        )}
      </section>
      <section className="panel live-panel">
        <div className="panel-heading">
          <div>
            <h2>Recent alerts</h2>
            <p>Up to 30 emitted alerts from the current session.</p>
          </div>
        </div>
        {session?.alerts.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Rule</th>
                  <th>Attack</th>
                  <th>Source</th>
                  <th>Destination</th>
                </tr>
              </thead>
              <tbody>
                {session.alerts.map((alert, index) => (
                  <tr key={`${alert.timestamp}-${alert.rule_id}-${index}`}>
                    <td>{utc(alert.timestamp)}</td>
                    <td>
                      <span className="rule-badge">{alert.rule_id}</span>
                    </td>
                    <td>{alert.attack}</td>
                    <td>{alert.src}</td>
                    <td>{alert.dst}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="live-note">No live alerts yet.</p>
        )}
      </section>
    </main>
  );
}
