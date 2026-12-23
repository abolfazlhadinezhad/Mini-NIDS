import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  ChartNoAxesCombined,
  ChevronDown,
  ChevronRight,
  CircleCheck,
  File,
  HardDrive,
  LayoutDashboard,
  LoaderCircle,
  Menu,
  Network,
  Plus,
  Radar,
  Radio,
  Shield,
  ShieldAlert,
} from "lucide-react";
import {
  api,
  fmt,
  total,
  type Run,
  type Overview,
  type Alert,
  type AlertPage,
} from "./shared";
import { UploadModal } from "./UploadModal";
import { OverviewPanels } from "./OverviewPanels";
import { AlertExplorer } from "./AlertExplorer";
import { AlertEvidence } from "./AlertEvidence";
import { CourseEvaluation } from "./CourseEvaluation";
import { LiveMonitor } from "./LiveMonitor";
import { AnomalyDetection } from "./AnomalyDetection";
import "@fontsource-variable/manrope";
import "./style.css";
import "./visual.css";

function App() {
  const [runs, setRuns] = useState<Run[]>([]);
  const [selected, setSelected] = useState("");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [results, setResults] = useState<AlertPage | null>(null);
  const [upload, setUpload] = useState(false);
  const [detail, setDetail] = useState<Alert | null>(null);
  const [search, setSearch] = useState("");
  const [attack, setAttack] = useState("");
  const [rule, setRule] = useState("");
  const [page, setPage] = useState(1);
  const [error, setError] = useState("");
  const [alertError, setAlertError] = useState("");
  const [nav, setNav] = useState(() => {
    const page = window.location.hash.slice(1);
    return ["evaluation", "live", "anomalies"].includes(page)
      ? page
      : "overview";
  });
  const [mobileNav, setMobileNav] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const run = runs.find((item) => item.id === selected);
  const filters = new URLSearchParams({ search, attack, rule }).toString();

  function selectRun(id: string) {
    // Filters and rows belong to one capture. Clear them before loading another.
    setSelected(id);
    setOverview(null);
    setResults(null);
    setSearch("");
    setAttack("");
    setRule("");
    setPage(1);
    setError("");
  }
  useEffect(() => {
    api<Run[]>("/api/runs")
      .then((data) => {
        setRuns(data);
        setSelected(
          data.find((item) => item.id === "course-dns")?.id ||
            data[0]?.id ||
            "",
        );
      })
      .catch((error) => setError(error.message));
  }, []);
  useEffect(() => {
    if (!run || run.status !== "running") return;
    const timer = window.setInterval(() => {
      api<Run>(`/api/runs/${run.id}`)
        .then((updated) =>
          setRuns((items) =>
            items.map((item) => (item.id === updated.id ? updated : item)),
          ),
        )
        .catch((error) => setError(error.message));
    }, 1200);
    return () => clearInterval(timer);
  }, [run?.id, run?.status]);
  useEffect(() => {
    if (!run || run.status !== "complete") return;
    const controller = new AbortController();
    api<Overview>(`/api/runs/${run.id}/overview`, { signal: controller.signal })
      .then((value) => {
        setOverview(value);
        setError("");
      })
      .catch((error) => {
        if (!controller.signal.aborted) setError(error.message);
      });
    return () => controller.abort();
  }, [run?.id, run?.status]);
  useEffect(() => {
    if (!run || run.status !== "complete") return;
    const controller = new AbortController();
    setResults(null);
    setAlertError("");
    // Let the user finish typing. Cleanup also cancels an older search in flight.
    const timer = window.setTimeout(() => {
      api<AlertPage>(
        `/api/runs/${run.id}/alerts?${filters}&page=${page}&limit=8`,
        { signal: controller.signal },
      )
        .then(setResults)
        .catch((error) => {
          if (!controller.signal.aborted) setAlertError(error.message);
        });
    }, 150);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [run?.id, run?.status, filters, page]);

  function navigate(section: string) {
    setNav(section);
    setMobileNav(false);
    window.history.replaceState(null, "", `#${section}`);
    requestAnimationFrame(() => {
      document.getElementById(section)?.scrollIntoView({ behavior: "smooth" });
    });
  }
  function openSlowlorisAlerts(id: string, rule: string) {
    selectRun(id);
    setRule(rule);
    navigate("alerts");
  }
  async function openLiveResults(id: string) {
    const result = await api<Run>(`/api/runs/${id}`);
    setRuns((items) => [
      result,
      ...items.filter((item) => item.id !== result.id),
    ]);
    selectRun(id);
    navigate("overview");
  }
  async function downloadReport() {
    if (!run || downloading) return;
    setDownloading(true);
    setError("");
    try {
      const response = await fetch(`/api/runs/${run.id}/report?${filters}`);
      if (!response.ok) throw new Error("PDF report could not be generated.");
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = `mini-nids-${run.name.replace(/\.[^.]+$/, "")}.pdf`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setDownloading(false);
    }
  }
  const stats = overview?.stats;
  const count = stats ? total(stats.alerts_emitted) : 0;

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileNav ? "mobile-open" : ""}`}>
        <a
          className="brand"
          href="#overview"
          onClick={() => navigate("overview")}
        >
          <div className="brand-mark">
            <Shield size={25} strokeWidth={1.8} />
            <Activity size={13} strokeWidth={2.7} />
          </div>
          <div>
            <strong>Mini-NIDS</strong>
            <small>Network intrusion detection</small>
          </div>
        </a>
        <div className="workspace-label">Workspace</div>
        <nav>
          <button
            className={nav === "overview" ? "active" : ""}
            onClick={() => navigate("overview")}
          >
            <LayoutDashboard size={19} />
            Overview
          </button>
          <button
            className={nav === "alerts" ? "active" : ""}
            onClick={() => navigate("alerts")}
          >
            <ShieldAlert size={19} />
            Alert explorer
            {stats && <span className="nav-count">{fmt(count)}</span>}
          </button>
          <button
            className={nav === "evaluation" ? "active" : ""}
            onClick={() => navigate("evaluation")}
          >
            <ChartNoAxesCombined size={19} />
            Course evaluation
          </button>
          <button
            className={nav === "anomalies" ? "active" : ""}
            onClick={() => navigate("anomalies")}
          >
            <Radar size={19} />
            Hybrid detection
          </button>
          <button
            className={nav === "live" ? "active" : ""}
            onClick={() => navigate("live")}
          >
            <Radio size={19} />
            Live monitor
          </button>
          <button onClick={() => setUpload(true)}>
            <HardDrive size={19} />
            New capture
            <Plus size={16} className="nav-end" />
          </button>
        </nav>
        <a className="guide-link" href="/api/project-report" download>
          <ArrowDownToLine size={17} /> Project report
        </a>
        <div className="sidebar-footer">
          <div className="engine-status">
            <span className="status-dot" />
            Capture analyzer
          </div>
          <span>Python detection engine</span>
          <span className="version">Mini-NIDS v0.1.0</span>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="breadcrumb">
            <button
              className="icon-button mobile-menu"
              aria-label="Open navigation"
              onClick={() => setMobileNav(!mobileNav)}
            >
              <Menu size={22} />
            </button>
            <Network size={19} />
            <span>Workspace</span>
            <ChevronRight size={15} />
            <strong>
              {nav === "evaluation"
                ? "Course evaluation"
                : nav === "anomalies"
                  ? "Hybrid detection"
                  : nav === "live"
                    ? "Live monitor"
                    : "Capture analysis"}
            </strong>
          </div>
          <div className="top-actions">
            <span className="local-label">
              <span className="status-dot" />
              Local workspace
            </span>
            <button className="primary-button" onClick={() => setUpload(true)}>
              <Plus size={17} />
              New analysis
            </button>
          </div>
        </header>
        {nav === "live" ? (
          <LiveMonitor onResults={openLiveResults} />
        ) : nav === "anomalies" ? (
          <AnomalyDetection
            runs={runs}
            selected={selected}
            selectRun={selectRun}
          />
        ) : nav === "evaluation" ? (
          <CourseEvaluation
            openSlowlorisAlerts={openSlowlorisAlerts}
            openHybrid={() => navigate("anomalies")}
          />
        ) : (
          <main id="overview" className="content">
            <section className="page-heading">
              <div>
                <h1>Network overview</h1>
                <p>
                  Explore traffic, compare protocols and inspect rule evidence.
                </p>
              </div>
              <button
                className="secondary-button report-button"
                title="Download capture summary and all matching alerts"
                disabled={!overview || downloading}
                onClick={downloadReport}
              >
                {downloading ? (
                  <LoaderCircle size={17} className="spin" />
                ) : (
                  <ArrowDownToLine size={17} />
                )}
                Export PDF
              </button>
            </section>
            <div className="capture-strip">
              <div className="capture-icon">
                <File size={23} />
              </div>
              <div className="capture-select">
                <label htmlFor="capture">Analyzed capture</label>
                <div className="select-wrap">
                  <select
                    id="capture"
                    value={selected}
                    onChange={(event) => selectRun(event.target.value)}
                  >
                    {runs.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.name} · {item.source}
                        {item.status === "complete" ? "" : ` (${item.status})`}
                      </option>
                    ))}
                  </select>
                  <ChevronDown size={16} />
                </div>
              </div>
              <div className="capture-meta">
                <span>{run?.source || "Loading captures"}</span>
                <span className={`run-status ${run?.status || ""}`}>
                  {run?.status === "complete" ? (
                    <CircleCheck size={15} />
                  ) : run?.status === "failed" ? (
                    <AlertTriangle size={15} />
                  ) : (
                    <LoaderCircle size={15} className="spin" />
                  )}
                  {run?.status === "complete"
                    ? "Analysis complete"
                    : run?.status === "failed"
                      ? "Analysis failed"
                      : run?.status === "running"
                        ? "Analyzing capture"
                        : "Loading"}
                </span>
              </div>
            </div>
            {error && (
              <div className="error-message" role="alert">
                {error}
              </div>
            )}
            {run?.status === "failed" && (
              <section className="empty-panel">
                <AlertTriangle size={31} />
                <h2>Capture analysis failed</h2>
                <p>{run.error}</p>
                <button
                  className="primary-button"
                  onClick={() => setUpload(true)}
                >
                  Choose a capture
                </button>
              </section>
            )}
            {run?.status === "running" && (
              <section className="empty-panel">
                <LoaderCircle className="spin" size={34} />
                <h2>Analyzing network traffic</h2>
                <p>
                  The Python engine is processing packets. Results will appear
                  here when analysis is complete.
                </p>
              </section>
            )}
            {!overview && !error && (!run || run.status === "complete") && (
              <section className="empty-panel">
                <LoaderCircle className="spin" size={30} />
                <h2>Loading capture results</h2>
              </section>
            )}
            {overview && stats && (
              <>
                {stats.anomaly && (
                  <button
                    className="forest-link"
                    onClick={() => navigate("anomalies")}
                  >
                    <Radar size={17} />
                    Isolation Forest flagged {fmt(
                      stats.anomaly.flagged,
                    )} of {fmt(stats.anomaly.windows)} windows
                    <ChevronRight size={16} />
                  </button>
                )}
                <OverviewPanels overview={overview} />
                <AlertExplorer
                  overview={overview}
                  results={results}
                  alertError={alertError}
                  search={search}
                  attack={attack}
                  rule={rule}
                  page={page}
                  setSearch={setSearch}
                  setAttack={setAttack}
                  setRule={setRule}
                  setPage={setPage}
                  setDetail={setDetail}
                />
                <footer className="content-footer">
                  <span>
                    <Shield size={14} /> Mini-NIDS · Offline network analysis
                  </span>
                  <span>
                    Alerts indicate suspicious activity requiring review.
                  </span>
                </footer>
              </>
            )}
          </main>
        )}
      </div>
      {upload && (
        <UploadModal
          onClose={() => setUpload(false)}
          onRun={(newRun) => {
            setRuns((items) => [newRun, ...items]);
            selectRun(newRun.id);
            setUpload(false);
            navigate("overview");
          }}
        />
      )}
      {detail && (
        <AlertEvidence detail={detail} onClose={() => setDetail(null)} />
      )}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
