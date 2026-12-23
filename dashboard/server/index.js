import express from "express";
import multer from "multer";
import { existsSync, mkdirSync } from "node:fs";
import { readdir, writeFile, rename, unlink } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { captureOverview, getFilters, listAlerts, listAnomalies, readJson } from "./data.js";
import { writeComparison, writeReport } from "./report.js";
import { registerLiveRoutes } from "./live.js";

const dashboard = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
const root = path.dirname(dashboard);
const storage = path.join(root, "outputs", "dashboard");
const uploads = path.join(storage, "uploads");
const runsPath = path.join(storage, "runs");
mkdirSync(uploads, { recursive: true });
mkdirSync(runsPath, { recursive: true });
const localPython = path.join(
  root,
  ".venv",
  process.platform === "win32" ? "Scripts/python.exe" : "bin/python",
);
const python =
  process.env.MININIDS_PYTHON ||
  (existsSync(localPython)
    ? localPython
    : process.platform === "win32"
      ? "python"
      : "python3");
const app = express();
app.disable("x-powered-by");
const upload = multer({
  dest: uploads,
  limits: { fileSize: 1024 ** 3, files: 1, fields: 0, parts: 1 },
});
const active = new Set();
const stored = new Map();
app.use("/api/live", express.json({ limit: "4kb" }));

const courseNames = {
  dns: "DNSspoofing-stu.pcap",
  arp: "ARPspoofing-stu.pcap",
  syn: "DoS-SYN-stu.pcap",
  scan: "portScan-stu.pcap",
  "benign-1": "benign1.pcap",
  "benign-2": "benign2.pcap",
  slowloris: "DoS-slowloris-stu.pcap",
};
const slowlorisCourseRun = "course-slowloris-final";
const forestCourseRun = "course-forest";
const hybridCourseRun = "course-hybrid-final";
const precisionCourseRun = "course-precision-v3";
const comparisonFile = path.join(root, "reports", "evidence", "course-precision.json");
const reviewFile = path.join(root, "reports", "evidence", "course-alert-review.json");

async function loadComparison() {
  const [comparison, review] = await Promise.all([readJson(comparisonFile), readJson(reviewFile)]);
  if (review.reference_sha256 !== comparison.reference_sha256 ||
      review.alerts.length !== comparison.rule_metrics.unreviewed_alerts) {
    throw new Error("Packet review and course results disagree.");
  }
  return { ...comparison, review };
}
const fixed = [
  {
    id: "sample-dns",
    name: "dns.pcap",
    source: "Synthetic example",
    status: "complete",
    directory: path.join(dashboard, "sample"),
  },
];
for (const [id, name] of Object.entries(courseNames)) {
  const runs = ["course-dns-precision-final", "course-final-2026-12-13"];
  if (id === "slowloris") runs.unshift(slowlorisCourseRun);
  runs.unshift(precisionCourseRun, hybridCourseRun, forestCourseRun);
  for (const run of runs) {
    const directory = path.join(root, "outputs", run, "analysis", id);
    if (
      !["stats.json", "alerts.csv", "timeseries.csv", "run.json"].every((file) =>
        existsSync(path.join(directory, file)),
      )
    ) continue;
    const execution = await readJson(path.join(directory, "run.json"));
    if (execution.status !== "complete") continue;
    fixed.push({
      id: `course-${id}`,
      name,
      source: "University capture",
      status: "complete",
      directory,
    });
    break;
  }
}

function publicRun({ directory, ...run }) {
  return run;
}

async function save(run) {
  const file = path.join(runsPath, run.id, "metadata.json");
  await writeFile(`${file}.tmp`, JSON.stringify(publicRun(run), null, 2));
  await rename(`${file}.tmp`, file);
  stored.set(run.id, run);
}

for (const entry of await readdir(runsPath, { withFileTypes: true })) {
  if (!entry.isDirectory() || !/^[a-f\d-]{36}$/.test(entry.name)) continue;
  try {
    const directory = path.join(runsPath, entry.name, "results");
    const metadata = await readJson(
      path.join(runsPath, entry.name, "metadata.json"),
    );
    const run = { ...metadata, id: entry.name, directory };
    if (run.status === "running")
      await save({
        ...run,
        status: "failed",
        error:
          run.mode === "live"
            ? "Live capture was interrupted by a server restart. Start a new session."
            : "Analysis was interrupted by a server restart. Upload the capture again.",
      });
    else stored.set(run.id, run);
  } catch (error) {
    console.warn(`Could not load run ${entry.name}: ${error.message}`);
  }
}

function findRun(req, res, next) {
  const run =
    stored.get(req.params.id) ??
    fixed.find((item) => item.id === req.params.id);
  if (!run)
    return res.status(404).json({ error: "Capture analysis not found." });
  req.run = run;
  next();
}

function requireComplete(req, res, next) {
  if (req.run.status !== "complete")
    return res.status(409).json({ error: "Analysis is not complete." });
  next();
}

async function execute(run, capture) {
  let output = "";
  let failure;
  try {
    const child = spawn(
      python,
      ["-m", "dashboard.analyze", capture, run.directory],
      { cwd: root, windowsHide: true },
    );
    const append = (chunk) => {
      output = (output + chunk.toString()).slice(-8000);
    };
    child.stdout.on("data", append);
    child.stderr.on("data", append);
    const code = await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", resolve);
    });
    if (code !== 0)
      throw new Error(output.trim() || `Analyzer exited with code ${code}.`);
    const result = await readJson(path.join(run.directory, "run.json"));
    if (result.status !== "complete")
      throw new Error(result.error || "Analysis did not complete.");
  } catch (error) {
    failure = error.message;
  } finally {
    await unlink(capture).catch(() => {});
    active.delete(run.id);
  }
  const update = {
    ...run,
    status: failure ? "failed" : "complete",
    finishedAt: new Date().toISOString(),
    ...(failure && { error: failure }),
  };
  stored.set(run.id, update);
  await save(update);
}

app.get("/api/runs", (_req, res) =>
  res.json([...stored.values()].reverse().concat(fixed).map(publicRun)),
);
app.get("/api/runs/:id", findRun, (req, res) => res.json(publicRun(req.run)));
app.post("/api/runs", upload.single("capture"), async (req, res) => {
  const file = req.file;
  if (!file)
    return res.status(400).json({ error: "Select a PCAP or PCAPNG capture." });
  if (active.size) {
    await unlink(file.path);
    return res
      .status(409)
      .json({
        error:
          "Another capture is being analyzed. Please wait for it to finish.",
      });
  }
  const id = randomUUID();
  active.add(id);
  const directory = path.join(runsPath, id);
  const run = {
    id,
    name: path.basename(file.originalname),
    source: "Uploaded capture",
    status: "running",
    createdAt: new Date().toISOString(),
    directory: path.join(directory, "results"),
  };
  try {
    mkdirSync(directory);
    await save(run);
    res.status(202).json(publicRun(run));
    void execute(run, file.path).catch((error) => console.error(error));
  } catch (error) {
    active.delete(id);
    await unlink(file.path).catch(() => {});
    throw error;
  }
});
app.get("/api/runs/:id/overview", findRun, requireComplete, async (req, res) =>
  res.json(await captureOverview(req.run.directory)),
);
app.get("/api/runs/:id/anomalies", findRun, requireComplete, async (req, res) => {
  const page = Math.max(1, Math.min(1000000, Math.trunc(Number(req.query.page) || 1)));
  const search = getFilters(req.query).search.toLowerCase();
  res.json(await listAnomalies(req.run.directory, page, search, req.query.mode === "hybrid"));
});
app.get(["/api/evaluation/anomaly", "/api/evaluation/anomaly/report"], async (req, res) => {
  if (!existsSync(comparisonFile)) {
    return res.status(404).json({ error: "Anomaly comparison is unavailable." });
  }
  const comparison = await loadComparison();
  if (req.path.endsWith("/report")) return writeComparison(res, comparison);
  res.json(comparison);
});
app.get("/api/runs/:id/alerts", findRun, requireComplete, async (req, res) => {
  const page = Math.min(
    1000000,
    Math.max(1, Math.trunc(Number(req.query.page) || 1)),
  );
  const limit = Math.min(
    100,
    Math.max(1, Math.trunc(Number(req.query.limit) || 8)),
  );
  res.json(
    await listAlerts(req.run.directory, getFilters(req.query), page, limit),
  );
});
app.get("/api/runs/:id/report", findRun, requireComplete, async (req, res) => {
  const overview = await captureOverview(req.run.directory);
  const comparison = existsSync(comparisonFile) ? await loadComparison() : null;
  await writeReport(res, req.run, overview, getFilters(req.query), comparison);
});

app.get("/api/evaluation", async (_req, res) => {
  const file = path.join(root, "reports", "evidence", "course-accuracy.json");
  if (!existsSync(file)) {
    return res.status(404).json({ error: "Course evaluation results are not available." });
  }
  res.json(await readJson(file));
});

app.get("/api/evaluation/dns-comparison", async (_req, res) => {
  const file = path.join(root, "reports", "evidence", "course-dns-comparison.json");
  if (!existsSync(file)) {
    return res.status(404).json({ error: "The DNS comparison is not available." });
  }
  res.json(await readJson(file));
});

app.get("/api/evaluation/slowloris", async (_req, res) => {
  const file = path.join(root, "reports", "evidence", "course-slowloris.json");
  if (!existsSync(file)) {
    return res.status(404).json({ error: "Slowloris course results are unavailable." });
  }
  const run = fixed.find(({ id }) => id === "course-slowloris");
  res.json({
    ...(await readJson(file)),
    alert_run_id: [slowlorisCourseRun, forestCourseRun, hybridCourseRun, precisionCourseRun].some(
      (name) => run?.directory === path.join(root, "outputs", name, "analysis", "slowloris"),
    ) ? run.id : null,
  });
});

registerLiveRoutes(app, { root, python, runsPath, active, save });

// Keep the full project guide separate from reports for individual captures.
app.get("/api/project-report", (_req, res) => {
  const guide = path.join(root, "reports", "Mini-NIDS-Visual-Report.pdf");
  const engineering = path.join(root, "reports", "Mini-NIDS-Engineering-Report.pdf");
  res.download(existsSync(guide) ? guide : engineering);
});

app.use("/api", (_req, res) =>
  res.status(404).json({ error: "API route not found." }),
);
app.use(express.static(path.join(dashboard, "dist")));
app.use((error, _req, res, next) => {
  if (res.headersSent) return next(error);
  if (error instanceof multer.MulterError)
    return res
      .status(400)
      .json({
        error:
          error.code === "LIMIT_FILE_SIZE"
            ? "Capture exceeds the 1 GiB upload limit."
            : "Upload one capture file at a time.",
      });
  console.error(error);
  res
    .status(500)
    .json({ error: "The dashboard could not complete this request." });
});

app.listen(Number(process.env.MININIDS_PORT || 4317), "127.0.0.1", () =>
  console.log(
    "Mini-NIDS dashboard API ready on http://127.0.0.1:" +
      (process.env.MININIDS_PORT || 4317),
  ),
);
