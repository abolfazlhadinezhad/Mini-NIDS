import { execFile, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { createInterface } from "node:readline";
import { pipeline } from "node:stream";
import { promisify } from "node:util";
import { randomUUID } from "node:crypto";

const exec = promisify(execFile);
const packetLimit = 250_000;

function captureProgram(root) {
  const bundled = path.join(root, ".tools/wireshark/App/Wireshark/dumpcap.exe");
  const installed = path.join(
    process.env.ProgramFiles || "C:/Program Files",
    "Wireshark/dumpcap.exe",
  );
  return (
    process.env.MININIDS_DUMPCAP ||
    [bundled, installed].find(existsSync) ||
    "dumpcap"
  );
}

async function availableInterfaces(program) {
  try {
    const { stdout, stderr } = await exec(program, ["-D"], {
      timeout: 5000,
      windowsHide: true,
    });
    const interfaces = stdout.split(/\r?\n/).flatMap((line) => {
      const match = /^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?$/.exec(line.trim());
      if (!match || match[2] === "-" || match[2].startsWith("rpcap://"))
        return [];
      return [{ id: match[2], label: match[3] || match[2] }];
    });
    return {
      interfaces,
      error: interfaces.length
        ? null
        : stderr.trim() || "No local capture adapters are available.",
    };
  } catch (error) {
    const detail =
      error.code === "ENOENT"
        ? "Wireshark dumpcap is unavailable. Install Wireshark or set MININIDS_DUMPCAP."
        : String(error.stderr || error.message)
            .trim()
            .slice(-2000);
    return { interfaces: [], error: detail };
  }
}

function watchExit(child) {
  return new Promise((resolve) => {
    let error = "";
    child.stderr.on("data", (chunk) => {
      error = (error + chunk.toString()).slice(-4000);
    });
    child.on("error", (problem) => {
      error = problem.message;
    });
    child.once("close", (code) => resolve({ code, error: error.trim() }));
  });
}

export function registerLiveRoutes(
  app,
  { root, python, runsPath, active, save },
) {
  const program = captureProgram(root);
  let session = null;

  app.use("/api/live", (req, res, next) => {
    const host = req.get("host");
    const origin = req.get("origin");
    if (
      !/^(?:127\.0\.0\.1|localhost)(?::\d+)?$/i.test(host || "") ||
      (origin && origin !== `http://${host}`) ||
      req.get("sec-fetch-site") === "cross-site"
    ) {
      return res.status(403).json({
        error: "Live capture is available from the local dashboard only.",
      });
    }
    next();
  });

  app.get("/api/live/interfaces", async (_req, res) =>
    res.json(await availableInterfaces(program)),
  );
  app.get("/api/live/status", (_req, res) => res.json(session?.state ?? null));

  app.post("/api/live/start", async (req, res) => {
    const { interfaceId, duration } = req.body ?? {};
    if (
      typeof interfaceId !== "string" ||
      !Number.isInteger(duration) ||
      duration < 5 ||
      duration > 300
    ) {
      return res.status(400).json({
        error:
          "Choose a local adapter and a duration between 5 and 300 seconds.",
      });
    }
    if (active.size)
      return res.status(409).json({ error: "An analysis is already running." });
    const { interfaces, error } = await availableInterfaces(program);
    if (error) return res.status(503).json({ error });
    const adapter = interfaces.find((item) => item.id === interfaceId);
    if (!adapter)
      return res
        .status(400)
        .json({ error: "The selected adapter is no longer available." });
    if (active.size)
      return res.status(409).json({ error: "An analysis is already running." });

    const id = randomUUID();
    active.add(id);
    const folder = path.join(runsPath, id);
    const marker = path.join(folder, "stop");
    const run = {
      id,
      name: `Live capture - ${adapter.label}`,
      source: "Live capture",
      mode: "live",
      status: "running",
      createdAt: new Date().toISOString(),
      directory: path.join(folder, "results"),
    };
    try {
      await mkdir(folder);
      await save(run);
      const state = {
        id,
        status: "starting",
        interfaceLabel: adapter.label,
        duration,
        startedAt: run.createdAt,
        progress: { packets: 0, wireBytes: 0, alerts: 0, packetsPerSecond: 0 },
        samples: [],
        alerts: [],
        captureDrops: null,
        dropRate: null,
        meanLatencyMs: null,
      };
      const analyzer = spawn(
        python,
        [
          "-u",
          "-m",
          "mininids.live",
          "--out",
          run.directory,
          "--stop-marker",
          marker,
        ],
        {
          cwd: root,
          windowsHide: true,
        },
      );
      const capture = spawn(
        program,
        [
          "-i",
          adapter.id,
          "-p",
          "-y",
          "EN10MB",
          "-F",
          "pcap",
          "-q",
          "-a",
          `duration:${duration}`,
          "-c",
          String(packetLimit),
          "-w",
          "-",
        ],
        {
          cwd: root,
          windowsHide: true,
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      session = { state, capture, marker };
      const captureResult = watchExit(capture);
      const analyzerResult = watchExit(analyzer);
      const deadline = setTimeout(() => capture.kill(), (duration + 10) * 1000);
      pipeline(capture.stdout, analyzer.stdin, (failure) => {
        if (failure) capture.kill();
      });
      let finalEvent;
      createInterface({ input: analyzer.stdout }).on("line", (line) => {
        let event;
        try {
          event = JSON.parse(line);
        } catch {
          return;
        }
        const { kind, ...data } = event;
        if (kind === "ready" && state.status === "starting")
          state.status = "running";
        if (kind === "progress") {
          state.progress = data;
          state.samples = [...state.samples.slice(-59), data];
        }
        if (kind === "alert")
          state.alerts = [data, ...state.alerts.slice(0, 29)];
        if (kind === "finished") finalEvent = data;
      });

      void Promise.all([captureResult, analyzerResult])
        .then(async ([producer, worker]) => {
          clearTimeout(deadline);
          const manualStop = finalEvent?.status === "stopped";
          const captureFailed = producer.code !== 0 && !manualStop;
          const success =
            !captureFailed &&
            worker.code === 0 &&
            ["complete", "stopped"].includes(finalEvent?.status);
          const detail = captureFailed
            ? producer.error || "The capture process exited unexpectedly."
            : finalEvent?.error ||
              worker.error ||
              "The capture analysis did not finish.";
          const counts =
            /Packets received\/dropped on interface .*?:\s*(\d+)\/(\d+)/i.exec(
              producer.error,
            );
          if (counts) {
            const received = Number(counts[1]);
            state.captureDrops = Number(counts[2]);
            const observed = received + state.captureDrops;
            state.dropRate = observed ? state.captureDrops / observed : null;
          }
          state.meanLatencyMs = finalEvent?.meanLatencyMs ?? null;
          state.finishedAt = new Date().toISOString();
          if (!success) state.error = detail;
          await save({
            ...run,
            status: success ? "complete" : "failed",
            finishedAt: state.finishedAt,
            captureDrops: state.captureDrops,
            dropRate: state.dropRate,
            ...(success ? {} : { error: detail }),
          });
          state.status = success ? finalEvent.status : "failed";
        })
        .catch((failure) => {
          state.status = "failed";
          state.error = failure.message;
        })
        .finally(() => active.delete(id));
      res.status(202).json(state);
    } catch (failure) {
      active.delete(id);
      throw failure;
    }
  });

  app.post("/api/live/stop", async (_req, res) => {
    const current = session;
    if (
      !current ||
      !["starting", "running", "stopping"].includes(current.state.status)
    ) {
      return res
        .status(409)
        .json({ error: "There is no active live capture." });
    }
    if (current.state.status !== "stopping") {
      await writeFile(current.marker, "stop\n");
      if (["starting", "running"].includes(current.state.status)) {
        current.state.status = "stopping";
        current.capture.kill(
          process.platform === "win32" ? "SIGTERM" : "SIGINT",
        );
      }
    }
    res.json(current.state);
  });
}
