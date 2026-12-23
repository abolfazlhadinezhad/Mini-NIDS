import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { parse } from "csv-parse";

export const readJson = async (file) =>
  JSON.parse(await readFile(file, "utf8"));

export async function* csvRows(file) {
  const input = createReadStream(file);
  const parser = parse({ columns: true, skip_empty_lines: true, bom: true });
  input.on("error", (error) => parser.destroy(error));
  input.pipe(parser);
  try {
    yield* parser;
  } finally {
    input.destroy();
    parser.destroy();
  }
}

export function getFilters(query) {
  return Object.fromEntries(
    ["search", "attack", "rule"].map((key) => [
      key,
      typeof query[key] === "string" ? query[key].trim().slice(0, 200) : "",
    ]),
  );
}

export async function* filteredAlerts(directory, filters) {
  const search = filters.search.toLowerCase();
  for await (const row of csvRows(path.join(directory, "alerts.csv"))) {
    if (filters.attack && filters.attack !== row.attack) continue;
    if (filters.rule && filters.rule !== row.rule_id) continue;
    if (
      search &&
      !Object.values(row).some((value) => value.toLowerCase().includes(search))
    )
      continue;
    yield { ...row, evidence: JSON.parse(row.evidence) };
  }
}

export async function listAlerts(directory, filters, page, limit) {
  const items = [];
  const offset = (page - 1) * limit;
  let total = 0;
  for await (const alert of filteredAlerts(directory, filters)) {
    if (total >= offset && items.length < limit) items.push(alert);
    total++;
  }
  return { items, total, page, limit };
}

export async function listAnomalies(directory, page, search, hybrid = false) {
  const stats = await readJson(path.join(directory, "stats.json"));
  if (!stats.anomaly) return { summary: null, items: [], total: 0 };
  const limit = 10;
  const offset = (page - 1) * limit;
  const items = [];
  let total = 0;
  // Older runs have scores but no hybrid decisions. Read their original file.
  const file =
    hybrid && stats.anomaly.decisions ? "hybrid.csv" : "anomalies.csv";
  for await (const row of csvRows(path.join(directory, file))) {
    if (
      search &&
      ![
        row.src,
        row.dst,
        row.protocol,
        row.rules ?? "",
        row.decision ?? "",
      ].some((field) => field.toLowerCase().includes(search))
    )
      continue;
    if (total >= offset && items.length < limit) items.push(row);
    total++;
  }
  return { summary: stats.anomaly, items, total, limit };
}

export async function captureOverview(directory) {
  const stats = await readJson(path.join(directory, "stats.json"));
  const start = Math.floor((stats.minimum_timestamp_ns ?? 0) / 1e9);
  const end = Math.max(
    start,
    Math.floor((stats.maximum_timestamp_ns ?? 0) / 1e9),
  );
  const bucketSeconds = Math.max(1, Math.ceil((end - start + 1) / 120));
  const traffic = stats.packets
    ? Array.from(
        { length: Math.floor((end - start) / bucketSeconds) + 1 },
        (_, index) => ({
          second: index * bucketSeconds,
          packets: 0,
          syn: 0,
          bytes: 0,
        }),
      )
    : [];
  for await (const row of csvRows(path.join(directory, "timeseries.csv"))) {
    const index = Math.min(
      traffic.length - 1,
      Math.max(
        0,
        Math.floor((Number(row.epoch_second) - start) / bucketSeconds),
      ),
    );
    if (index < 0) continue;
    traffic[index].packets += Number(row.packets);
    traffic[index].syn += Number(row.syn_packets);
    traffic[index].bytes += Number(row.wire_bytes);
  }
  const attacks = new Set();
  for await (const alert of csvRows(path.join(directory, "alerts.csv")))
    attacks.add(alert.attack);
  return { stats, traffic, bucketSeconds, attacks: [...attacks].sort() };
}
