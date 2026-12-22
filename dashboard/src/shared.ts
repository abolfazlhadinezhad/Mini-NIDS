export type Run = {
  id: string;
  name: string;
  source: string;
  status: "running" | "complete" | "failed";
  error?: string;
};
export type Stats = {
  anomaly?: { windows: number; flagged: number };
  packets: number;
  wire_bytes: number;
  duration_seconds: number;
  alerts_emitted: Record<string, number>;
  rule_matches: Record<string, number>;
  protocol_hierarchy_counts: Record<string, number>;
  top_sources: { top: [string, number][] };
  processing_seconds: number;
  dns_queries: number;
  dns_responses: number;
};
export type Overview = {
  stats: Stats;
  traffic: { second: number; packets: number; syn: number; bytes: number }[];
  bucketSeconds: number;
  attacks: string[];
};
export type Alert = {
  timestamp: string;
  rule_id: string;
  attack: string;
  src: string;
  dst: string;
  evidence: Record<string, unknown>;
};
export type AlertPage = {
  items: Alert[];
  total: number;
  page: number;
  limit: number;
};
export const fmt = (n: number) => n.toLocaleString("en-US");
export const percent = (value: number | null) =>
  value === null ? "—" : `${(value * 100).toFixed(1)}%`;
export const duration = (value: number | null) =>
  value === null
    ? "—"
    : value < 1
      ? `${(value * 1000).toFixed(1)} ms`
      : `${value.toFixed(2)} s`;
export const total = (counts: Record<string, number>) =>
  Object.values(counts).reduce((a, b) => a + b, 0);
export function timeLabel(seconds: number) {
  seconds = Math.round(seconds);
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}
export function bytesLabel(bytes: number) {
  if (bytes < 1024) return `${fmt(bytes)} B`;
  const unit = Math.min(3, Math.floor(Math.log(bytes) / Math.log(1024)));
  return `${(bytes / 1024 ** unit).toFixed(1)} ${["B", "KiB", "MiB", "GiB"][unit]}`;
}
export const utc = (timestamp: string) =>
  new Date(Number(timestamp) * 1000)
    .toISOString()
    .replace("T", " ")
    .slice(0, 23);
export async function api<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, options);
  if (!response.ok) {
    const problem = await response.json().catch(() => ({}));
    throw new Error(problem.error || `Request failed (${response.status})`);
  }
  return response.json() as Promise<T>;
}
