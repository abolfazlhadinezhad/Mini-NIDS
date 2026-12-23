import type { ReactNode } from "react";
import { Clock3, Database, Network, ShieldAlert } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { bytesLabel, fmt, timeLabel, total, type Overview } from "./shared";

function Metric({
  label,
  value,
  note,
  icon,
  alert = false,
}: {
  label: string;
  value: string;
  note: string;
  icon: ReactNode;
  alert?: boolean;
}) {
  return (
    <article className={`metric ${alert ? "metric-alert" : ""}`}>
      <div className="metric-top">
        <span>{label}</span>
        <span className="metric-icon">{icon}</span>
      </div>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  );
}

export function OverviewPanels({ overview }: { overview: Overview }) {
  const { stats } = overview;
  const count = total(stats.alerts_emitted);
  const protocolOrder = ["tcp", "udp", "arp", "icmp", "dns", "ip", "ethernet"];
  // Counts overlap across layers. Each bar uses the full packet count as its base.
  const protocols = Object.entries(stats.protocol_hierarchy_counts)
    .filter(([key]) => !["ethernet", "ip"].includes(key))
    .sort(([a], [b]) => protocolOrder.indexOf(a) - protocolOrder.indexOf(b));

  return (
    <>
      <div className="metrics">
        <Metric
          label="Packets analyzed"
          value={fmt(stats.packets)}
          note={`${bytesLabel(stats.wire_bytes)} on wire`}
          icon={<Database size={19} />}
        />
        <Metric
          label="Security alerts"
          value={fmt(count)}
          note={`${Object.keys(stats.alerts_emitted).length} detection rules triggered`}
          icon={<ShieldAlert size={19} />}
          alert={count > 0}
        />
        <Metric
          label="Capture duration"
          value={timeLabel(stats.duration_seconds)}
          note="Recorded traffic window"
          icon={<Clock3 size={19} />}
        />
        <Metric
          label="DNS activity"
          value={fmt(stats.dns_queries + stats.dns_responses)}
          note={`${fmt(stats.dns_responses)} DNS responses`}
          icon={<Network size={19} />}
        />
      </div>
      <section className="charts">
        <article className="panel traffic-panel">
          <div className="panel-heading">
            <div>
              <h2>Traffic activity</h2>
              <p>Packet volume over capture time</p>
            </div>
            <span className="chart-unit">
              {overview.bucketSeconds}s buckets
            </span>
          </div>
          <div className="chart-legend">
            <span>
              <i className="legend-packets" />
              Packets
            </span>
            <span>
              <i className="legend-syn" />
              SYN packets
            </span>
          </div>
          <div className="chart-area">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={overview.traffic}
                margin={{ left: -14, top: 8, right: 14, bottom: 2 }}
              >
                <defs>
                  <linearGradient id="packetFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#24808a" stopOpacity={0.24} />
                    <stop
                      offset="100%"
                      stopColor="#24808a"
                      stopOpacity={0.03}
                    />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  stroke="#e5ebec"
                  strokeDasharray="4 4"
                  vertical={false}
                />
                <XAxis
                  dataKey="second"
                  tickFormatter={timeLabel}
                  tick={{ fill: "#71808a", fontSize: 11 }}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={26}
                />
                <YAxis
                  tickFormatter={(value) =>
                    value >= 1000
                      ? `${(value / 1000).toFixed(1)}k`
                      : String(value)
                  }
                  allowDecimals={false}
                  tick={{ fill: "#71808a", fontSize: 11 }}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  labelFormatter={(value) =>
                    `Elapsed ${timeLabel(Number(value))}`
                  }
                  formatter={(value, name) => [
                    fmt(Number(value)),
                    name === "syn" ? "SYN packets" : "Packets",
                  ]}
                  contentStyle={{
                    border: "1px solid #dbe6e7",
                    borderRadius: 8,
                  }}
                />
                <Area
                  type="linear"
                  dataKey="packets"
                  stroke="#126d86"
                  strokeWidth={2}
                  fill="url(#packetFill)"
                  isAnimationActive={false}
                />
                <Area
                  type="linear"
                  dataKey="syn"
                  stroke="#d78148"
                  strokeWidth={1.4}
                  fill="transparent"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </article>
        <article className="panel protocol-panel">
          <div className="panel-heading">
            <div>
              <h2>Protocol breakdown</h2>
              <p>Observed protocol counts</p>
            </div>
            <Network size={19} className="muted" />
          </div>
          <div className="protocol-list">
            {protocols.length ? (
              protocols.map(([name, value], index) => (
                <div className="protocol-row" key={name}>
                  <div>
                    <strong>{name.toUpperCase()}</strong>
                    <span>{fmt(value)}</span>
                  </div>
                  <div className="protocol-track">
                    <div
                      style={{
                        width: `${stats.packets ? (value / stats.packets) * 100 : 0}%`,
                        background: [
                          "#0b8183",
                          "#5266db",
                          "#d68644",
                          "#537497",
                          "#8864bd",
                        ][index % 5],
                      }}
                    />
                  </div>
                </div>
              ))
            ) : (
              <p className="muted">No transport protocols observed.</p>
            )}
          </div>
          <p className="protocol-note">
            Counts may overlap across protocol layers.
          </p>
        </article>
      </section>
    </>
  );
}
