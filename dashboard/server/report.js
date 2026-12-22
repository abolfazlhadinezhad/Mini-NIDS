import PDFDocument from "pdfkit";
import { filteredAlerts } from "./data.js";

const ink = "#172d3d";
const accent = "#176d73";
const number = (value) => Number(value ?? 0).toLocaleString("en-US");

export async function writeReport(response, run, overview, filters) {
  const { stats, traffic, bucketSeconds } = overview;
  let matching = 0;
  for await (const _ of filteredAlerts(run.directory, filters)) matching++;
  const doc = new PDFDocument({
    size: "A4",
    margin: 42,
    info: { Title: "Mini-NIDS Network Analysis Report" },
  });
  response.setHeader("Content-Type", "application/pdf");
  response.setHeader(
    "Content-Disposition",
    'attachment; filename="mini-nids-report.pdf"',
  );
  doc.pipe(response);
  doc
    .fillColor(accent)
    .font("Helvetica-Bold")
    .fontSize(12)
    .text("MINI-NIDS / CAPTURE ANALYSIS");
  doc
    .moveDown(0.45)
    .fillColor(ink)
    .fontSize(25)
    .text("Network security report");
  doc
    .font("Helvetica")
    .fontSize(11)
    .fillColor("#536878")
    .text(run.name)
    .text(`Source: ${run.source} | ${run.mode === "live" ? "Live analysis" : "Offline analysis"} | UTC`);
  doc.moveDown();
  const metricTop = doc.y;
  const alerts = Object.values(stats.alerts_emitted).reduce((a, b) => a + b, 0);
  const metrics = [
    ["Packets", number(stats.packets)],
    ["Emitted alerts", number(alerts)],
    ["Duration", `${Number(stats.duration_seconds).toFixed(2)} s`],
    ["Wire bytes", number(stats.wire_bytes)],
  ];
  metrics.forEach(([label, value], index) => {
    const x = 42 + (index % 2) * 257;
    const y = metricTop + Math.floor(index / 2) * 57;
    doc.roundedRect(x, y, 248, 50, 4).fill("#edf4f4");
    doc
      .fillColor("#536878")
      .fontSize(10)
      .text(label, x + 10, y + 8);
    doc
      .fillColor(ink)
      .font("Helvetica-Bold")
      .fontSize(18)
      .text(value, x + 10, y + 22);
    doc.font("Helvetica");
  });
  doc.x = 42;
  doc.y = metricTop + 123;
  doc
    .fillColor(ink)
    .font("Helvetica-Bold")
    .fontSize(14)
    .text("Traffic over capture time");
  doc
    .font("Helvetica")
    .fontSize(9)
    .fillColor("#536878")
    .text(
      `Packets per ${bucketSeconds}-second bucket | Peak bucket: ${number(Math.max(0, ...traffic.map((point) => point.packets)))} packets`,
    );
  const chartX = 42,
    chartY = doc.y + 9,
    chartW = 510,
    chartH = 90;
  const max = Math.max(1, ...traffic.map((point) => point.packets));
  doc
    .strokeColor("#c8d4da")
    .lineWidth(0.5)
    .moveTo(chartX, chartY + chartH)
    .lineTo(chartX + chartW, chartY + chartH)
    .stroke();
  const barWidth = chartW / Math.max(1, traffic.length);
  traffic.forEach((point, i) => {
    const height = (chartH * point.packets) / max;
    if (height)
      doc
        .rect(
          chartX + i * barWidth,
          chartY + chartH - height,
          Math.max(0.5, barWidth - 1),
          height,
        )
        .fill(accent);
  });
  doc
    .fillColor("#536878")
    .fontSize(8)
    .text("0 s", chartX, chartY + chartH + 3, { lineBreak: false });
  doc.text(
    `${number(traffic.length * bucketSeconds)} s`,
    chartX,
    chartY + chartH + 3,
    { width: chartW, align: "right", lineBreak: false },
  );
  doc.x = 42;
  doc.y = chartY + chartH + 21;
  doc
    .fillColor(ink)
    .font("Helvetica-Bold")
    .fontSize(14)
    .text("Protocol counts");
  doc
    .font("Helvetica")
    .fontSize(10)
    .text(
      Object.entries(stats.protocol_hierarchy_counts)
        .map(([key, value]) => `${key.toUpperCase()} ${number(value)}`)
        .join("  |  "),
    );
  doc
    .moveDown(0.5)
    .fillColor("#536878")
    .text(
      "Protocol counts may overlap across network layers. Alerts are suspicious rule matches; they do not establish confirmed attacks.",
    );
  doc
    .moveDown(0.6)
    .fillColor(ink)
    .font("Helvetica-Bold")
    .fontSize(11)
    .text("Emitted alerts by rule");
  doc
    .font("Helvetica")
    .fontSize(10)
    .text(
      Object.entries(stats.alerts_emitted)
        .map(([key, value]) => `${key}: ${number(value)}`)
        .join("  |  ") || "No alerts emitted",
    );
  doc
    .moveDown()
    .fillColor(ink)
    .font("Helvetica-Bold")
    .fontSize(14)
    .text(`Alert results (${number(matching)} of ${number(alerts)})`);
  doc
    .font("Helvetica")
    .fontSize(10)
    .text(
      `Filters: ${
        Object.entries(filters)
          .filter(([, value]) => value)
          .map(([key, value]) => `${key}=${value}`)
          .join(", ") || "All alerts"
      }`,
    );
  doc.moveDown(0.6);
  if (!matching) doc.text("No alerts matched the selected filters.");
  for await (const alert of filteredAlerts(run.directory, filters)) {
    if (doc.y > 710) {
      doc.addPage();
      doc
        .fillColor(ink)
        .font("Helvetica-Bold")
        .fontSize(14)
        .text("Alert results - continued");
      doc.moveDown(0.6);
    }
    const timestamp = new Date(Number(alert.timestamp) * 1000)
      .toISOString()
      .replace("T", " ")
      .replace("Z", " UTC");
    doc
      .fillColor(accent)
      .font("Helvetica-Bold")
      .fontSize(10)
      .text(`${alert.rule_id}  |  ${alert.attack}`);
    doc
      .fillColor(ink)
      .font("Helvetica")
      .fontSize(10)
      .text(`${timestamp}  |  ${alert.src}  >  ${alert.dst}`);
    doc.moveDown(0.45);
    doc.strokeColor("#dbe4e8").moveTo(42, doc.y).lineTo(553, doc.y).stroke();
    doc.moveDown(0.6);
  }
  doc.end();
}
