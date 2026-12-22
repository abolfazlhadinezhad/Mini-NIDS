import PDFDocument from "pdfkit";
import { filteredAlerts, listAnomalies } from "./data.js";

const ink = "#172d3d";
const accent = "#176d73";
const number = (value) => Number(value ?? 0).toLocaleString("en-US");

function comparisonPage(doc, comparison) {
  const { model, overall, captures, by_attack, benign_test: benign } = comparison;
  doc.x = 42;
  doc.y = 42;
  doc.font("Helvetica-Bold").fontSize(11).fillColor(accent)
    .text("MINI-NIDS / UNIVERSITY CAPTURES");
  doc.moveDown(0.5).fillColor(ink).fontSize(23).text("Rules and Isolation Forest");
  doc.moveDown(0.4).font("Helvetica").fontSize(11).text(
    `Of ${overall.references} reviewed incidents, rules detected ${overall.rules}. Flagged windows overlapped ${overall.model} incidents, including ${overall.model_only} additional incidents missed by rules.`,
    { lineGap: 3 },
  );
  function row(values, widths, heading = false) {
    let x = 42;
    const y = doc.y;
    if (heading) doc.rect(x, y, 510, 22).fill("#e6f0f0");
    doc.font(heading ? "Helvetica-Bold" : "Helvetica").fontSize(10).fillColor(ink);
    values.forEach((value, i) => {
      doc.text(String(value), x + 7, y + 6, {
        width: widths[i] - 14, align: i ? "right" : "left", lineBreak: false,
      });
      x += widths[i];
    });
    doc.moveTo(42, y + 22).lineTo(552, y + 22).strokeColor("#dee7e8").stroke();
    doc.x = 42;
    doc.y = y + 22;
  }
  doc.moveDown();
  const incidentColumns = [150, 90, 75, 90, 105];
  row(["Attack family", "Reviewed", "Rules", "Model", "Either"], incidentColumns, true);
  for (const [family, item] of [...Object.entries(by_attack), ["Overall", overall]]) {
    row([family, item.references, item.rules, item.model, item.combined], incidentColumns);
  }
  doc.moveDown().font("Helvetica-Bold").fontSize(14).text("Review workload by capture");
  doc.moveDown(0.5);
  const captureColumns = [195, 95, 110, 110];
  row(["Capture", "Rule alerts", "Windows", "Flagged"], captureColumns, true);
  for (const item of captures) {
    row([item.file, number(item.rule_alerts), number(item.windows), number(item.flagged)], captureColumns);
  }
  doc.moveDown().font("Helvetica-Bold").fontSize(14).text("Benign traffic test");
  doc.moveDown(0.4).font("Helvetica").fontSize(10.5).text(
    `${benign.file} covered ${(benign.duration_seconds / 60).toFixed(2)} minutes. Rules emitted ${benign.rule_alerts} alerts. The model flagged ${benign.flagged} of ${number(benign.windows)} windows, equivalent to ${benign.flagged_per_hour.toFixed(2)} per hour.`,
    { lineGap: 3 },
  );
  doc.moveDown().text(
    `The first ${number(model.fit_windows)} windows of benign1 trained ${model.trees} trees. The next ${number(model.calibration_windows)} calibrated the cutoff at ${model.threshold.toFixed(5)}. Each window covers up to ${model.window_seconds} seconds per directional endpoint pair, protocol and VLAN.`,
    { lineGap: 3 },
  );
  doc.moveDown().fillColor("#536878").text(
    "Model coverage measures overlap by time, endpoints and protocol. A flagged window requires review. The university references cover four attack families. Slowloris contributes workload counts only.",
    { lineGap: 3 },
  );
}

export function writeComparison(response, comparison) {
  const doc = new PDFDocument({ size: "A4", margin: 42 });
  response.setHeader("Content-Type", "application/pdf");
  response.setHeader("Content-Disposition", 'attachment; filename="mini-nids-comparison.pdf"');
  doc.pipe(response);
  comparisonPage(doc, comparison);
  doc.end();
}

export async function writeReport(response, run, overview, filters, comparison) {
  const { stats, traffic, bucketSeconds } = overview;
  const windows = stats.anomaly ? await listAnomalies(run.directory, 1, "") : null;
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
  if (windows) {
    const { summary, items } = windows;
    doc.addPage().font("Helvetica-Bold").fontSize(20).fillColor(ink)
      .text("Network anomalies", 42, 42);
    doc.moveDown(0.6).font("Helvetica").fontSize(11)
      .text(`Isolation Forest flagged ${number(summary.flagged)} of ${number(summary.windows)} windows across this capture. The score cutoff was ${summary.threshold.toFixed(5)}. Rule filters apply to the alert list only.`);
    if (items.length) doc.moveDown().text(`First ${items.length} flagged windows in UTC`);
    for (const item of items) {
      const start = new Date(Number(item.start) * 1000).toISOString().slice(0, 19).replace("T", " ");
      doc.moveDown().font("Helvetica-Bold").fillColor(accent).fontSize(10)
        .text(`${start}   |   ${item.protocol}   |   Score ${Number(item.score).toFixed(5)}`);
      doc.font("Helvetica").fillColor(ink).text(
        `${item.src}  >  ${item.dst}    |    ${number(item.packets)} packets    |    ${number(item.wire_bytes)} bytes`,
      );
    }
  }
  if (comparison) comparisonPage(doc.addPage(), comparison);
  doc.end();
}
