import PDFDocument from "pdfkit";
import { filteredAlerts, listAnomalies } from "./data.js";

const ink = "#172d3d";
const accent = "#176d73";
const number = (value) => Number(value ?? 0).toLocaleString("en-US");

function comparisonPage(doc, comparison) {
  const {
    overall,
    captures,
    by_attack,
    before,
    rule_metrics: metrics,
    precision,
  } = comparison;
  const baseline = precision.baseline;
  const pct = (value) =>
    value == null ? "N/A" : (100 * value).toFixed(1) + "%";
  doc.x = 42;
  doc.y = 42;
  doc
    .font("Helvetica-Bold")
    .fontSize(11)
    .fillColor(accent)
    .text("MINI-NIDS / UNIVERSITY CAPTURES");
  doc
    .moveDown(0.5)
    .fillColor(ink)
    .fontSize(23)
    .text("Hybrid detection  /  Rule precision");
  doc
    .moveDown(0.4)
    .font("Helvetica")
    .fontSize(11)
    .text(
      `Reviewed false alerts fell from ${baseline.false_alerts} to ${metrics.false_alerts}. The revised rules detected ${overall.rules} of ${overall.references} reviewed incidents, with ${precision.lost_incidents.length} earlier detections lost. Both runs used the same captures, labels and model.`,
      { lineGap: 3 },
    );
  function row(values, widths, heading = false) {
    let x = 42;
    const y = doc.y;
    if (heading) doc.rect(x, y, 510, 22).fill("#e6f0f0");
    doc
      .font(heading ? "Helvetica-Bold" : "Helvetica")
      .fontSize(10)
      .fillColor(ink);
    values.forEach((value, i) => {
      doc.text(String(value), x + 7, y + 6, {
        width: widths[i] - 14,
        align: i ? "right" : "left",
        lineBreak: false,
      });
      x += widths[i];
    });
    doc
      .moveTo(42, y + 22)
      .lineTo(552, y + 22)
      .strokeColor("#dee7e8")
      .stroke();
    doc.x = 42;
    doc.y = y + 22;
  }
  doc.moveDown();
  const widths = [180, 95, 95, 140];
  row(["Rule alerts", "V2", "V2.1", "Change"], widths, true);
  for (const [label, key] of [
    ["All alerts", "emitted_alerts"],
    ["Confirmed", "true_alerts"],
    ["False", "false_alerts"],
    ["Unreviewed", "unreviewed_alerts"],
  ]) {
    row(
      [label, baseline[key], metrics[key], metrics[key] - baseline[key]],
      widths,
    );
  }
  row(
    [
      "Reviewed precision",
      pct(baseline.precision_reviewed),
      pct(metrics.precision_reviewed),
      "Reviewed subset only",
    ],
    widths,
  );
  row(
    [
      "Detected incidents",
      baseline.true_positive_intervals + " / " + baseline.reference_intervals,
      metrics.true_positive_intervals + " / " + metrics.reference_intervals,
      "Same references",
    ],
    widths,
  );
  doc
    .moveDown()
    .fontSize(10)
    .text(
      Object.entries(precision.false_by_rule)
        .map(
          ([rule, counts]) =>
            `${rule} false alerts: ${counts.before} to ${counts.after}`,
        )
        .join("     |     "),
    );
  doc
    .moveDown(0.5)
    .text(
      "UDP scan detection recognizes partial DNS replies. SYN flood detection accounts for verified connection refusals across many ports. The same V2 forest flags remain available for review.",
      { lineGap: 2 },
    );
  doc.moveDown().font("Helvetica-Bold").fontSize(13).text("Incident coverage");
  doc.moveDown(0.4);
  const columns = [120, 55, 110, 110, 115];
  row(
    ["Family", "Total", "Model V1 / V2", "Rules V1 / V2.1", "Union V1 / V2.1"],
    columns,
    true,
  );
  for (const [family, item] of [
    ...Object.entries(by_attack),
    ["Overall", overall],
  ]) {
    const old =
      family === "Overall" ? before.overall : before.by_attack[family];
    row(
      [
        family,
        item.references,
        ...["model", "rules", "combined"].map((k) => old[k] + " / " + item[k]),
      ],
      columns,
    );
  }
  doc
    .moveDown()
    .font("Helvetica-Bold")
    .fontSize(13)
    .text("Workload on all captures");
  doc.moveDown(0.4);
  const captureColumns = [165, 145, 85, 115];
  row(
    ["Capture", "Alerts V1 / V2 / V2.1", "Windows", "Flags V1 / V2"],
    captureColumns,
    true,
  );
  for (const item of captures) {
    row(
      [
        item.file,
        [item.previous_rule_alerts, item.baseline_rule_alerts, item.rule_alerts]
          .map(number)
          .join(" / "),
        number(item.windows),
        number(item.previous_flagged) + " / " + number(item.flagged),
      ],
      captureColumns,
    );
  }
  doc
    .moveDown()
    .font("Helvetica")
    .fontSize(10)
    .fillColor("#435e6c")
    .text(
      `The original references omit ${metrics.unreviewed_alerts} alerts. Full precision under those labels ranges from ${pct(metrics.precision_lower_bound)} to ${pct(metrics.precision_upper_bound)}. The next pages show a separate packet review. These captures informed tuning. Independent validation requires new labeled traffic.`,
      { lineGap: 2 },
    );
  if (comparison.review) reviewPages(doc, comparison.review);
}

function reviewPages(doc, review) {
  const { counts, alerts } = review;
  for (const http of [true, false]) {
    const records = alerts.filter((item) => (item.rule === "HTTP-1") === http);
    doc
      .addPage()
      .font("Helvetica-Bold")
      .fontSize(11)
      .fillColor(accent)
      .text("MINI-NIDS / PACKET REVIEW", 42, 42);
    doc
      .moveDown(0.5)
      .fontSize(21)
      .fillColor(ink)
      .text(http ? "Slowloris evidence" : "UDP scan evidence");
    doc
      .moveDown(0.5)
      .font("Helvetica")
      .fontSize(10)
      .text(
        http
          ? `${counts.supported} alerts across ${review.http_streams} triggering TCP streams support Slowloris behavior. The client repeatedly extended incomplete headers. The peer acknowledged the bytes and later returned HTTP 400. These alerts can refer to the same incident.`
          : `${counts.likely_false} alerts likely reflect application exchanges. The other ${counts.scan_like} show a scan pattern, but intent is unresolved. Counts cover distinct ports in the 10 seconds ending at each alert. Replies and quoted ICMP refusals must follow a matching send within two seconds.`,
        { lineGap: 2 },
      );
    doc
      .moveDown(0.6)
      .font("Helvetica-Bold")
      .fillColor(accent)
      .text(
        http
          ? "DoS-slowloris-stu.pcap   /   HTTP-1"
          : "DNSspoofing-stu.pcap   /   SCAN-UDP",
      );
    const widths = http
      ? [40, 65, 60, 65, 50, 60, 75, 95]
      : [42, 55, 107, 54, 51, 46, 45, 110];
    const row = (cells, i) => {
      const y = 172 + i * 16;
      if (i % 2 === 0) doc.rect(42, y, 510, 16).fill(i ? "#f2f7f7" : "#deeeee");
      doc
        .font(i ? "Helvetica" : "Helvetica-Bold")
        .fontSize(9)
        .fillColor(ink);
      let x = 42;
      cells.forEach((value, j) => {
        doc.text(String(value), x + 5, y + 4, {
          width: widths[j] - 10,
          lineBreak: false,
        });
        x += widths[j];
      });
    };
    row(
      http
        ? [
            "ID",
            "Frame",
            "Stream",
            "Age (s)",
            "Adds",
            "Parallel",
            "ACK frame",
            "400 frame",
          ]
        : [
            "ID",
            "Frame",
            "Destination",
            "Ports",
            "Replies",
            "Pairs",
            "ICMP",
            "Finding",
          ],
      0,
    );
    records.forEach((a, i) =>
      row(
        http
          ? [
              a.id,
              a.frame,
              a.stream,
              a.age_seconds,
              a.extensions,
              a.parallel_streams,
              a.ack_frame,
              a.response_frame,
            ]
          : [
              a.id,
              a.frame,
              a.dst,
              number(a.ports),
              a.reply_ports,
              a.same_size_pairs,
              a.refused_ports,
              a.verdict === "likely_false"
                ? "Likely false"
                : a.verdict === "scan_like"
                  ? "Scan-like"
                  : "Unresolved",
            ],
        i + 1,
      ),
    );
    const sweep = records.find((a) => a.verdict === "scan_like");
    doc
      .font("Helvetica")
      .fontSize(9.5)
      .fillColor("#435e6c")
      .text(
        http
          ? "Adds counts distinct header extensions. Parallel counts overlapping streams with matching evidence in retrospective review. Frame numbers refer to the original capture."
          : `Pairs counts ports sharing the most frequent request and reply sizes. At least 75% paired and no refusals suggest application traffic. The scan-like destination received traffic on ${number(sweep?.context_ports)} ports with ${number(sweep?.context_refusals)} ICMP port refusals across the review period. Endpoint logs would help establish intent.\n\nThese estimates leave the original reference metrics unchanged.`,
        42,
        172 + (records.length + 2) * 16,
        { width: 510, lineGap: 2 },
      );
  }
}

export function writeComparison(response, comparison) {
  const doc = new PDFDocument({ size: "A4", margin: 42 });
  response.setHeader("Content-Type", "application/pdf");
  response.setHeader(
    "Content-Disposition",
    'attachment; filename="mini-nids-comparison.pdf"',
  );
  doc.pipe(response);
  comparisonPage(doc, comparison);
  doc.end();
}

export async function writeReport(
  response,
  run,
  overview,
  filters,
  comparison,
) {
  const { stats, traffic, bucketSeconds } = overview;
  const windows = stats.anomaly
    ? await listAnomalies(run.directory, 1, "")
    : null;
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
    .text(
      `Source: ${run.source} | ${run.mode === "live" ? "Live analysis" : "Offline analysis"} | UTC`,
    );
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
    const decisions = summary.decisions;
    const note = decisions
      ? `Hybrid V2 uses protocol cutoffs. Rule only: ${number(decisions.rule)}. Model only: ${number(decisions.review)}. Both: ${number(decisions.corroborated)}.`
      : `The score cutoff was ${summary.threshold.toFixed(5)}.`;
    doc
      .addPage()
      .font("Helvetica-Bold")
      .fontSize(20)
      .fillColor(ink)
      .text("Network anomalies", 42, 42);
    doc
      .moveDown(0.6)
      .font("Helvetica")
      .fontSize(11)
      .text(
        `Isolation Forest flagged ${number(summary.flagged)} of ${number(summary.windows)} windows across this capture. ${note} Rule filters apply to the alert list only.`,
      );
    if (items.length)
      doc.moveDown().text(`First ${items.length} flagged windows in UTC`);
    for (const item of items) {
      const start = new Date(Number(item.start) * 1000)
        .toISOString()
        .slice(0, 19)
        .replace("T", " ");
      doc
        .moveDown()
        .font("Helvetica-Bold")
        .fillColor(accent)
        .fontSize(10)
        .text(
          `${start}   |   ${item.protocol}   |   Score ${Number(item.score).toFixed(5)}   |   Cutoff ${Number(item.threshold ?? summary.threshold).toFixed(5)}`,
        );
      doc
        .font("Helvetica")
        .fillColor(ink)
        .text(
          `${item.src}  >  ${item.dst}    |    ${number(item.packets)} packets    |    ${number(item.wire_bytes)} bytes`,
        );
    }
  }
  if (comparison) comparisonPage(doc.addPage(), comparison);
  doc.end();
}
