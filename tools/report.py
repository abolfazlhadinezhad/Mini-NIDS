"""Build the engineering report from Markdown plus measured validation evidence."""

import argparse
import csv
import json
import xml.etree.ElementTree as ET
from datetime import date
from html import escape
from pathlib import Path

from reportlab.graphics.charts.lineplots import LinePlot
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def build_report(
    source,
    suite_path,
    comparison_path,
    benchmark_path,
    junit_path,
    timeseries_path,
    destination,
    course_summary=None,
    course_comparison=None,
    course_benchmark=None,
    report_date=None,
    course_accuracy=None,
    dns_comparison=None,
    slowloris_results=None,
    anomaly_results=None,
    hybrid_results=None,
    precision_results=None,
    alert_review=None,
):
    suite = json.loads(Path(suite_path).read_text())
    comparison = json.loads(Path(comparison_path).read_text())
    benchmark = json.loads(Path(benchmark_path).read_text())
    junit = ET.parse(junit_path).getroot()
    tests = sum(int(s.attrib.get("tests", 0)) for s in junit.iter("testsuite"))
    failures = sum(
        int(s.attrib.get("failures", 0)) + int(s.attrib.get("errors", 0))
        for s in junit.iter("testsuite")
    )
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            "BodyReport",
            parent=styles["BodyText"],
            fontSize=10,
            leading=14,
            spaceAfter=8,
            alignment=TA_LEFT,
        )
    )
    styles.add(
        ParagraphStyle(
            "CellReport", parent=styles["BodyReport"], fontSize=8, leading=10, spaceAfter=0
        )
    )
    for name in ("Title", "Heading1", "Heading2", "Heading3"):
        styles[name].textColor = colors.HexColor("#183b5b")
        styles[name].keepWithNext = True
    story, paragraph = [], []

    def body(text):
        return Paragraph(escape(text), styles["BodyReport"])

    def flush():
        if paragraph:
            story.append(body(" ".join(paragraph)))
            paragraph.clear()

    for line in Path(source).read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            flush()
            prefix, text = line.split(" ", 1)
            style = {1: "Title", 2: "Heading1", 3: "Heading2"}[min(len(prefix), 3)]
            story.append(Paragraph(escape(text), styles[style]))
        elif not line.strip():
            flush()
        else:
            paragraph.append(line)
    flush()

    def table(rows, widths, padding=6):
        rendered = [
            [Paragraph(escape(str(value)), styles["CellReport"]) for value in row] for row in rows
        ]
        result = Table(rendered, colWidths=widths, repeatRows=1, hAlign="LEFT")
        result.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e6edf3")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), padding),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), padding),
                    ("LINEBELOW", (0, 0), (-1, 0), 0.6, colors.HexColor("#5f7c94")),
                    ("LINEBELOW", (0, 1), (-1, -1), 0.25, colors.HexColor("#d9e0e6")),
                ]
            )
        )
        return result

    story.extend([PageBreak(), Paragraph("Appendix A. Measured evidence", styles["Heading1"])])
    story.append(
        body(
            f"Validation run: {tests} tests; {failures} failures/errors. "
            "Synthetic results below are not measurements on course captures."
        )
    )
    rows = [["Capture", "Rule alert counts"]]
    for name, counts in suite["matrix"].items():
        rows.append([name, ", ".join(f"{key}: {value}" for key, value in counts.items()) or "None"])
    story.extend([table(rows, [90, 410]), Spacer(1, 12)])
    rows = [["Scenario", "TP incidents / FN", "FP alerts", "First delay (s)"]]
    for name, result in suite["evaluation"].items():
        for _, metrics in result["attacks"].items():
            if metrics["reference_intervals"]:
                rows.append(
                    [
                        name,
                        (
                            f"{metrics['true_positive_intervals']} / "
                            f"{metrics['false_negative_intervals']}"
                        ),
                        metrics["false_alerts"],
                        ", ".join(metrics["first_detection_delay_seconds"].values()),
                    ]
                )
    story.extend([table(rows, [90, 130, 90, 190]), Spacer(1, 12)])
    rows = [["Scan port threshold", "Detected scan incidents", "False alerts", "Delay (s)"]]
    for trial in suite["scan_threshold_sensitivity"]:
        if trial["capture"] == "scan":
            m = trial["metrics"]
            rows.append(
                [
                    trial["scan_ports"],
                    m["true_positive_intervals"],
                    m["false_alerts"],
                    ", ".join(m["first_detection_delay_seconds"].values()) or "No detection",
                ]
            )
    story.extend([table(rows, [120, 130, 90, 160]), Spacer(1, 12)])
    fields = sum(sum(r["field_comparisons"].values()) for r in comparison)
    packets = sum(r["packets_compared"] for r in comparison)
    mismatch = sum(len(r["mismatches_first_100"]) for r in comparison)
    story.append(
        body(
            f"Independent tshark comparison: {packets} packets, {fields} field "
            f"comparisons, {mismatch} recorded mismatches. The mismatch list "
            "is capped at 100 per capture; every compared field is counted."
        )
    )
    story.append(
        body(
            f"Synthetic benchmark: {benchmark['packets']:,} packets in "
            f"{benchmark['seconds_with_tracemalloc_and_output_io']:.3f} seconds, "
            f"{benchmark['packets_per_second']:,.1f} packets/s "
            "including allocation tracing/output. "
            f"Peak Python allocations "
            f"{benchmark['peak_python_allocated_bytes'] / 1048576:.2f} MiB; "
            f"peak process RSS {benchmark['peak_process_rss_bytes'] / 1048576:.2f} MiB. "
            f"Python {benchmark['python']} on {benchmark['platform']}."
        )
    )
    rows = [["State table", "Peak entries", "Configured capacity", "Capacity evictions"]]
    for name, entry in benchmark["state_tables"].items():
        rows.append(
            [name, entry["peak_entries"], entry["capacity"], entry["removals"].get("capacity", 0)]
        )
    story.append(table(rows, [180, 90, 110, 120]))
    story.extend([PageBreak(), Paragraph("Appendix B. Synthetic packet rate", styles["Heading1"])])
    with open(timeseries_path, newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    first = int(rows[0]["epoch_second"])
    points = []
    previous = None
    for row in rows:
        second = int(row["epoch_second"]) - first
        if previous is not None and second - previous > 1:
            points.extend([(previous + 1, 0), (second - 1, 0)])
        points.append((second, int(row["packets"])))
        previous = second
    drawing = Drawing(500, 250)
    plot = LinePlot()
    plot.x, plot.y, plot.width, plot.height = 50, 45, 425, 180
    plot.data = [points]
    plot.lines[0].strokeColor = colors.HexColor("#236b9f")
    plot.lines[0].strokeWidth = 1.5
    plot.xValueAxis.valueMin = plot.yValueAxis.valueMin = 0
    plot.xValueAxis.labels.fontSize = plot.yValueAxis.labels.fontSize = 9
    plot.yValueAxis.visibleGrid = True
    plot.yValueAxis.gridStrokeColor = colors.HexColor("#e1e5e9")
    drawing.add(plot)
    drawing.add(String(190, 8, "Seconds since capture start", fontSize=10))
    drawing.add(String(3, 235, "Packets/s", fontSize=10))
    story.extend(
        [
            KeepTogether(
                [
                    drawing,
                    body(
                        "Synthetic SYN capture: a benign prefix, an empty capture gap, then the "
                        "predetermined SYN-only burst. Empty gap seconds are displayed as zero. "
                        "Attack onset is 20 s; first SYN-1 alert is approximately 22 s. "
                        "The rate chart describes this fixture only."
                    ),
                ]
            )
        ]
    )
    story.append(Paragraph("Appendix C. Reproduction and pending evidence", styles["Heading1"]))
    story.append(
        body(
            "Run pytest, generate_fixtures, evaluate_suite, compare_tshark, and benchmark "
            "as documented in README.md. Rebuild this PDF with tools.report using their "
            "JSON/CSV and JUnit outputs. reports/VALIDATION.md records commands and "
            "immutable source references; REQUIREMENTS.md maps each requirement to code "
            "and tests. The instructor captures are supplied in DataSet/. Results from the "
            "available packet-reviewed references cover the reviewed intervals. Held-out "
            "confirmation remains a separate validation step."
        )
    )

    if course_summary:
        course = json.loads(Path(course_summary).read_text(encoding="utf-8"))
        story.extend(
            [PageBreak(), Paragraph("Appendix D. University capture baseline", styles["Heading1"])]
        )
        story.append(body(course["provenance"]))
        rows = [["Capture", "Packets", "Duration (s)", "Rule alert counts"]]
        for entry in course["captures"]:
            stats = entry["stats"]
            counts = stats["alerts_emitted"]
            rows.append(
                [
                    entry["name"],
                    f"{stats['packets']:,}",
                    f"{stats['duration_seconds']:.3f}",
                    ", ".join(f"{rule}: {count}" for rule, count in counts.items()) or "None",
                ]
            )
        story.extend([table(rows, [65, 75, 75, 285]), Spacer(1, 12)])
        for limitation in course["limitations"]:
            story.append(body(limitation))
        story.append(
            body(
                "Five inputs contain PCAPNG despite their .pcap extension; editcap creates "
                "nanosecond PCAP copies. ARP declares snaplen 1500 but has captured frames "
                "up to 49014 bytes; only the normalized copy's global snaplen is repaired. "
                "Original SHA-256 hashes were verified unchanged after analysis. "
                "Decoded DNS responses are excluded from UDP scan fanout after tshark "
                "inspection of the benign capture's false alert (frame 61031). "
                "Generic UDP probe detection and thresholds remain unchanged."
            )
        )
        rows = [["Scan threshold", "Rule alert counts", "Accuracy metrics"]]
        for trial in course["scan_threshold_sensitivity"]:
            rows.append(
                [
                    trial["scan_ports"],
                    ", ".join(f"{r}: {n}" for r, n in trial["alerts_emitted"].items()),
                    "See Appendix E" if course_accuracy else "Unlabeled",
                ]
            )
        story.extend([table(rows, [90, 300, 110]), Spacer(1, 12)])
        if course_comparison:
            compared = json.loads(Path(course_comparison).read_text(encoding="utf-8"))
            story.append(
                body(
                    "Independent comparison against original university files: "
                    f"{sum(r['packets_compared'] for r in compared):,} packets; "
                    f"{sum(sum(r['field_comparisons'].values()) for r in compared):,} fields; "
                    f"{sum(r['mismatch_count'] for r in compared):,} mismatches. "
                    "Unsupported length-based 802.3/LLC frames are compared at the capture "
                    "envelope only; inner protocol fields are not claimed validated."
                )
            )
        if course_benchmark:
            measured = json.loads(Path(course_benchmark).read_text(encoding="utf-8"))
            story.append(
                body(
                    f"Largest supplied file by bytes: DoS-slowloris-stu.pcap "
                    f"({measured['capture_bytes']:,} bytes, {measured['packets']:,} packets). "
                    "Full analysis took "
                    f"{measured['seconds_with_tracemalloc_and_output_io']:.3f} s "
                    f"at {measured['packets_per_second']:,.1f} packets/s, with tracemalloc "
                    "and output I/O included. Peak Python allocations: "
                    f"{measured['peak_python_allocated_bytes'] / 1048576:.2f} MiB; "
                    f"process peak RSS: {measured['peak_process_rss_bytes'] / 1048576:.2f} MiB. "
                    "This measures the mandatory pipeline, not Slowloris detection."
                )
            )
        rate_path = Path(course_summary).parent / "analysis/syn/timeseries.csv"
        if rate_path.is_file():
            with rate_path.open(newline="", encoding="utf-8") as stream:
                rates = list(csv.DictReader(stream))
            first = int(rates[0]["epoch_second"])
            chart = Drawing(500, 250)
            real_plot = LinePlot()
            real_plot.x, real_plot.y, real_plot.width, real_plot.height = 55, 45, 420, 180
            real_plot.data = [
                [(int(row["epoch_second"]) - first, int(row["syn_packets"])) for row in rates]
            ]
            real_plot.lines[0].strokeColor = colors.HexColor("#236b9f")
            real_plot.xValueAxis.valueMin = real_plot.yValueAxis.valueMin = 0
            real_plot.xValueAxis.labels.fontSize = real_plot.yValueAxis.labels.fontSize = 9
            chart.add(real_plot)
            chart.add(String(160, 8, "Seconds since university SYN capture start", fontSize=10))
            chart.add(String(3, 235, "SYN packets/s", fontSize=10))
            story.append(
                KeepTogether(
                    [
                        chart,
                        body(
                            "Observed university SYN capture, including SYN-ACK packets in "
                            "the SYN-bit count. This capture-time rate plot is not an "
                            "independently labeled attack interval or detection-delay metric."
                        ),
                    ]
                )
            )

    def percent(value):
        return f"{value:.1%}" if value is not None else "Unavailable"

    if course_accuracy:
        result = json.loads(Path(course_accuracy).read_text(encoding="utf-8"))
        overall = result["overall"]
        story.extend([PageBreak(), Paragraph("Appendix E. Course accuracy", styles["Heading1"])])
        story.append(
            body(
                f"Detected {overall['true_positive_intervals']} of "
                f"{overall['reference_intervals']} reviewed incidents. "
                f"Of {overall['emitted_alerts']} emitted alerts, "
                f"{overall['true_alerts']} were adjudicated true, {overall['false_alerts']} false, "
                f"and {overall['unreviewed_alerts']} remain unresolved. The original packets were "
                "reviewed independently with tshark. Recall measures reviewed incidents. "
                "Precision uses adjudicated alerts and the bounds account for unresolved alerts."
            )
        )
        rows = [
            ["Attack", "True", "False", "Unresolved", "Detected / total", "Precision", "Recall"]
        ]
        for attack, metrics in [*result["by_attack"].items(), ("Overall", overall)]:
            rows.append(
                [
                    attack,
                    metrics["true_alerts"],
                    metrics["false_alerts"],
                    metrics["unreviewed_alerts"],
                    f"{metrics['true_positive_intervals']} / {metrics['reference_intervals']}",
                    percent(metrics["precision_reviewed"]),
                    percent(metrics["recall_incident_level"]),
                ]
            )
        story.extend([table(rows, [110, 44, 44, 70, 88, 72, 72]), Spacer(1, 10)])
        story.append(
            body(
                "Overall precision across all emitted alerts is bounded by "
                f"{percent(overall['precision_lower_bound'])} to "
                f"{percent(overall['precision_upper_bound'])}. Remaining false alerts in the scan "
                "capture include decoded DNS replies flagged as UDP probes and TCP scans flagged "
                "as SYN floods. See reports/COURSE_ACCURACY.md for the baseline methodology."
            )
        )
        story.append(Paragraph("Port scan threshold sensitivity", styles["Heading2"]))
        rows = [["Ports", "False alerts", "Unresolved", "Precision", "Recall", "Median delay"]]
        for trial in result["scan_threshold_sensitivity"]:
            delay = trial["median_detection_delay_seconds"]
            rows.append(
                [
                    trial["scan_ports"],
                    trial["false_alerts"],
                    trial["unreviewed_alerts"],
                    percent(trial["precision_reviewed"]),
                    percent(trial["recall_incident_level"]),
                    f"{1000 * delay:.3f} ms" if delay is not None else "Unavailable",
                ]
            )
        story.append(table(rows, [60, 90, 90, 90, 80, 90]))

    if dns_comparison:
        result = json.loads(Path(dns_comparison).read_text(encoding="utf-8"))
        before, after = result["dns"]["before"], result["dns"]["after"]
        story.extend(
            [
                PageBreak(),
                Paragraph("Appendix F. DNS rules before and after", styles["Heading1"]),
                body(
                    f"Both runs used {result['captures']} course captures ({result['packets']:,} "
                    "packets), identical thresholds and the same reference catalog. The course "
                    "captures informed the change. Evaluation on separate captures remains open."
                ),
            ]
        )
        rows = [["DNS metric", "Before", "After"]]
        for label, key in (
            ("False alerts", "false_alerts"),
            ("True alerts", "true_alerts"),
            ("Reviewed alert precision", "precision_reviewed"),
            ("Incident recall", "recall_incident_level"),
        ):
            values = [metrics[key] for metrics in (before, after)]
            rows.append([label, *[percent(v) if isinstance(v, float) else v for v in values]])
        rows.append(
            [
                "Detected incidents",
                *[
                    f"{m['true_positive_intervals']} / {m['reference_intervals']}"
                    for m in (before, after)
                ],
            ]
        )
        rows.append(
            [
                "Median detection delay",
                *[f"{m['median_detection_delay_seconds'] * 1000:g} ms" for m in (before, after)],
            ]
        )
        story.extend([table(rows, [270, 115, 115]), Spacer(1, 10)])
        rows = [["Rule", "True before", "True after", "False before", "False after"]]
        for rule in result["rules"]:
            rows.append(
                [
                    rule["rule"],
                    rule["before"]["true"],
                    rule["after"]["true"],
                    rule["before"]["false"],
                    rule["after"]["false"],
                ]
            )
        story.extend([table(rows, [100] * 5), Spacer(1, 10)])
        story.append(
            body(
                "A response on the normal gateway path could previously be flagged after a "
                "conflicting MAC was learned. DNS-2 and DNS-3 now correlate the query's Ethernet "
                "path with resolver-specific ARP evidence, client-scoped response history or a "
                "disputed next hop. The dashboard's Course evaluation page shows the split by rule "
                "and per-incident delays. See reports/COURSE_DNS_COMPARISON.md for reproduction."
            )
        )

    if slowloris_results:
        result = json.loads(Path(slowloris_results).read_text(encoding="utf-8"))
        rows = [["University capture", "Packets analyzed", "HTTP-1 alerts"]]
        for capture in result["captures"]:
            rows.append([capture["file"], f"{capture['packets']:,}", capture["http_alerts"]])
        story.extend(
            [
                PageBreak(),
                Paragraph("Appendix G. Slowloris course results", styles["Heading1"]),
                body(
                    "The analyzer reran all seven course files and verified their SHA-256 hashes."
                ),
                table(rows, [270, 115, 115]),
                Spacer(1, 10),
                body(
                    "HTTP-1 groups simultaneous, incomplete plaintext HTTP request headers from a "
                    "client to the same service. Alerts are rate-limited per group. These "
                    "observations measure rule activity. Precision and recall require "
                    "adjudicated alerts and labeled incidents."
                ),
            ]
        )

    if anomaly_results:
        result = json.loads(Path(anomaly_results).read_text(encoding="utf-8"))
        forest = result["model"]
        test = result["benign_test"]
        totals = result["overall"]
        story.extend(
            [
                PageBreak(),
                Paragraph("Appendix H. V1 rules and Isolation Forest", styles["Heading1"]),
                body(
                    f"Rules detected {totals['rules']} of {totals['references']} reviewed "
                    f"incidents ({percent(totals['rules'] / totals['references'])}). "
                    f"Flagged windows overlapped {totals['model']} incidents. "
                    f"The model added {totals['model_only']} incidents to the rule results, "
                    f"giving combined coverage of "
                    f"{percent(totals['combined'] / totals['references'])}."
                ),
            ]
        )
        rows = [["Family", "Reviewed", "Rules", "Model overlap", "Either", "Model only"]]
        for name, item in [*result["by_attack"].items(), ("Overall", totals)]:
            rows.append(
                [
                    name,
                    item["references"],
                    item["rules"],
                    item["model"],
                    item["combined"],
                    item["model_only"],
                ]
            )
        story.extend(
            [
                table(rows, [110, 75, 65, 95, 70, 85]),
                Spacer(1, 10),
                body(
                    "A model match requires the same protocol and observed participants within "
                    "the reviewed interval. ARP and DNS also require a reviewed packet timestamp "
                    "inside the observed span. Overlap indicates a candidate for investigation. "
                    "The model assigns no attack class. Slowloris lacks reviewed intervals."
                ),
                Paragraph("Workload on all seven captures", styles["Heading2"]),
            ]
        )
        rows = [["Capture", "Rule alerts", "Scored windows", "Flagged windows"]]
        for item in result["captures"]:
            rows.append(
                [item["file"], item["rule_alerts"], f"{item['windows']:,}", item["flagged"]]
            )
        story.extend(
            [
                table(rows, [190, 90, 110, 110]),
                Spacer(1, 10),
                body(
                    f"The {test['duration_seconds'] / 60:.2f} minute benign2 test produced "
                    f"{test['rule_alerts']} rule alerts and {test['flagged']} flagged windows "
                    f"({test['flagged_per_hour']:.2f} per hour). This short capture estimates "
                    "review workload for the tested network. Both benign files informed earlier "
                    "rule development."
                ),
                Paragraph("Training and calibration", styles["Heading2"]),
                body(
                    f"The first {forest['fit_windows']:,} directional windows in benign1 trained "
                    f"{forest['trees']} trees. The next {forest['calibration_windows']:,} set a "
                    f"{percent(forest['quantile'])} quantile cutoff of {forest['threshold']:.6f}. "
                    "Each 30-second UTC bucket groups traffic by VLAN, endpoints and protocol. "
                    "Features describe volume, packet sizes, port diversity, TCP flags, DNS "
                    "responses and ARP replies. Addresses and payloads are excluded from scoring."
                ),
            ]
        )

    if hybrid_results:
        result = json.loads(Path(hybrid_results).read_text(encoding="utf-8"))
        before, totals = result["before"], result["overall"]
        metrics = result["rule_metrics"]
        rows = [["Family", "Reviewed", "Model V1 / V2", "Rules V1 / V2", "Union V1 / V2"]]
        for name, item in [*result["by_attack"].items(), ("Overall", totals)]:
            old = before["overall"] if name == "Overall" else before["by_attack"][name]
            rows.append(
                [
                    name,
                    item["references"],
                    *[f"{old[key]} / {item[key]}" for key in ("model", "rules", "combined")],
                ]
            )
        story.extend(
            [
                PageBreak(),
                Paragraph("Appendix I. Hybrid detection, V1 to V2", styles["Heading1"]),
                body(
                    f"The same {sum(c['packets'] for c in result['captures']):,} packets and "
                    f"{totals['references']} reviewed incidents were used for both versions. "
                    f"Combined coverage rose from {before['overall']['combined']} to "
                    f"{totals['combined']} incidents. ARP-2 detected {totals['arp_recovered']} "
                    "previously missed incidents. These are development results on partial labels."
                ),
                table(rows, [110, 75, 105, 105, 105]),
                Spacer(1, 10),
                body(
                    f"Model overlap rose from {before['overall']['model']} to {totals['model']}. "
                    "Combining V2 flags with the original rules would span "
                    f"{totals['old_rules_v2']} incidents for review. The model added "
                    f"{totals['model_only']} beyond the updated rules. Overlap uses the time, "
                    "participant and protocol criteria from Appendix H. "
                    "Slowloris contributes workload counts only."
                ),
                Paragraph("How decisions are made", styles["Heading2"]),
                body(
                    "ARP-2 retains stable mappings for 30 minutes of inactivity and groups "
                    "repeated unsolicited conflicts by target over 60 seconds. "
                    f"Isolation Forest uses {len(result['model']['features'])} "
                    "features including flow age, completion, timing and address changes. "
                    "Each eligible window with evidence appears once as rule only, model only "
                    "or both. Model-only flags go to review without an attack label."
                ),
                body(
                    "Newly covered incidents: "
                    + ", ".join(i["id"] for i in result["incidents"] if i["recovered"])
                ),
                Paragraph("Workload and limitations", styles["Heading2"]),
            ]
        )
        rows = [["Capture", "Alerts V1 / V2", "Flags V1 / V2", "Model only V2", "Both V2"]]
        for item in result["captures"]:
            rows.append(
                [
                    item["file"],
                    f"{item['previous_rule_alerts']} / {item['rule_alerts']}",
                    f"{item['previous_flagged']} / {item['flagged']}",
                    item["decisions"].get("review", 0),
                    item["decisions"].get("corroborated", 0),
                ]
            )
        story.extend(
            [
                table(rows, [150, 90, 90, 100, 70]),
                Spacer(1, 10),
                body(
                    f"Of {metrics['emitted_alerts']} rule alerts, {metrics['true_alerts']} matched "
                    f"reviewed attacks, {metrics['false_alerts']} were false and "
                    f"{metrics['unreviewed_alerts']} remain unreviewed. Reviewed precision was "
                    f"{percent(metrics['precision_reviewed'])}. Full precision lies between "
                    f"{percent(metrics['precision_lower_bound'])} and "
                    f"{percent(metrics['precision_upper_bound'])}."
                ),
                body(
                    "V2 uses the same benign1 split as V1. For protocols with at least 256 windows "
                    "in each period, the higher of the two 99.9th percentiles sets the cutoff. "
                    "Other protocols use the calibration percentile. The shared cutoff initially "
                    "flagged 28 benign2 windows. That observation and earlier misses informed "
                    "development. Generalization requires new independently labeled captures."
                ),
            ]
        )

    if precision_results:
        result = json.loads(Path(precision_results).read_text(encoding="utf-8"))
        audit = result["precision"]
        old, new = audit["baseline"], result["rule_metrics"]
        rows = [["Rule evaluation", "Hybrid V2", "Hybrid V2.1"]]
        for label, field in (
            ("Emitted alerts", "emitted_alerts"),
            ("Matched alerts", "true_alerts"),
            ("Reviewed false alerts", "false_alerts"),
            ("Unreviewed alerts", "unreviewed_alerts"),
        ):
            rows.append([label, old[field], new[field]])
        rows.append(["Reviewed precision", *[percent(m["precision_reviewed"]) for m in (old, new)]])
        rows.append(
            [
                "Reviewed incidents detected",
                *[
                    f"{m['true_positive_intervals']} / {m['reference_intervals']}"
                    for m in (old, new)
                ],
            ]
        )
        for name, counts in audit["false_by_rule"].items():
            rows.append([f"{name} false alerts", counts["before"], counts["after"]])
        story.extend(
            [
                PageBreak(),
                Paragraph("Appendix J. Reducing false alerts", styles["Heading1"]),
                body(
                    f"Both versions analyzed {sum(c['packets'] for c in result['captures']):,} "
                    "packets using identical course references and Isolation Forest outputs. "
                    f"False alerts in review fell from {old['false_alerts']} "
                    f"to {new['false_alerts']}. "
                    f"Comparing individual incident IDs found {len(audit['lost_incidents'])} "
                    "previous detections lost."
                ),
                table(rows, [240, 130, 130]),
                Spacer(1, 10),
                Paragraph("What changed in the detector", styles["Heading2"]),
                body(
                    "SCAN-UDP now checks partial DNS responses before counting destination ports. "
                    "It examines the UDP length, response header and visible question labels. "
                    "The packet remains marked as truncated. Source port 53 alone is insufficient."
                ),
                body(
                    "SYN-1 tracks destination refusals that acknowledge a recorded connection "
                    "attempt. When refusals span many ports, the remaining attempt rate must "
                    "still reach the flood threshold. The scan detector continues to evaluate "
                    "the original traffic."
                ),
            ]
        )
        rows = [["Capture", "Alerts V2", "Alerts V2.1", "False V2", "False V2.1"]]
        for item in result["captures"]:
            rows.append(
                [
                    item["file"],
                    item["baseline_rule_alerts"],
                    item["rule_alerts"],
                    item["baseline_false_alerts"],
                    item["false_alerts"],
                ]
            )
        story.extend(
            [
                table(rows, [160, 85, 85, 85, 85]),
                Spacer(1, 10),
                Paragraph("Limits of the result", styles["Heading2"]),
                body(
                    f"With {new['unreviewed_alerts']} unresolved alerts, full precision lies "
                    f"between {percent(new['precision_lower_bound'])} and "
                    f"{percent(new['precision_upper_bound'])}. Reviewed precision excludes these "
                    "alerts. Slowloris has no reviewed incidents. The same captures informed "
                    "tuning, so independent validation requires newly labeled traffic."
                ),
            ]
        )

    if alert_review:
        review = json.loads(Path(alert_review).read_text(encoding="utf-8"))
        counts = review["counts"]
        http = [a for a in review["alerts"] if a["rule"] == "HTTP-1"]
        udp = [a for a in review["alerts"] if a["rule"] == "SCAN-UDP"]
        rows = [["ID", "Frame", "Stream", "Age (s)", "Adds", "Parallel", "ACK frame", "400 frame"]]
        for item in http:
            rows.append(
                [
                    item[key]
                    for key in (
                        "id",
                        "frame",
                        "stream",
                        "age_seconds",
                        "extensions",
                        "parallel_streams",
                        "ack_frame",
                        "response_frame",
                    )
                ]
            )
        story.extend(
            [
                PageBreak(),
                Paragraph("Appendix K. Packet review of unlabeled alerts", styles["Heading1"]),
                body(
                    f"Of {len(review['alerts'])} alerts outside the original reference set, "
                    f"{counts['supported']} support Slowloris behavior, "
                    f"{counts['likely_false']} are likely false alarms and "
                    f"{counts['scan_like']} show scan-like activity of uncertain intent. "
                    "These retrospective findings leave the original 27 incidents unchanged."
                ),
                Paragraph("HTTP-1   /   DoS-slowloris-stu.pcap", styles["Heading2"]),
                body(
                    f"The alerts arose on {review['http_streams']} triggering TCP streams. "
                    "Headers remained incomplete through repeated extensions. The peer "
                    "acknowledged the bytes and later returned HTTP 400. Each row represents "
                    "an alert. Multiple rows can describe one incident."
                ),
                table(rows, [40, 55, 55, 65, 50, 65, 85, 85], padding=2),
                Spacer(1, 8),
                body(
                    "Age starts at the first header byte. Adds excludes retransmissions. "
                    "Parallel counts overlapping streams supported by retrospective evidence. "
                    "Frame numbers refer to the original capture."
                ),
            ]
        )
        rows = [["ID", "Frame", "Destination", "Ports", "Replies", "Pairs", "ICMP", "Finding"]]
        labels = {
            "likely_false": "Likely false",
            "scan_like": "Scan-like",
            "uncertain": "Unresolved",
        }
        for item in udp:
            rows.append(
                [
                    item["id"],
                    item["frame"],
                    item["dst"],
                    item["ports"],
                    item["reply_ports"],
                    item["same_size_pairs"],
                    item["refused_ports"],
                    labels[item["verdict"]],
                ]
            )
        sweep = next((a for a in udp if a["verdict"] == "scan_like"), None)
        story.extend(
            [
                PageBreak(),
                Paragraph("Appendix K continued. UDP evidence", styles["Heading1"]),
                Paragraph("SCAN-UDP   /   DNSspoofing-stu.pcap", styles["Heading2"]),
                body(
                    "Counts refer to distinct destination ports over the ten seconds ending at "
                    "each alert. Replies and quoted ICMP refusals must follow a corresponding "
                    "send within two seconds. Pairs counts ports with the most common combination "
                    "of request and reply sizes."
                ),
                table(rows, [38, 55, 100, 50, 50, 45, 45, 117], padding=3),
                Spacer(1, 10),
                body(
                    "The likely false alarms showed a consistent exchange on at least 75% of "
                    "ports with no matching refusals. This suggests application traffic. "
                    "The cutoff is a review heuristic chosen for these captures."
                ),
            ]
        )
        if sweep:
            story.append(
                body(
                    f"Across the review period, traffic to {sweep['dst']} reached "
                    f"{sweep['context_ports']:,} ports and drew {sweep['context_refusals']} ICMP "
                    "port refusals without UDP replies. The pattern resembles scanning. "
                    "Endpoint logs or scenario labels are needed to determine intent."
                )
            )
        story.append(body(f"Packet extraction used {review['tool']}"))

    def decorate(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#617180"))
        canvas.drawString(
            45, A4[1] - 28, f"Mini-NIDS | Engineering report | {report_date or date.today()}"
        )
        canvas.drawRightString(A4[0] - 45, 25, str(document.page))
        canvas.restoreState()

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as stream:
        doc = SimpleDocTemplate(
            stream,
            pagesize=A4,
            rightMargin=45,
            leftMargin=45,
            topMargin=48,
            bottomMargin=40,
            title="Mini-NIDS engineering report",
            author="Mini-NIDS project",
        )
        doc.build(story, onFirstPage=decorate, onLaterPages=decorate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("docs/REPORT.md"))
    for name in ("suite", "comparison", "benchmark", "junit", "timeseries", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in (
        "course-summary",
        "course-comparison",
        "course-benchmark",
        "course-accuracy",
        "dns-comparison",
        "slowloris-results",
        "anomaly-results",
        "hybrid-results",
        "precision-results",
        "alert-review",
    ):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--date", type=date.fromisoformat, help="report date in local timezone")
    args = parser.parse_args()
    build_report(
        args.source,
        args.suite,
        args.comparison,
        args.benchmark,
        args.junit,
        args.timeseries,
        args.out,
        args.course_summary,
        args.course_comparison,
        args.course_benchmark,
        args.date,
        args.course_accuracy,
        args.dns_comparison,
        args.slowloris_results,
        args.anomaly_results,
        args.hybrid_results,
        args.precision_results,
        args.alert_review,
    )
    print(f"Created {args.out}")


if __name__ == "__main__":
    main()
