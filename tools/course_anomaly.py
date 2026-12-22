"""Evaluate the frozen forest and rules on identical course runs and references."""

import argparse
import csv
from collections import defaultdict
from decimal import Decimal
from pathlib import Path

from mininids.anomaly import MODEL_PATH, load_model
from tools.course_accuracy import checked_analysis, read_json
from tools.course_dataset import ROOT, sha256, write_json

REFERENCE = ROOT / "reports/evidence/course-references.json"


def overlaps(row, incident):
    """Match observed activity, never the entire span of the enclosing bucket."""
    if row["dst"] != incident["dst"] or incident["src"] and row["src"] != incident["src"]:
        return False
    family = incident["attack"]
    if family == "Port Scan":
        protocol = "UDP" if incident["incident_id"] == "scan-udp" else "TCP"
    else:
        protocol = {"SYN Flood": "TCP", "DNS Spoofing": "DNS", "ARP Spoofing": "ARP"}[family]
    if row["protocol"] != protocol:
        return False
    if family == "SYN Flood" and not int(row["syn_attempts"]):
        return False
    start, end = int(row["first_ns"]), int(row["last_ns"])
    if "packet_timestamps" in incident:
        return any(start <= Decimal(t) * 10**9 <= end for t in incident["packet_timestamps"])
    return start <= Decimal(incident["end"]) * 10**9 and end >= Decimal(incident["start"]) * 10**9


def counts(incidents):
    return {
        "references": len(incidents),
        "rules": sum(i["rules"] for i in incidents),
        "model": sum(i["model"] for i in incidents),
        "both": sum(i["model"] and i["rules"] for i in incidents),
        "combined": sum(i["model"] or i["rules"] for i in incidents),
        "model_only": sum(i["model"] and not i["rules"] for i in incidents),
    }


def compare(inventory, analysis):
    forest = load_model()
    model_hash = sha256(MODEL_PATH)
    inputs = {item["name"]: item for item in read_json(inventory)}
    if inputs["benign-1"]["analysis_sha256"] != forest["training_sha256"]:
        raise ValueError("Forest training input mismatch")
    if inputs["benign-2"]["analysis_sha256"] == forest["training_sha256"]:
        raise ValueError("Training file reused for testing")
    captures, incidents = [], []
    by_attack = defaultdict(list)
    for reference in read_json(REFERENCE)["captures"]:
        name = reference["capture"]
        directory = analysis / name
        source = inputs[name]
        original = ROOT / "DataSet" / reference["file"]
        run = read_json(directory / "run.json")
        stats, reviewed = checked_analysis(directory, source, reference)
        model = stats["anomaly"]
        if (
            sha256(original) != reference["sha256"]
            or source["source_sha256"] != reference["sha256"]
            or sha256(Path(run["input"])) != source["analysis_sha256"]
            or model["model_sha256"] != model_hash
            or model["threshold"] != forest["threshold"]
            or model["protocol_thresholds"] != forest["protocol_thresholds"]
            or model["late_packets"]
            or model["overflow_packets"]
        ):
            raise ValueError(f"Unverified inputs or incomplete feature extraction for {name}")
        with (directory / "anomalies.csv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        if len(rows) != model["flagged"] or any(
            not forest["protocol_thresholds"].get(row["protocol"], forest["threshold"])
            == float(row["threshold"])
            < float(row["score"])
            <= 1
            for row in rows
        ):
            raise ValueError(f"Inconsistent anomaly output for {name}")
        for ref, rule in zip(reference["incidents"], reviewed["incidents"], strict=True):
            matches = [row for row in rows if overlaps(row, ref)]
            result = {
                "capture": name,
                "id": ref["incident_id"],
                "attack": ref["attack"],
                "rules": rule["detected"],
                "model": bool(matches),
                "matching_windows": len(matches),
            }
            incidents.append(result)
            by_attack[result["attack"]].append(result)
        captures.append(
            {
                "capture": name,
                "file": reference["file"],
                "sha256": reference["sha256"],
                "packets": stats["packets"],
                "duration_seconds": stats["duration_seconds"],
                "rule_alerts": sum(stats["alerts_emitted"].values()),
                "windows": model["windows"],
                "flagged": model["flagged"],
            }
        )
    test = next(item for item in captures if item["capture"] == "benign-2")
    hours = test["duration_seconds"] / 3600
    return {
        "model": {
            "sha256": model_hash,
            "trees": len(forest["trees"]),
            **{key: value for key, value in forest.items() if key not in ("trees", "normalizer")},
        },
        "reference_sha256": sha256(REFERENCE),
        "captures": captures,
        "incidents": incidents,
        "by_attack": {family: counts(items) for family, items in by_attack.items()},
        "overall": counts(incidents),
        "benign_test": {
            **test,
            "rule_alerts_per_hour": test["rule_alerts"] / hours,
            "flagged_per_hour": test["flagged"] / hours,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--analysis", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    result = compare(args.inventory, args.analysis)
    write_json(args.out, result)
    print(result["overall"], result["by_attack"], result["benign_test"])


if __name__ == "__main__":
    main()
