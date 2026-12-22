"""Compute course accuracy from frozen review labels and complete detector runs."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from mininids.config import Config
from mininids.evaluation import ATTACKS
from mininids.reviewed_evaluation import COUNT_FIELDS, evaluate_reviewed, summarize


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def checked_analysis(directory, inventory, reference, scan_ports=20):
    run = read_json(directory / "run.json")
    stats = read_json(directory / "stats.json")
    expected = Config().as_dict()
    expected["scan_ports"] = scan_ports
    if run["status"] != "complete" or run["config"] != expected:
        raise ValueError(f"Incomplete run or unexpected thresholds: {directory}")
    if stats["packets"] != inventory["packets"]:
        raise ValueError(f"Capture packet count disagrees with inventory: {directory}")
    result = evaluate_reviewed(
        directory / "alerts.csv", reference["incidents"], reference["negative_scopes"]
    )
    if result["alert_matrix"] != stats["alerts_emitted"]:
        raise ValueError(f"Alert CSV disagrees with run statistics: {directory}")
    return stats, result


def aggregate(captures, attack=None):
    selected_attacks = [attack] if attack else ATTACKS
    counts = Counter(dict.fromkeys(COUNT_FIELDS, 0))
    delays = []
    for capture in captures:
        for family in selected_attacks:
            counts.update({key: capture["attacks"][family][key] for key in COUNT_FIELDS})
        delays.extend(
            incident["delay_seconds"]
            for incident in capture["incidents"]
            if incident["attack"] in selected_attacks and incident["detected"]
        )
    return summarize(counts, delays)


def evaluate_course(references_path, course_directory):
    references_path, course_directory = Path(references_path), Path(course_directory)
    references = read_json(references_path)
    inventory = {row["name"]: row for row in read_json(course_directory / "inventory.json")}
    captures = []
    for reference in references["captures"]:
        name = reference["capture"]
        source = inventory[name]
        if source["source_sha256"] != reference["sha256"]:
            raise ValueError(f"Reviewed capture hash differs from the analyzed input: {name}")
        stats, result = checked_analysis(course_directory / "analysis" / name, source, reference)
        captures.append(
            {
                "capture": name,
                "file": source["source_file"],
                "scenario": source["scenario"],
                "sha256": reference["sha256"],
                "packets": stats["packets"],
                "duration_seconds": stats["duration_seconds"],
                "malformed_packets": stats["malformed_packets"],
                "truncated_packets": stats["truncated_packets"],
                "review_filter": reference["display_filter"],
                "observations": reference["observations"],
                **result,
                "metrics": aggregate([result]),
            }
        )
    if set(inventory) != {row["capture"] for row in captures}:
        raise ValueError("Every course capture must have a review entry")
    scan_reference = next(row for row in references["captures"] if row["capture"] == "scan")
    scan_results = next(row for row in captures if row["capture"] == "scan")
    sensitivity = []
    for threshold in (10, 20, 40):
        if threshold == 20:
            result = scan_results
        else:
            _, result = checked_analysis(
                course_directory / "analysis" / f"scan-scan-{threshold}",
                inventory["scan"],
                scan_reference,
                scan_ports=threshold,
            )
        sensitivity.append({"scan_ports": threshold, **result["attacks"]["Port Scan"]})
    return {
        "schema_version": 1,
        "reference_sha256": hashlib.sha256(
            json.dumps(references, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "reference_tool": references["tool"],
        "method": references["method"],
        "thresholds": Config().as_dict(),
        "overall": aggregate(captures),
        "by_attack": {attack: aggregate(captures, attack) for attack in ATTACKS},
        "captures": captures,
        "scan_threshold_sensitivity": sensitivity,
        "limitations": [
            "Incident recall covers the packet-reviewed incidents only. "
            "The dataset has no instructor-supplied exhaustive interval labels.",
            "Precision is reported for adjudicated alerts; unresolved alerts are excluded "
            "from this conditional ratio and included in the full-alert bounds.",
            "The provided benign scenarios were used previously to fix a detector issue "
            "and are not held-out test data.",
            "Slowloris is outside the implemented attack families. Its capture is listed "
            "for completeness and does not contribute a reference incident.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--references", type=Path, required=True)
    parser.add_argument("--course-run", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate_course(args.references, args.course_run)
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(json.dumps(result["overall"], indent=2))


if __name__ == "__main__":
    main()
