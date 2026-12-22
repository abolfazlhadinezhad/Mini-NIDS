"""Summarize HTTP-1 observations from a completed, hash-verified course run."""

import argparse
import csv
import json
from collections import Counter
from decimal import Decimal
from pathlib import Path

from tools.course_dataset import ROOT, sha256, write_json


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def summarize(inventory, analysis):
    captures = []
    for item in read_json(inventory):
        directory = analysis / item["name"]
        run = read_json(directory / "run.json")
        stats = read_json(directory / "stats.json")
        rule = "HTTP-1"
        if (
            run["status"] != "complete"
            or stats["packets"] != item["packets"]
            or "http_request_headers" not in stats["state_tables"]
            or sha256(Path(run["input"])) != item["analysis_sha256"]
            or sha256(ROOT / "DataSet" / item["source_file"]) != item["source_sha256"]
        ):
            raise ValueError(f"Incomplete run or mismatched course input for {item['name']}")
        with (directory / "alerts.csv").open(encoding="utf-8", newline="") as stream:
            counts = Counter()
            http_alerts = []
            for row in csv.DictReader(stream):
                counts[row["rule_id"]] += 1
                if row["rule_id"] == rule:
                    http_alerts.append(row)
        if counts != stats["alerts_emitted"]:
            raise ValueError(f"Alert CSV disagrees with run statistics for {item['name']}")
        first = min((row["timestamp"] for row in http_alerts), key=Decimal, default=None)
        captures.append(
            {
                "capture": item["name"],
                "file": item["source_file"],
                "sha256": item["source_sha256"],
                "packets": stats["packets"],
                "http_alerts": counts[rule],
                "other_alerts": sum(counts.values()) - counts[rule],
                "first_alert_timestamp": first,
                "max_concurrent_incomplete_headers_in_alerts": max(
                    (
                        json.loads(row["evidence"])["concurrent_incomplete_headers"]
                        for row in http_alerts
                    ),
                    default=None,
                ),
            }
        )
    return {"schema_version": 1, "rule": "HTTP-1", "captures": captures}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--analysis", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    write_json(args.out, summarize(args.inventory, args.analysis))


if __name__ == "__main__":
    main()
