"""Compare DNS alert outcomes on identical reviewed course inputs."""

import argparse
import json
from pathlib import Path

from tools.course_accuracy import read_json

ATTACK = "DNS Spoofing"
RULES = ("DNS-1", "DNS-2", "DNS-3")


def reference_incidents(result):
    return {
        (capture["capture"], incident["incident_id"]): incident
        for capture in result["captures"]
        for incident in capture["incidents"]
        if incident["attack"] == ATTACK
    }


def rule_counts(result, rule):
    captures = result["captures"]
    emitted = sum(capture["alert_matrix"].get(rule, 0) for capture in captures)
    false = sum(
        row["count"]
        for capture in captures
        for row in capture["false_alert_reasons"]
        if row["rule"] == rule
    )
    unreviewed = sum(
        row["count"]
        for capture in captures
        for row in capture["unreviewed_rules"]
        if row["rule"] == rule
    )
    return {"true": emitted - false - unreviewed, "false": false, "unreviewed": unreviewed}


def compare(before, after):
    def captures(result):
        return {row["capture"]: (row["sha256"], row["packets"]) for row in result["captures"]}

    for field in ("reference_sha256", "thresholds"):
        if before[field] != after[field]:
            raise ValueError(f"Different {field} in evaluation results")
    if captures(before) != captures(after):
        raise ValueError("Different capture hashes or packet counts")
    before_incidents = reference_incidents(before)
    after_incidents = reference_incidents(after)
    if before_incidents.keys() != after_incidents.keys():
        raise ValueError("Different reference incidents in evaluation results")
    return {
        "reference_sha256": after["reference_sha256"],
        "packets": sum(row["packets"] for row in after["captures"]),
        "captures": len(after["captures"]),
        "dns": {"before": before["by_attack"][ATTACK], "after": after["by_attack"][ATTACK]},
        "overall": {"before": before["overall"], "after": after["overall"]},
        "rules": [
            {"rule": rule, "before": rule_counts(before, rule), "after": rule_counts(after, rule)}
            for rule in RULES
        ],
        "incidents": [
            {
                "id": key[1],
                "resolver": old["src"],
                "client": old["dst"],
                "before_delay_seconds": old["delay_seconds"],
                "after_delay_seconds": after_incidents[key]["delay_seconds"],
            }
            for key, old in before_incidents.items()
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    result = compare(read_json(args.before), read_json(args.after))
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
