"""Compare verified V2 runs to frozen V1 results on the same reviewed incidents."""

import argparse
import csv
from collections import Counter
from decimal import Decimal
from pathlib import Path

from mininids.reviewed_evaluation import evaluate_reviewed
from tools.course_accuracy import aggregate, read_json
from tools.course_anomaly import REFERENCE, compare, counts
from tools.course_dataset import ROOT, sha256, write_json

BASELINE = ROOT / "reports/evidence/course-anomaly.json"


def rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        yield from csv.DictReader(stream)


def check_decisions(directory, model):
    decisions = Counter()
    flags = rows(directory / "anomalies.csv")
    for row in rows(directory / "hybrid.csv"):
        decision = row.pop("decision")
        rules = row.pop("rules")
        marked = row.pop("model_flag")
        threshold = model["protocol_thresholds"].get(row["protocol"], model["threshold"])
        flagged = float(row["score"]) > threshold
        expected = ("corroborated" if rules else "review") if flagged else "rule"
        if (
            float(row["threshold"]) != threshold
            or not (rules or flagged)
            or decision != expected
            or marked != str(int(flagged))
            or (flagged and next(flags, None) != row)
        ):
            raise ValueError(f"Incorrect hybrid decision in {directory}")
        decisions[decision] += 1
    if next(flags, None) or decisions != model["decisions"]:
        raise ValueError(f"Incomplete hybrid output in {directory}")
    return dict(decisions)


def evaluate(inventory, analysis):
    after = compare(inventory, analysis)
    before = read_json(BASELINE)
    if (
        before["reference_sha256"] != after["reference_sha256"]
        or before["model"]["training_sha256"] != after["model"]["training_sha256"]
        or before["model"]["sha256"] != sha256(ROOT / "mininids/forest.json.gz")
        or counts(before["incidents"]) != before["overall"]
    ):
        raise ValueError("Incompatible V1 reference set, training input or model")
    after["before"] = {key: before[key] for key in ("overall", "by_attack", "model", "benign_test")}
    after["baseline_sha256"] = sha256(BASELINE)
    reviews = []
    evidence = {}
    for previous, current, ref in zip(
        before["captures"], after["captures"], read_json(REFERENCE)["captures"], strict=True
    ):
        if any(previous[k] != current[k] for k in ("capture", "sha256", "packets", "windows")):
            raise ValueError("Different capture or window population")
        name = current["capture"]
        directory = analysis / name
        stats = read_json(directory / "stats.json")
        current["decisions"] = check_decisions(directory, stats["anomaly"])
        current["previous_flagged"] = previous["flagged"]
        current["previous_rule_alerts"] = previous["rule_alerts"]
        alerts = directory / "alerts.csv"
        review = evaluate_reviewed(alerts, ref["incidents"], ref["negative_scopes"])
        reviews.append(review)
        arp = {
            (row["src"], row["dst"], Decimal(row["timestamp"]))
            for row in rows(alerts)
            if row["rule_id"] == "ARP-2"
        }
        for item in review["incidents"]:
            first = item["first_alert_timestamp"]
            behavior = bool(
                first
                and item["attack"] == "ARP Spoofing"
                and (item["src"], item["dst"], Decimal(first)) in arp
            )
            evidence[name, item["incident_id"]] = (first, behavior)

    for old, new in zip(before["incidents"], after["incidents"], strict=True):
        if any(old[k] != new[k] for k in ("capture", "id", "attack")):
            raise ValueError("Incident identities differ")
        first, behavior = evidence[new["capture"], new["id"]]
        new.update(
            previous_rules=old["rules"],
            previous_model=old["model"],
            first_alert=first,
            arp_history=behavior,
            recovered=not (old["rules"] or old["model"]) and (new["rules"] or new["model"]),
        )
    after["rule_metrics"] = aggregate(reviews)
    after["overall"]["old_rules_v2"] = sum(
        i["previous_rules"] or i["model"] for i in after["incidents"]
    )
    after["overall"]["recovered"] = sum(i["recovered"] for i in after["incidents"])
    after["overall"]["arp_recovered"] = sum(
        i["recovered"] and i["arp_history"] for i in after["incidents"]
    )
    return after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("inventory", "analysis", "out"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    result = evaluate(args.inventory, args.analysis)
    write_json(args.out, result)
    print(result["overall"], result["by_attack"], result["rule_metrics"])
    for row in result["captures"]:
        print(row["capture"], row["previous_flagged"], row["flagged"], row["decisions"])


if __name__ == "__main__":
    main()
