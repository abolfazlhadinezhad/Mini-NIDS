"""Audit rule precision on identical V2 and revised runs with frozen labels."""

import argparse
from collections import Counter
from pathlib import Path

from mininids.reviewed_evaluation import evaluate_reviewed
from tools.course_accuracy import read_json
from tools.course_dataset import ROOT, sha256, write_json
from tools.course_hybrid import REFERENCE, evaluate, rows

V2 = ROOT / "reports/evidence/course-hybrid.json"


def compare_incidents(before, after):
    def index(result):
        return {(i["capture"], i["id"], i["attack"]): i for i in result["incidents"]}

    old, new = index(before), index(after)
    if (
        old.keys() != new.keys()
        or len(old) != len(before["incidents"])
        or len(new) != len(after["incidents"])
    ):
        raise ValueError("Missing or duplicate reference incidents")
    return sorted(old[k]["id"] for k in old if old[k]["rules"] and not new[k]["rules"])


def audit_capture(directory, reference):
    alerts = directory / "alerts.csv"
    review = evaluate_reviewed(alerts, reference["incidents"], reference["negative_scopes"])
    false = Counter()
    for reason in review["false_alert_reasons"]:
        false[reason["rule"]] += reason["count"]
    identities = Counter(
        (r["timestamp"], r["attack"], r["rule_id"], r["src"], r["dst"]) for r in rows(alerts)
    )
    return false, identities


def compare_precision(inventory, baseline_analysis, analysis):
    before = evaluate(inventory, baseline_analysis)
    if before != read_json(V2):
        raise ValueError("Baseline replay differs from the frozen Hybrid V2 results")
    after = evaluate(inventory, analysis)
    if after["model"] != before["model"] or after["reference_sha256"] != before["reference_sha256"]:
        raise ValueError("Model or incident labels changed")
    old_false, new_false = Counter(), Counter()
    for previous, current, ref in zip(
        before["captures"], after["captures"], read_json(REFERENCE)["captures"], strict=True
    ):
        name = ref["capture"]
        old_dir, new_dir = baseline_analysis / name, analysis / name
        if sha256(old_dir / "anomalies.csv") != sha256(new_dir / "anomalies.csv"):
            raise ValueError(f"Model flags changed for {name}")
        old, old_ids = audit_capture(old_dir, ref)
        new, new_ids = audit_capture(new_dir, ref)
        old_false.update(old)
        new_false.update(new)
        current.update(
            baseline_rule_alerts=previous["rule_alerts"],
            baseline_false_alerts=old.total(),
            false_alerts=new.total(),
            removed_alerts=(old_ids - new_ids).total(),
            added_alerts=(new_ids - old_ids).total(),
        )
    for result, false in ((before, old_false), (after, new_false)):
        if false.total() != result["rule_metrics"]["false_alerts"]:
            raise ValueError("Rule totals disagree with reviewed false alerts")
    after["precision"] = {
        "baseline": before["rule_metrics"],
        "lost_incidents": compare_incidents(before, after),
        "false_by_rule": {
            rule: {"before": old_false[rule], "after": new_false[rule]}
            for rule in sorted(old_false.keys() | new_false.keys())
        },
    }
    return after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("inventory", "baseline-analysis", "analysis", "out"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    result = compare_precision(args.inventory, args.baseline_analysis, args.analysis)
    write_json(args.out, result)
    print(result["precision"], result["rule_metrics"])


if __name__ == "__main__":
    main()
