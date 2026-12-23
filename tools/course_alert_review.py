"""Reconcile and inspect the alerts outside the frozen course labels."""

import argparse
import subprocess
from collections import Counter
from decimal import Decimal
from pathlib import Path

from tools.course_accuracy import read_json
from tools.course_dataset import ROOT, sha256, write_json
from tools.course_hybrid import REFERENCE, evaluate, rows
from tools.packet_review import http_frames, inspect_http, inspect_udp, udp_frames

BASE = ROOT / "reports/evidence/course-precision.json"


def audit(inventory, analysis, exe):
    original = read_json(BASE)
    replay = evaluate(inventory, analysis)
    for k in ("incidents", "rule_metrics", "reference_sha256", "model", "overall"):
        if replay[k] != original[k]:
            raise ValueError(f"V2.1 baseline mismatch: {k}")
    refs = {c["capture"]: c for c in read_json(REFERENCE)["captures"]}
    result = []
    for name, rule, extract, inspect in [
        ("slowloris", "HTTP-1", http_frames, inspect_http),
        ("dns", "SCAN-UDP", udp_frames, inspect_udp),
    ]:
        ref = refs[name]
        capture = ROOT / "DataSet" / ref["file"]
        candidates = [
            {"capture": name, "rule": rule, **{k: r[k] for k in ("timestamp", "src", "dst")}}
            for r in rows(analysis / name / "alerts.csv")
            if r["rule_id"] == rule
        ]
        # These two capture/rule pairs have no reviewed positive or negative scope.
        attack = "Slowloris" if rule == "HTTP-1" else "Port Scan"
        if any(s["attack"] == attack for s in ref["incidents"] + ref["negative_scopes"]):
            raise ValueError("Reference scope changed, reselect unresolved alerts")
        result.extend(inspect(extract(exe, capture, candidates), candidates))
    if len(result) != original["rule_metrics"]["unreviewed_alerts"] or len(
        {(i["capture"], i["frame"]) for i in result}
    ) != len(result):
        raise ValueError("Alert review incomplete or duplicated")
    for number, item in enumerate(result, 1):
        item["id"] = f"R{number:02d}"
    times = [Decimal(r["timestamp"]) for r in result if r["rule"] == "SCAN-UDP"]
    return {
        "baseline_sha256": sha256(BASE),
        "reference_sha256": original["reference_sha256"],
        "tool": subprocess.check_output([str(exe), "--version"], text=True).splitlines()[0],
        "counts": dict(Counter(i["verdict"] for i in result)),
        "http_streams": len({r["stream"] for r in result if "stream" in r}),
        "udp_context": [str(min(times) - 10), str(max(times) + 2)],
        "alerts": result,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("inventory", "analysis", "tshark", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    report = audit(args.inventory, args.analysis, args.tshark)
    print(report["counts"])
    write_json(args.out, report)


if __name__ == "__main__":
    main()
