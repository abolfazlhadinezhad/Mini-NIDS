"""Evaluate partially reviewed captures without treating unknown alerts as false."""

import csv
from collections import Counter
from decimal import Decimal
from statistics import median

from .evaluation import ATTACKS, matches, parse_references

COUNT_FIELDS = (
    "true_alerts",
    "false_alerts",
    "unreviewed_alerts",
    "true_positive_intervals",
    "false_negative_intervals",
)


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def summarize(counts, delays):
    tp, fp = counts["true_alerts"], counts["false_alerts"]
    unknown = counts["unreviewed_alerts"]
    emitted = tp + fp + unknown
    detected, missed = counts["true_positive_intervals"], counts["false_negative_intervals"]
    return {
        **counts,
        "emitted_alerts": emitted,
        "reference_intervals": detected + missed,
        "precision_alert_level": ratio(tp, emitted) if unknown == 0 else None,
        "precision_reviewed": ratio(tp, tp + fp),
        "precision_lower_bound": ratio(tp, emitted),
        "precision_upper_bound": ratio(tp + unknown, emitted),
        "reviewed_alert_coverage": ratio(tp + fp, emitted),
        "recall_incident_level": ratio(detected, detected + missed),
        "median_detection_delay_seconds": float(median(delays)) if delays else None,
    }


def negative_match(scope, row, timestamp):
    return (
        scope["attack"] == row["attack"]
        and (scope.get("src") is None or scope["src"] == row["src"])
        and (scope.get("dst") is None or scope["dst"] == row["dst"])
        and ("rules" not in scope or row["rule_id"] in scope["rules"])
        and ("start" not in scope or scope["start"] <= timestamp)
        and ("end" not in scope or timestamp <= scope["end"])
        and ("packet_timestamps" not in scope or timestamp in scope["packet_timestamps"])
    )


def evaluate_reviewed(alerts_path, incidents, negative_scopes):
    refs = parse_references(incidents)
    exact = {
        row["incident_id"]: {Decimal(value) for value in row["packet_timestamps"]}
        for row in incidents
        if "packet_timestamps" in row
    }
    negatives = []
    for raw in negative_scopes:
        scope = dict(raw)
        if scope["attack"] not in ATTACKS or not scope.get("evidence"):
            raise ValueError("Reviewed negative scope needs an attack and evidence")
        for field in ("start", "end"):
            if field in scope:
                scope[field] = Decimal(scope[field])
                if not scope[field].is_finite():
                    raise ValueError("Non-finite negative scope timestamp")
        if "start" in scope and "end" in scope and scope["end"] < scope["start"]:
            raise ValueError("Negative scope ends before it starts")
        if "packet_timestamps" in scope:
            scope["packet_timestamps"] = {Decimal(value) for value in scope["packet_timestamps"]}
        negatives.append(scope)

    counts = {attack: Counter(dict.fromkeys(COUNT_FIELDS, 0)) for attack in ATTACKS}
    first = {}
    false_reasons = Counter()
    unreviewed_rules = Counter()
    alert_matrix = Counter()
    with open(alerts_path, encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            timestamp = Decimal(row["timestamp"])
            attack = row["attack"]
            if attack not in counts or not timestamp.is_finite():
                raise ValueError("Invalid alert attack or timestamp")
            alert_matrix[row["rule_id"]] += 1
            candidates = [
                ref
                for ref in refs
                if matches(ref, row, timestamp)
                and (ref.incident_id not in exact or timestamp in exact[ref.incident_id])
            ]
            if candidates:
                ref = min(
                    candidates, key=lambda item: (abs(timestamp - item.start), item.incident_id)
                )
                counts[attack]["true_alerts"] += 1
                first[ref.incident_id] = min(timestamp, first.get(ref.incident_id, timestamp))
                continue
            negative = next(
                (scope for scope in negatives if negative_match(scope, row, timestamp)), None
            )
            if negative:
                counts[attack]["false_alerts"] += 1
                false_reasons[(attack, row["rule_id"], negative["evidence"])] += 1
            else:
                counts[attack]["unreviewed_alerts"] += 1
                unreviewed_rules[(attack, row["rule_id"])] += 1

    details = []
    delays = {attack: [] for attack in ATTACKS}
    for ref, raw in zip(refs, incidents, strict=True):
        detection = first.get(ref.incident_id)
        delay = None if detection is None else detection - ref.start
        if delay is None:
            counts[ref.attack]["false_negative_intervals"] += 1
        else:
            counts[ref.attack]["true_positive_intervals"] += 1
            delays[ref.attack].append(delay)
        details.append(
            {
                **{key: value for key, value in raw.items() if key != "packet_timestamps"},
                "detected": detection is not None,
                "first_alert_timestamp": str(detection) if detection is not None else None,
                "delay_seconds": float(delay) if delay is not None else None,
            }
        )
    return {
        "attacks": {attack: summarize(counts[attack], delays[attack]) for attack in ATTACKS},
        "incidents": details,
        "alert_matrix": dict(alert_matrix),
        "false_alert_reasons": [
            {"attack": attack, "rule": rule, "reason": reason, "count": count}
            for (attack, rule, reason), count in sorted(false_reasons.items())
        ],
        "unreviewed_rules": [
            {"attack": attack, "rule": rule, "count": count}
            for (attack, rule), count in sorted(unreviewed_rules.items())
        ],
    }
