import csv

from mininids.reviewed_evaluation import evaluate_reviewed


def test_partial_review_keeps_unknown_alerts_and_counts_incidents(tmp_path):
    path = tmp_path / "alerts.csv"
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["timestamp", "rule_id", "attack", "src", "dst", "evidence"])
        for timestamp in ("10.1", "10.2", "11", "20", "30"):
            writer.writerow([timestamp, "DNS-2", "DNS Spoofing", "a", "b", "{}"])
    reference = {
        "attack": "DNS Spoofing",
        "src": "a",
        "dst": "b",
        "evidence": "independent DNS frames",
    }
    incidents = [
        {
            **reference,
            "incident_id": "found",
            "start": "10",
            "end": "12",
            "packet_timestamps": ["10.1", "10.2"],
        },
        {**reference, "incident_id": "missed", "start": "40", "end": "41"},
    ]
    negatives = [{**reference, "start": "20", "end": "20"}]
    result = evaluate_reviewed(path, incidents, negatives)
    metrics = result["attacks"]["DNS Spoofing"]
    assert metrics["true_alerts"] == 2
    assert metrics["false_alerts"] == 1
    assert metrics["unreviewed_alerts"] == 2
    assert metrics["precision_alert_level"] is None
    assert metrics["precision_reviewed"] == 2 / 3
    assert metrics["precision_lower_bound"] == 2 / 5
    assert metrics["precision_upper_bound"] == 4 / 5
    assert metrics["recall_incident_level"] == 1 / 2
    assert metrics["median_detection_delay_seconds"] == 0.1
    assert result["incidents"][1]["detected"] is False
    assert result["attacks"]["ARP Spoofing"]["recall_incident_level"] is None
