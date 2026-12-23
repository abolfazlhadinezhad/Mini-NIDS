from collections import Counter

from tools.course_alert_review import BASE, ROOT, read_json, sha256


def test_published_review_reconciles_every_unlabeled_alert():
    review = read_json(ROOT / "reports/evidence/course-alert-review.json")
    baseline = read_json(BASE)
    assert review["baseline_sha256"] == sha256(BASE)
    assert review["reference_sha256"] == baseline["reference_sha256"]
    alerts = review["alerts"]
    assert len(alerts) == baseline["rule_metrics"]["unreviewed_alerts"]
    assert len({a["id"] for a in alerts}) == len(alerts)
    assert len({(a["capture"], a["frame"]) for a in alerts}) == len(alerts)
    assert Counter(a["verdict"] for a in alerts) == review["counts"]
    assert Counter(a["rule"] for a in alerts) == {"HTTP-1": 34, "SCAN-UDP": 26}
    for a in alerts:
        if a["rule"] == "HTTP-1":
            assert a["frame"] < a["ack_frame"] < a["response_frame"]
            assert a["parallel_streams"] >= 8 and a["age_seconds"] >= 60
        elif a["verdict"] == "likely_false":
            assert a["same_size_pairs"] >= 0.75 * a["ports"] and not a["refused_ports"]
        elif a["verdict"] == "scan_like":
            assert a["context_refusals"] and not a["reply_ports"]
