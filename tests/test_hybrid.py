import csv
from types import SimpleNamespace

from mininids.anomaly import AnomalyDetector, Window
from mininids.output import Outputs


def test_hybrid_decision_preserves_sources_and_does_not_double_count(tmp_path, monkeypatch):
    outputs = Outputs(tmp_path)
    try:
        detector = AnomalyDetector(outputs)
        window = Window(0, (), "src", "dst", "ARP", 0, 0, packets=1, wire_bytes=60)
        scores = iter((0.1, 0.9, 0.9, 0.1))
        monkeypatch.setattr("mininids.anomaly.score", lambda *_: next(scores))
        detector.evaluate(window)
        detector.evaluate(window)
        window.enrich(
            None,
            SimpleNamespace(changed=True, unsolicited=True, stable_observations=5, conflicts=3),
            False,
            False,
            {"ARP-2"},
        )
        detector.evaluate(window)
        detector.evaluate(window)
        assert detector.count == 4 and detector.flagged == 2
        assert detector.decisions == {"corroborated": 1, "review": 1, "rule": 1}
    finally:
        outputs.close()
    with (tmp_path / "hybrid.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert [row["rules"] for row in rows] == ["", "ARP-2", "ARP-2"]
    assert rows[-1]["max_conflicts_60s"] == "3"


def test_protocol_threshold_and_fallback(tmp_path, monkeypatch):
    outputs = Outputs(tmp_path)
    try:
        detector = AnomalyDetector(outputs)
        model = detector.model
        threshold = model["protocol_thresholds"]["ARP"]
        monkeypatch.setattr("mininids.anomaly.score", lambda *_: threshold)
        arp = Window(0, (), "src", "dst", "ARP", 0, 0, packets=1, wire_bytes=60)
        detector.evaluate(arp)
        assert detector.flagged == 0
        monkeypatch.setattr("mininids.anomaly.score", lambda *_: model["threshold"])
        detector.evaluate(arp)
        detector.evaluate(Window(0, (), "src", "dst", "IP/99", 0, 0, packets=1, wire_bytes=60))
        assert detector.flagged == 1
    finally:
        outputs.close()
    with (tmp_path / "anomalies.csv").open() as stream:
        assert float(next(csv.DictReader(stream))["threshold"]) == threshold
