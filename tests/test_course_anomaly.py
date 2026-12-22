import pytest

from tools.course_anomaly import counts, overlaps
from tools.course_hybrid import check_decisions


def test_overlap_needs_matching_endpoints_protocol_and_reference_time():
    reference = {
        "attack": "DNS Spoofing",
        "dst": "client",
        "src": "resolver",
        "packet_timestamps": ["12.000000001"],
    }
    row = {
        "src": "resolver",
        "dst": "client",
        "protocol": "DNS",
        "first_ns": "12000000001",
        "last_ns": "13000000000",
    }
    assert overlaps(row, reference)
    for change in ({"src": "other"}, {"protocol": "TCP"}, {"first_ns": "12000000002"}):
        assert not overlaps({**row, **change}, reference)


def test_combined_coverage_counts_unique_incidents():
    results = counts(
        [
            {"rules": True, "model": True},
            {"rules": False, "model": True},
            {"rules": False, "model": False},
            {"rules": True, "model": False},
        ]
    )
    assert results == {
        "references": 4,
        "rules": 2,
        "model": 2,
        "both": 1,
        "combined": 3,
        "model_only": 1,
    }


def test_hybrid_audit_rejects_mismatched_flag_and_missing_evidence(tmp_path):
    header = "protocol,threshold,score"
    model = {"threshold": 0.8, "protocol_thresholds": {"ARP": 0.6}, "decisions": {"review": 1}}
    (tmp_path / "anomalies.csv").write_text(header + "\nARP,0.6,0.7\n")
    hybrid = tmp_path / "hybrid.csv"
    valid = header + ",decision,rules,model_flag\nARP,0.6,0.7,review,,1\n"
    hybrid.write_text(valid)
    assert check_decisions(tmp_path, model) == {"review": 1}
    for broken in (valid.replace("review", "rule"), valid.replace("0.7", "0.8"), header + "\n"):
        hybrid.write_text(broken)
        with pytest.raises(ValueError):
            check_decisions(tmp_path, model)
