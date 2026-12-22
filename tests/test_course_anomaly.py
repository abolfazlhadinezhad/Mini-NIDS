from tools.course_anomaly import counts, overlaps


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
