import pytest

from tools.course_precision import compare_incidents


def test_equal_counts_can_hide_a_lost_rule_detection():
    base = {"capture": "capture", "attack": "Port Scan", "model": True}
    a = {**base, "id": "a", "rules": True}
    b = {**base, "id": "b", "rules": False}
    before = {"incidents": [a, b]}
    after = {"incidents": [{**b, "rules": True}, {**a, "rules": False}]}
    assert compare_incidents(before, after) == ["a"]
    assert compare_incidents(before, {"incidents": [b, a]}) == []
    for invalid in ([a], [a, a, b], [a, {**b, "capture": "other"}]):
        with pytest.raises(ValueError):
            compare_incidents(before, {"incidents": invalid})
