from types import SimpleNamespace

from mininids.config import Config
from mininids.protocols import ACK, FIN
from mininids.rules.slowloris import (
    HEADER_IDLE_SECONDS,
    MIN_CONCURRENT_HEADERS,
    RequestHeader,
    SlowlorisRule,
)


def tracker():
    alerts = []
    return SlowlorisRule(Config(), lambda *args: alerts.append(args)), alerts


def observed_segment(rule, flow, sequence, payload, now, flags=ACK):
    packet = SimpleNamespace(
        ip=SimpleNamespace(src="192.0.2.1", dst="192.0.2.2"),
        tcp=SimpleNamespace(
            flags=flags,
            sequence=sequence,
            src_port=40000,
            dst_port=80,
            payload_length=len(payload),
            captured_payload=payload,
        ),
        record=SimpleNamespace(timestamp_ns=int(now * 1e9)),
    )
    rule.process(packet, now, SimpleNamespace(flow=flow, direction=0))


def established_flow():
    return SimpleNamespace(
        syn_seq=100,
        initiator=0,
        state="ESTABLISHED",
        vlan=(),
        fin_directions=0,
        http_request_started=False,
    )


def test_split_request_followed_by_a_slow_body_is_not_a_candidate():
    rule, alerts = tracker()
    flow = established_flow()
    first = b"POST / HTTP/1.1\r"
    rest = b"\nContent-Length: 9\r\n\r\n"
    observed_segment(rule, flow, 101, first, 1)
    assert len(rule.requests) == 1
    observed_segment(rule, flow, 101 + len(first), rest, 2)
    observed_segment(rule, flow, 101 + len(first + rest), b"upload", 30)
    assert not len(rule.requests)
    assert not alerts


def test_retransmission_does_not_extend_header_and_fin_removes_candidate():
    rule, alerts = tracker()
    flow = established_flow()
    header = b"GET / HTTP/1.1\r\nHost: example.test\r\n"
    observed_segment(rule, flow, 101, header, 1)
    observed_segment(rule, flow, 101, header, 30)
    key = ((), "192.0.2.1", "192.0.2.2", 40000, 80)
    assert rule.requests.get(key, 30, touch=False).extensions == 0
    observed_segment(rule, flow, 101 + len(header), b"", 31, ACK | FIN)
    assert not len(rule.requests)
    assert not alerts


def test_alert_requires_concurrent_evidence_for_same_service():
    rule, alerts = tracker()
    group = ((), "192.0.2.1", "192.0.2.2", 80)
    for flow_id in range(MIN_CONCURRENT_HEADERS - 1):
        key = (flow_id,)
        request = rule.requests.put(key, RequestHeader(key, group, 0, 0), 0)
        rule._check_group(None, request)
    rule._check_group(None, RequestHeader((80,), (*group[:3], 81), 0, 0))
    assert not alerts
    key = (MIN_CONCURRENT_HEADERS,)
    request = rule.requests.put(key, RequestHeader(key, group, 0, 0), 0)
    rule._check_group(None, request)
    assert alerts[0][1:5] == ("HTTP-1", "Slowloris", *group[1:3])
    assert alerts[0][5]["concurrent_incomplete_headers"] == MIN_CONCURRENT_HEADERS
    rule.requests.expire(HEADER_IDLE_SECONDS)
    assert group not in rule.qualified
