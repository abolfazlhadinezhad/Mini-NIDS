from tests.builders import CLIENT, SERVER, ethernet, ipv4, tcp
from tests.rule_harness import RuleHarness, scan_packet


def Harness(**changes):
    return RuleHarness(("syn",), **changes)


def test_syn_flood_destination_aggregation_and_completed_baseline():
    h = Harness(syn_rate=1, scan_ports=100)
    for i in range(10):
        h.feed(ethernet(ipv4(tcp(sport=1000 + i), src=f"10.0.1.{i + 1}")), i / 10)
    assert "SYN-1" in h.ids()
    h = Harness(syn_rate=1, scan_ports=100)
    for i in range(12):
        for offset, data in enumerate(
            (
                ethernet(ipv4(tcp(sport=1000 + i))),
                ethernet(
                    ipv4(
                        tcp(sport=80, dport=1000 + i, flags=0x12, seq=300, ack=101),
                        src=SERVER,
                        dst=CLIENT,
                    )
                ),
                ethernet(ipv4(tcp(sport=1000 + i, flags=0x10, seq=101, ack=301))),
            )
        ):
            h.feed(data, i / 2 + offset / 100)
    assert "SYN-1" not in h.ids()


def test_closed_port_sweep_preserves_scan_and_concurrent_flood():
    h = RuleHarness(("scan", "syn"), syn_rate=1, scan_ports=3)
    for i in range(20):
        h.feed(scan_packet(200 + i), i / 10)
        h.feed(scan_packet(200 + i, 0x14, True, ack=101), i / 10 + 0.01)
    assert h.ids() == {"SCAN-TCP"}
    for i in range(10):
        h.feed(ethernet(ipv4(tcp(sport=1000 + i))), 3 + i / 10)
    assert "SYN-1" in h.ids()
    assert h.alerts[-1][5]["refused_attempts"] == 20
    assert h.alerts[-1][5]["non_refused_rate"] == 1


def test_invalid_resets_or_single_port_do_not_cancel_syn_alerts():
    for multiple_ports, ack in ((True, 123), (False, 101)):
        h = Harness(syn_rate=1, scan_ports=3)
        for i in range(10):
            port = 100 + i if multiple_ports else 80
            h.feed(scan_packet(port, seq=100 + i), i / 10)
            h.feed(scan_packet(port, 0x14, True, ack=ack + i), i / 10 + 0.01)
        assert "SYN-1" in h.ids()
