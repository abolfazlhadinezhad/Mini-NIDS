from mininids.capture import Record
from mininids.engine import Engine
from mininids.output import Outputs
from tests.builders import GATEWAY, ROGUE, arp, ethernet


def run(tmp_path, observations):
    alerts = []
    output = Outputs(tmp_path)
    try:
        engine = Engine(output, on_alert=lambda alert, _: alerts.append(alert))
        for second, mac, vlan in observations:
            data = ethernet(arp(sender_mac=mac), 0x0806, src=mac, vlan=vlan)
            engine.process(Record(second * 10**9, data, len(data)))
        engine.finish()
    finally:
        output.close()
    return alerts


def test_slow_conflict_survives_short_mapping_expiry_and_deduplicates(tmp_path):
    history = [(0, GATEWAY, 1), (1, GATEWAY, 1)]
    alerts = run(tmp_path, history + [(t, ROGUE, 1) for t in (400, 420, 440, 450, 470)])
    assert [a["rule_id"] for a in alerts] == ["ARP-2"]
    assert alerts[0]["evidence"]["span_seconds"] == 40


def test_different_vlans_expiry_and_single_claims_do_not_combine(tmp_path):
    history = [(0, GATEWAY, 1), (1, GATEWAY, 1)]
    claims = [(400, ROGUE, 1), (410, ROGUE, 2), (420, ROGUE, 1), (460, ROGUE, 1)]
    assert not run(tmp_path, history + claims + [(4000 + t, ROGUE, 1) for t in range(3)])


def test_burst_and_long_window_do_not_double_alert(tmp_path):
    history = [(0, GATEWAY, 1), (1, GATEWAY, 1)]
    alerts = run(tmp_path, history + [(t, ROGUE, 1) for t in (2, 3, 4, 20, 40)])
    assert [a["rule_id"] for a in alerts] == ["ARP-1"]
