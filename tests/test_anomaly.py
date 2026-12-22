import io
import json

from mininids.anomaly import Windows, load_model, score
from mininids.capture import Record
from mininids.live import analyze_stream
from mininids.protocols import parse_packet
from tests.builders import arp, ethernet, ipv4, pcap, tcp


def test_window_identity_late_packets_and_partial_tail():
    rows = []
    windows = Windows(rows.append)
    data = ethernet(ipv4(tcp()))
    tagged = ethernet(ipv4(tcp()), vlan=42)
    for sec, frame in ((28, data), (29, tagged), (29, data), (30, data), (27, data)):
        windows.observe(parse_packet(Record(sec * 10**9, frame, len(frame))))
    assert [row.packets for row in rows] == [2, 1]
    assert rows[0].features()[2:5] == (1, 1, 2)
    assert rows[1].vlan == (42,)
    windows.flush()
    assert rows[-1].start == 30
    assert windows.late == 1


def test_arp_uses_sender_mac_and_target_ip():
    rows = []
    windows = Windows(rows.append)
    data = ethernet(arp(), etype=0x0806)
    windows.observe(parse_packet(Record(0, data, len(data))))
    windows.flush()
    assert rows[0].src == "02:00:00:00:00:01"
    assert rows[0].dst == "10.0.0.10"
    assert rows[0].arp_replies == 1


def test_portable_model_and_live_tail(tmp_path):
    model = load_model()
    values = (1, 54, 1, 1, 1, 0, 0, 0, 54) + (0,) * 10
    assert 0 < score(model, values) < model["threshold"] < 1
    frame = ethernet(ipv4(tcp()))
    source = io.BytesIO(pcap([(0, frame, None)]))
    assert analyze_stream(source, tmp_path, lambda *_: None, lambda: False) == 0
    stats = json.loads((tmp_path / "stats.json").read_text())
    assert stats["anomaly"]["windows"] == 1
    assert stats["anomaly"]["flagged"] == 0
