import io
import json
from pathlib import Path

from mininids.live import analyze_stream

SAMPLE = Path(__file__).resolve().parents[1] / "dashboard/sample/dns.pcap"


def test_stream_emits_alerts_before_finalization(tmp_path):
    messages = []
    code = analyze_stream(
        io.BytesIO(SAMPLE.read_bytes()),
        tmp_path,
        lambda kind, data: messages.append((kind, data)),
        lambda: False,
    )
    assert code == 0
    assert messages[0][0] == "ready"
    assert {row["rule_id"] for kind, row in messages if kind == "alert"} == {
        "DNS-1",
        "DNS-2",
        "DNS-3",
    }
    assert messages[-2][1]["packets"] == 19
    assert messages[-1][1]["status"] == "complete"
    assert json.loads((tmp_path / "run.json").read_text())["mode"] == "live"


def test_stop_preserves_complete_records_and_distinguishes_truncated_input(tmp_path):
    for stop, expected_code, status in ((True, 0, "stopped"), (False, 2, "failed")):
        destination = tmp_path / status
        code = analyze_stream(
            io.BytesIO(SAMPLE.read_bytes()[:-1]),
            destination,
            lambda *_: None,
            lambda stop=stop: stop,
        )
        assert code == expected_code
        assert json.loads((destination / "run.json").read_text())["status"] == status
        assert json.loads((destination / "stats.json").read_text())["packets"] == 18
