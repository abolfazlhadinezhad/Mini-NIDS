import json
import struct

import pytest

from mininids.capture import PcapReader
from mininids.errors import CaptureError
from tests.builders import ethernet, ipv4, pcap, tcp
from tools.course_dataset import capture_format, prepare, repair_snaplen, run_course, sha256
from tools.evaluate_suite import run_suite


def manifest(tmp_path, rows):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"provenance": "test fixtures", "captures": rows}))
    return path


def test_repair_preserves_every_packet_byte_and_timestamp(tmp_path):
    source, destination = tmp_path / "course.pcap", tmp_path / "normalized.pcap"
    frame = ethernet(ipv4(tcp(payload=b"x" * 100)))
    original = pcap([(1_000_000_123, frame, None)], nano=True, snaplen=64)
    source.write_bytes(original)
    assert capture_format(source) == "pcap"
    with source.open("rb") as stream, pytest.raises(CaptureError, match="snaplen"):
        list(PcapReader(stream))
    result, change = repair_snaplen(source, destination)
    assert result == destination
    assert change == {"original_snaplen": 64, "corrected_snaplen": len(frame)}
    assert source.read_bytes() == original
    normalized = destination.read_bytes()
    assert normalized[:16] == original[:16]
    assert normalized[20:] == original[20:]
    with destination.open("rb") as stream:
        record = next(iter(PcapReader(stream)))
    assert record.timestamp_ns == 1_000_000_123
    assert record.data == frame


def test_prepare_converts_disguised_pcapng_and_preserves_original(tmp_path, monkeypatch):
    from tools import course_dataset

    source = tmp_path / "disguised.pcap"
    source.write_bytes(b"\x0a\x0d\x0d\x0a" + b"fixture")
    before = sha256(source)
    executable = tmp_path / "editcap"
    executable.touch()
    frame = ethernet(ipv4(tcp()))

    def convert(args, **kwargs):
        assert args[1:3] == ["-F", "nsecpcap"]
        assert args[3] == str(source)
        assert kwargs["check"]
        from pathlib import Path

        Path(args[4]).write_bytes(pcap([(123, frame, None)], nano=True))

    monkeypatch.setattr(course_dataset.subprocess, "run", convert)
    path = manifest(tmp_path, [{"name": "course", "pcap": source.name}])
    inventory = prepare(path, tmp_path / "out", executable)
    assert inventory[0]["source_format"] == "pcapng"
    assert inventory[0]["packets"] == 1
    assert inventory[0]["minimum_timestamp_ns"] == 123
    assert sha256(source) == before
    assert json.loads((tmp_path / "out/manifest.json").read_text())["captures"][0]["pcap"]
    with pytest.raises(FileExistsError):
        prepare(path, tmp_path / "out", executable)


def test_unlabeled_capture_never_produces_accuracy_metrics(tmp_path):
    source = tmp_path / "source.pcap"
    source.write_bytes(pcap([(0, ethernet(ipv4(tcp())), None)]))
    path = manifest(tmp_path, [{"name": "course", "pcap": source.name}])
    result = run_course(path, tmp_path / "out", thresholds=())
    assert result["evaluation"] == {"course": None}
    assert result["captures"][0]["source_unchanged"]
    run = json.loads((tmp_path / "out/analysis/course/run.json").read_text())
    assert run["status"] == "complete"


def test_explicit_empty_reference_is_labeled_negative(tmp_path):
    source = tmp_path / "source.pcap"
    source.write_bytes(pcap([(0, ethernet(ipv4(tcp())), None)]))
    (tmp_path / "reference.json").write_text("[]")
    path = manifest(
        tmp_path, [{"name": "benign", "pcap": source.name, "reference": "reference.json"}]
    )
    result = run_suite(path, tmp_path / "out", thresholds=())
    assert result["evaluation"]["benign"]["attacks"]["Port Scan"]["reference_intervals"] == 0


def test_corrupt_record_not_silently_repaired(tmp_path):
    source = tmp_path / "bad.pcap"
    source.write_bytes(pcap([]) + struct.pack("<IIII", 0, 0, 100, 50) + b"x" * 100)
    with pytest.raises(CaptureError, match="inconsistent"):
        repair_snaplen(source, tmp_path / "out.pcap")


def test_all_inputs_checked_before_output_is_created(tmp_path):
    path = manifest(tmp_path, [{"name": "missing", "pcap": "missing.pcap"}])
    with pytest.raises(FileNotFoundError):
        prepare(path, tmp_path / "out")
    assert not (tmp_path / "out").exists()
