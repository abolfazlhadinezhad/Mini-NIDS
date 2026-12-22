"""Analyze a classic PCAP stream received from a local capture process."""

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .capture import PcapReader
from .config import Config
from .engine import Engine
from .errors import CaptureError
from .output import Outputs


def analyze_stream(source, directory, emit, stop_requested, config=None):
    config = config or Config()
    started = time.monotonic()
    last_progress = started
    last_packets = 0
    latency_total = latency_count = 0
    latency_max = None

    def on_alert(alert, timestamp_ns):
        nonlocal latency_count, latency_total, latency_max
        elapsed = (time.time_ns() - timestamp_ns) / 1e6
        if 0 <= elapsed <= 600_000:
            latency_count += 1
            latency_total += elapsed
            latency_max = elapsed if latency_max is None else max(latency_max, elapsed)
        # Full evidence remains on disk. Keep the streamed feed small and bounded.
        emit("alert", {key: value for key, value in alert.items() if key != "evidence"})

    try:
        reader = PcapReader(source, config.max_packet_bytes)
    except CaptureError as exc:
        if not (stop_requested() and str(exc) == "incomplete PCAP global header"):
            raise
        reader = None
    outputs = Outputs(directory)
    try:
        engine = Engine(outputs, config, on_alert=on_alert)
        status, error = "complete", None

        def progress(now):
            nonlocal last_progress, last_packets
            packets = engine.stats.counts["packets"]
            emit(
                "progress",
                {
                    "packets": packets,
                    "wireBytes": engine.stats.wire_sum,
                    "alerts": sum(engine.alerts.emitted.values()),
                    "anomalies": engine.anomaly.flagged,
                    "hybridWindows": sum(engine.anomaly.decisions.values()),
                    "packetsPerSecond": (packets - last_packets) / max(0.001, now - last_progress),
                    "elapsedSeconds": now - started,
                },
            )
            last_progress, last_packets = now, packets

        snaplen = reader.snaplen if reader is not None else None
        emit("ready", {"snaplen": snaplen})
        try:
            for record in reader if reader is not None else ():
                engine.process(record)
                now = time.monotonic()
                if now - last_progress >= 1:
                    progress(now)
        except CaptureError as exc:
            if not (stop_requested() and str(exc).startswith("incomplete record")):
                status, error = "failed", str(exc)
        if stop_requested() and status == "complete":
            status = "stopped"
        elapsed = max(0.001, time.monotonic() - started)
        summary = engine.finish()
        progress(time.monotonic())
        summary.update(
            processing_seconds=elapsed,
            packets_per_processing_second=summary["packets"] / elapsed,
            snaplen=snaplen,
            linktype=reader.linktype if reader is not None else None,
            mean_alert_wall_latency_ms=latency_total / latency_count if latency_count else None,
            max_alert_wall_latency_ms=latency_max,
            alert_wall_latency_samples=latency_count,
        )
        outputs.json("stats.json", summary)
        outputs.json(
            "run.json",
            {
                "version": __version__,
                "status": status,
                "error": error,
                "config": config.as_dict(),
                "mode": "live",
                "input": "local capture stream",
            },
        )
        emit(
            "finished",
            {
                "status": status,
                "error": error,
                "meanLatencyMs": summary["mean_alert_wall_latency_ms"],
            },
        )
        return 2 if status == "failed" else 0
    finally:
        outputs.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--stop-marker", type=Path, required=True)
    args = parser.parse_args(argv)

    def emit(kind, payload):
        print(json.dumps({"kind": kind, **payload}, allow_nan=False), flush=True)

    try:
        return analyze_stream(sys.stdin.buffer, args.out, emit, args.stop_marker.exists)
    except (CaptureError, OSError, ValueError) as exc:
        emit("finished", {"status": "failed", "error": str(exc)})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
