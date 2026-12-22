"""Dashboard bridge for the existing offline Mini-NIDS analyzer."""

import argparse
import subprocess
from pathlib import Path

from mininids.cli import main as analyze
from mininids.errors import CaptureError
from tools.course_dataset import capture_format, find_editcap, repair_snaplen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    normalized = args.capture.with_name(f"{args.capture.name}.normalized")
    try:
        capture = args.capture
        if capture_format(capture) == "pcapng":
            subprocess.run(
                [str(find_editcap()), "-F", "nsecpcap", str(capture), str(normalized)],
                check=True,
            )
            capture = normalized
        else:
            capture, _ = repair_snaplen(capture, normalized)
        return analyze(["--pcap", str(capture), "--out", str(args.output)])
    except (CaptureError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Capture preparation failed: {exc}", flush=True)
        return 2
    finally:
        normalized.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
