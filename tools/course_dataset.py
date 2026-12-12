"""Prepare and analyze the exact university captures without modifying the originals."""

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from mininids.capture import MAGICS, PcapReader
from mininids.errors import CaptureError
from tools.evaluate_suite import run_suite

ROOT = Path(__file__).resolve().parents[1]


def write_json(path, value):
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def capture_format(path):
    with Path(path).open("rb") as stream:
        magic = stream.read(4)
    if magic in MAGICS:
        return "pcap"
    if magic == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    raise ValueError(f"unsupported capture format: {path}")


def find_editcap(explicit=None):
    candidates = (
        [explicit]
        if explicit
        else [
            shutil.which("editcap"),
            ROOT / ".tools/wireshark/App/Wireshark/editcap.exe",
            Path("C:/Program Files/Wireshark/editcap.exe"),
        ]
    )
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate).resolve()
    raise ValueError("PCAPNG inputs require Wireshark editcap; supply --editcap PATH")


def repair_snaplen(source, destination):
    """Copy only if classic PCAP understates snaplen; preserve all record bytes."""
    with source.open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24:
            raise CaptureError("incomplete PCAP global header")
        endian, _ = MAGICS[header[:4]]
        snaplen = struct.unpack_from(endian + "I", header, 16)[0]
        maximum = 0
        while record_header := stream.read(16):
            if len(record_header) != 16:
                raise CaptureError("incomplete PCAP record header")
            _, _, captured, original = struct.unpack(endian + "IIII", record_header)
            if captured > original or captured > 1_048_576:
                raise CaptureError("inconsistent or oversized PCAP record")
            if len(stream.read(captured)) != captured:
                raise CaptureError("incomplete PCAP record body")
            maximum = max(maximum, captured)
        if maximum <= snaplen:
            return source, None
        updated = bytearray(header)
        struct.pack_into(endian + "I", updated, 16, maximum)
        stream.seek(24)
        with destination.open("xb") as output:
            output.write(updated)
            shutil.copyfileobj(stream, output)
    return destination, {"original_snaplen": snaplen, "corrected_snaplen": maximum}


def prepare(manifest_path, directory, editcap=None):
    manifest_path, directory = Path(manifest_path).resolve(), Path(directory).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    captures, names = [], set()
    for row in manifest["captures"]:
        name = row["name"]
        if Path(name).name != name or name in (".", "..") or name in names:
            raise ValueError("capture names must be unique simple directory names")
        names.add(name)
        source = (manifest_path.parent / row["pcap"]).resolve()
        captures.append((row, source, capture_format(source)))
    converter = find_editcap(editcap) if any(fmt == "pcapng" for _, _, fmt in captures) else None
    directory.mkdir(parents=True, exist_ok=False)
    normalized = directory / "normalized"
    normalized.mkdir()
    inventory, prepared = [], []
    for row, source, fmt in captures:
        print(f"Preparing {source.name} ({fmt})", flush=True)
        original_hash = sha256(source)
        analysis = source
        repair = None
        if fmt == "pcapng":
            analysis = normalized / f"{row['name']}.pcap"
            # Nanosecond PCAP prevents silently losing sub-microsecond precision.
            subprocess.run(
                [str(converter), "-F", "nsecpcap", str(source), str(analysis)],
                check=True,
                capture_output=True,
                text=True,
            )
        else:
            analysis, repair = repair_snaplen(source, normalized / f"{row['name']}.pcap")
        count, minimum, maximum = 0, None, None
        with analysis.open("rb") as stream:
            reader = PcapReader(stream)
            for record in reader:
                count += 1
                minimum = (
                    record.timestamp_ns if minimum is None else min(minimum, record.timestamp_ns)
                )
                maximum = (
                    record.timestamp_ns if maximum is None else max(maximum, record.timestamp_ns)
                )
        inventory.append(
            {
                "name": row["name"],
                "source_file": source.name,
                "source_format": fmt,
                "source_bytes": source.stat().st_size,
                "source_sha256": original_hash,
                "analysis_file": str(analysis),
                "analysis_sha256": sha256(analysis) if analysis != source else original_hash,
                "converted": fmt == "pcapng",
                "snaplen_repair": repair,
                "packets": count,
                "minimum_timestamp_ns": minimum,
                "maximum_timestamp_ns": maximum,
                "snaplen": reader.snaplen,
                "linktype": reader.linktype,
                "timestamp_precision": "nanoseconds" if reader.ns_factor == 1 else "microseconds",
                "scenario": row.get("scenario"),
            }
        )
        entry = {**row, "pcap": str(analysis)}
        for key in ("reference", "config"):
            if row.get(key) is not None:
                entry[key] = str((manifest_path.parent / row[key]).resolve())
        prepared.append(entry)
    write_json(directory / "inventory.json", inventory)
    write_json(
        directory / "manifest.json",
        {"provenance": manifest["provenance"], "captures": prepared},
    )
    return inventory


def run_course(manifest, directory, editcap=None, thresholds=(10, 40)):
    directory = Path(directory).resolve()
    inventory = prepare(manifest, directory, editcap)
    suite = run_suite(
        directory / "manifest.json", directory / "analysis", thresholds, sweep_captures={"scan"}
    )
    summary = {
        "date_utc": datetime.now(UTC).isoformat(),
        "provenance": suite["provenance"],
        "captures": [],
        "matrix": suite["matrix"],
        "evaluation": suite["evaluation"],
        "scan_threshold_sensitivity": suite["scan_threshold_sensitivity"],
        "limitations": [
            "Scenario filenames are not incident ground truth; null metrics mean unlabeled data.",
            "Default thresholds are unchanged; this is not held-out accuracy validation.",
            "Slowloris is analyzed by the mandatory rules; no Slowloris detector is implemented.",
        ],
    }
    rows = json.loads(Path(manifest).read_text(encoding="utf-8"))["captures"]
    sources = {
        row["name"]: (Path(manifest).resolve().parent / row["pcap"]).resolve() for row in rows
    }
    for item in inventory:
        stats = json.loads(
            (directory / "analysis" / item["name"] / "stats.json").read_text(encoding="utf-8")
        )
        if stats["packets"] != item["packets"]:
            raise ValueError(f"incomplete analysis: {item['name']}")
        unchanged = sha256(sources[item["name"]]) == item["source_sha256"]
        if not unchanged:
            raise ValueError(f"source changed during analysis: {sources[item['name']]}")
        summary["captures"].append(
            {
                **{k: v for k, v in item.items() if k != "analysis_file"},
                "source_unchanged": unchanged,
                "stats": stats,
            }
        )
    write_json(directory / "summary.json", summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=ROOT / "config/course-manifest.json")
    parser.add_argument("--out", required=True, type=Path, help="new output directory")
    parser.add_argument("--editcap", type=Path)
    parser.add_argument("--scan-thresholds", type=int, nargs="*", default=[10, 40])
    args = parser.parse_args()
    try:
        run_course(args.manifest, args.out, args.editcap, args.scan_thresholds)
    except (OSError, ValueError, CaptureError, RuntimeError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"course-dataset: {exc}\n")
    print(f"University dataset results: {args.out / 'summary.json'}")


if __name__ == "__main__":
    main()
