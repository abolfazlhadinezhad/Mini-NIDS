"""Run every detector against every manifest capture, with scan threshold sensitivity."""

import argparse
import json
from dataclasses import replace
from pathlib import Path

from mininids.cli import main as analyze
from mininids.config import Config
from mininids.evaluation import evaluate, load_references


def run_capture(path, destination, config):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    config_path = destination / "config.json"
    with config_path.open("x", encoding="utf-8") as stream:
        json.dump(config.as_dict(), stream, indent=2)
        stream.write("\n")
    status = analyze(["--pcap", str(path), "--out", str(destination), "--config", str(config_path)])
    if status:
        raise RuntimeError(f"capture analysis failed with exit code {status}: {path}")
    return json.loads((destination / "stats.json").read_text(encoding="utf-8"))


def run_suite(manifest_path, directory, thresholds=(10, 20, 40), sweep_captures=None):
    manifest_path, directory = Path(manifest_path), Path(directory)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    directory.mkdir(parents=True, exist_ok=True)
    result = {
        "provenance": manifest.get("provenance", "analyst-supplied"),
        "matrix": {},
        "evaluation": {},
        "scan_threshold_sensitivity": [],
    }
    for capture in manifest["captures"]:
        name = capture["name"]
        if Path(name).name != name or name in (".", ".."):
            raise ValueError("capture name must be a simple directory name")
        pcap = manifest_path.parent / capture["pcap"]
        refs = (
            load_references(manifest_path.parent / capture["reference"])
            if capture.get("reference") is not None
            else None
        )
        config = (
            Config.from_file(manifest_path.parent / capture["config"])
            if capture.get("config")
            else Config()
        )
        base = directory / name
        summary = run_capture(pcap, base, config)
        result["matrix"][name] = summary["alerts_emitted"]
        result["evaluation"][name] = (
            evaluate(base / "alerts.csv", refs) if refs is not None else None
        )
        for threshold in thresholds if sweep_captures is None or name in sweep_captures else ():
            trial = directory / f"{name}-scan-{threshold}"
            varied = replace(config, scan_ports=threshold)
            run_capture(pcap, trial, varied)
            result["scan_threshold_sensitivity"].append(
                {
                    "capture": name,
                    "scan_ports": threshold,
                    "alerts_emitted": json.loads((trial / "stats.json").read_text())[
                        "alerts_emitted"
                    ],
                    "metrics": (
                        evaluate(trial / "alerts.csv", refs)["attacks"]["Port Scan"]
                        if refs is not None
                        else None
                    ),
                }
            )
    with (directory / "suite.json").open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    run_suite(args.manifest, args.out)
    print(f"Evaluation saved to {args.out / 'suite.json'}")


if __name__ == "__main__":
    main()
