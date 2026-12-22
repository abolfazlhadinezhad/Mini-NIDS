"""Export independent tshark packet fields for reviewing university incidents."""

import argparse
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tools.course_dataset import sha256

FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "eth.src",
    "eth.dst",
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.stream",
    "udp.srcport",
    "udp.dstport",
    "icmp.type",
    "icmp.code",
    "dns.id",
    "dns.flags.response",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.rcode",
    "dns.count.answers",
    "dns.a",
    "dns.response_to",
)

FILTERS = {
    "arp": "arp or dns",
    "dns": "arp or udp",
    "syn": "tcp.flags.syn == 1 or tcp.flags.reset == 1",
    "scan": "tcp.flags.syn == 1 or tcp.flags.reset == 1 or udp or icmp.type == 3",
    "benign-1": "arp or dns or tcp.flags.syn == 1",
    "benign-2": "arp or dns or tcp.flags.syn == 1",
    "slowloris": "tcp.flags.syn == 1 or tcp.flags.reset == 1",
}


def review(tshark, manifest, destination):
    """Read original captures, without using any Mini-NIDS detector outputs."""
    manifest = Path(manifest).resolve()
    data = json.loads(manifest.read_text(encoding="utf-8"))
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=False)
    tshark = str(Path(tshark).resolve())

    def export(row):
        name = row["name"]
        source = (manifest.parent / row["pcap"]).resolve()
        display_filter = FILTERS[name]
        output = destination / f"{name}.tsv"
        command = [
            tshark,
            "-n",
            "-r",
            str(source),
            "-Y",
            display_filter,
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=/t",
            "-E",
            "occurrence=f",
        ]
        for field in FIELDS:
            command.extend(("-e", field))
        with output.open("xb") as stream:
            subprocess.run(command, stdout=stream, check=True)
        return {
            "capture": name,
            "file": source.name,
            "sha256": sha256(source),
            "display_filter": display_filter,
            "export": output.name,
            "export_sha256": sha256(output),
        }

    with ThreadPoolExecutor(max_workers=3) as pool:
        captures = list(pool.map(export, data["captures"]))
    version = subprocess.check_output([tshark, "--version"], text=True).splitlines()[0]
    result = {"tool": version, "fields": FIELDS, "captures": captures}
    (destination / "review.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tshark", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=Path("config/course-manifest.json"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    review(args.tshark, args.manifest, args.out)


if __name__ == "__main__":
    main()
