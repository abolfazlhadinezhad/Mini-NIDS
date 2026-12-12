"""Streaming independent field comparison against a user-supplied tshark executable."""

import argparse
import csv
import json
import struct
import subprocess
import tempfile
from collections import Counter
from decimal import Decimal
from pathlib import Path

from mininids.capture import PcapReader
from mininids.protocols import parse_packet

FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",
    "eth.src",
    "eth.dst",
    "eth.type",
    "vlan.id",
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.hw_mac",
    "arp.dst.proto_ipv4",
    "ip.src",
    "ip.dst",
    "ip.ttl",
    "ip.proto",
    "ip.len",
    "ip.id",
    "ip.flags",
    "ip.frag_offset",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.flags",
    "tcp.window_size_value",
    "tcp.len",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "icmp.type",
    "icmp.code",
    "dns.id",
    "dns.flags.response",
    "dns.qry.name",
    "dns.qry.type",
    "dns.a",
    "dns.resp.ttl",
)


def expected_fields(packet):
    r, e = packet.record, packet.ethernet
    values = {
        "frame.number": r.index,
        "frame.time_epoch": r.timestamp,
        "frame.len": r.original_length,
        "frame.cap_len": len(r.data),
    }
    # Unsupported length-based 802.3/LLC/ISL frames can expose inner Ethernet
    # fields in tshark. Validate their capture envelopes, not an inner L2 view.
    if e and struct.unpack_from("!H", r.data, 12)[0] >= 0x0600:
        values.update(
            {
                "eth.src": e.src,
                "eth.dst": e.dst,
                "eth.type": struct.unpack_from("!H", r.data, 12)[0],
            }
        )
        if e.vlan_tags:
            values["vlan.id"] = e.vlan_tags[0] & 0xFFF
    if packet.arp:
        a = packet.arp
        values.update(
            {
                "arp.opcode": a.operation,
                "arp.src.hw_mac": a.sender_mac,
                "arp.src.proto_ipv4": a.sender_ip,
                "arp.dst.hw_mac": a.target_mac,
                "arp.dst.proto_ipv4": a.target_ip,
            }
        )
    if packet.ip:
        ip = packet.ip
        values.update(
            {
                "ip.src": ip.src,
                "ip.dst": ip.dst,
                "ip.ttl": ip.ttl,
                "ip.proto": ip.protocol,
                "ip.len": ip.total_length,
                "ip.id": ip.identification,
                "ip.flags": ip.flags,
                "ip.frag_offset": ip.fragment_offset // 8,
            }
        )
    if packet.tcp:
        t = packet.tcp
        values.update(
            {
                "tcp.srcport": t.src_port,
                "tcp.dstport": t.dst_port,
                "tcp.seq_raw": t.sequence,
                "tcp.ack_raw": t.acknowledgment,
                "tcp.flags": t.flags,
                "tcp.window_size_value": t.window,
                "tcp.len": t.payload_length,
            }
        )
    if packet.udp:
        u = packet.udp
        values.update(
            {"udp.srcport": u.src_port, "udp.dstport": u.dst_port, "udp.length": u.length}
        )
    if packet.icmp:
        values.update({"icmp.type": packet.icmp.type, "icmp.code": packet.icmp.code})
    if packet.dns:
        d = packet.dns
        values.update({"dns.id": d.transaction_id, "dns.flags.response": int(d.response)})
        if d.questions:
            values["dns.qry.name"] = d.questions[0].name.rstrip(".")
            values["dns.qry.type"] = d.questions[0].type
        if d.answers:
            values["dns.resp.ttl"] = d.answers[0].ttl
        addresses = [r.value for r in d.answers if r.type == 1]
        if addresses:
            values["dns.a"] = addresses[0]
    return values


def compare(pcap, executable, reference_pcap=None):
    args = [
        str(executable),
        "-n",
        "-r",
        "-",
        "-o",
        "ip.defragment:FALSE",
        "-o",
        "tcp.relative_sequence_numbers:FALSE",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-E",
        "quote=d",
    ]
    for field in FIELDS:
        args.extend(["-e", field])
    checked, mismatches, count, mismatch_count, unsupported_l2 = Counter(), [], 0, 0, 0
    # Explicit directory keeps project temporary assets within the workspace.
    with (
        tempfile.TemporaryFile(dir=Path(pcap).parent) as err,
        open(pcap, "rb") as source,
        open(reference_pcap or pcap, "rb") as reference_input,
    ):
        process = subprocess.Popen(
            args,
            stdin=reference_input,
            stdout=subprocess.PIPE,
            stderr=err,
            text=True,
            encoding="utf-8",
        )
        try:
            rows = csv.reader(process.stdout, delimiter="\t")
            for record in PcapReader(source):
                row = next(rows, None)
                if row is None or len(row) != len(FIELDS):
                    if row is None:
                        process.wait(timeout=30)
                        err.seek(0)
                        detail = err.read().decode(errors="replace").strip()
                    else:
                        detail = f"expected {len(FIELDS)} fields, got {len(row)}: {row!r}"
                    raise ValueError(f"invalid tshark output at packet {record.index}: {detail}")
                actual = dict(zip(FIELDS, row, strict=True))
                packet = parse_packet(record)
                if packet.ethernet and struct.unpack_from("!H", record.data, 12)[0] < 0x0600:
                    unsupported_l2 += 1
                for field, expected in expected_fields(packet).items():
                    raw = actual[field]
                    if isinstance(expected, int):
                        if raw in ("True", "False"):
                            observed = int(raw == "True")
                        else:
                            observed = int(raw, 16 if raw.startswith("0x") else 10) if raw else None
                    elif isinstance(expected, Decimal):
                        observed = Decimal(raw) if raw else None
                    else:
                        observed = raw.lower() if field == "dns.qry.name" else raw
                    if field == "tcp.flags" and observed is not None:
                        # The parser exposes the nine named flags, not reserved header bits.
                        observed &= 0x1FF
                    checked[field] += 1
                    if observed != expected:
                        mismatch_count += 1
                        if len(mismatches) < 100:
                            mismatches.append(
                                {
                                    "packet": record.index,
                                    "field": field,
                                    "expected": str(expected),
                                    "tshark": raw,
                                }
                            )
                count += 1
            if next(rows, None) is not None:
                raise ValueError("tshark emitted additional packet rows")
            if process.wait(timeout=30):
                err.seek(0)
                raise RuntimeError(err.read().decode(errors="replace"))
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()
    return {
        "capture": str(pcap),
        "reference_capture": str(reference_pcap or pcap),
        "packets_compared": count,
        "field_comparisons": dict(checked),
        "mismatches_first_100": mismatches,
        "mismatch_count": mismatch_count,
        "unsupported_802_3_frames_envelope_only": unsupported_l2,
        "tcp_flags_comparison_mask": "0x01ff (nine supported flags; reserved bits excluded)",
        "passed": not mismatches,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tshark", required=True, type=Path)
    parser.add_argument("--pcap", required=True, type=Path, nargs="+")
    parser.add_argument("--reference-pcap", type=Path, nargs="+", help="paired original inputs")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    references = args.reference_pcap or args.pcap
    if len(references) != len(args.pcap):
        parser.error("--reference-pcap must have one original for each --pcap")
    results = [
        compare(path, args.tshark, reference)
        for path, reference in zip(args.pcap, references, strict=True)
    ]
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(results, stream, indent=2)
        stream.write("\n")
    print(f"Compared {sum(r['packets_compared'] for r in results)} packets")
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
