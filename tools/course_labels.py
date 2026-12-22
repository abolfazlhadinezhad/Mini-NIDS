"""Build reviewed incident references from the original tshark packet evidence."""

import argparse
import csv
import json
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

from mininids.evaluation import ATTACKS
from tools.course_dataset import sha256

GATEWAY = "192.168.137.1"
GATEWAY_MAC = "3c:18:a0:41:c3:a0"
CLAIMANT_MAC = "dc:a6:32:dc:27:d5"
REDIRECT_ADDRESS = "192.168.137.35"
RESOLVERS = {GATEWAY, "8.8.8.8", "8.8.4.4", "8.208.8.243"}
SCANNER = "172.16.0.1"
SCAN_TARGET = "192.168.10.50"
FLOOD_SOURCE = "192.168.137.182"
FLOOD_TARGET = "192.168.137.187"


def rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        yield from csv.DictReader(stream, delimiter="\t")


class Observation:
    def __init__(self, exact=False):
        self.count = 0
        self.first = self.last = None
        self.ports = set()
        self.times = [] if exact else None

    def add(self, row, port=None):
        frame = int(row["frame.number"])
        timestamp = row["frame.time_epoch"]
        point = (Decimal(timestamp), frame, timestamp)
        self.first = min(self.first, point) if self.first else point
        self.last = max(self.last, point) if self.last else point
        self.count += 1
        if port is not None:
            self.ports.add(port)
        if self.times is not None:
            self.times.append(timestamp)

    def interval(self, incident_id, attack, src, dst, reason):
        if self.first is None:
            raise ValueError(f"No independent evidence for {incident_id}")
        result = {
            "incident_id": incident_id,
            "attack": attack,
            "start": self.first[2],
            "end": self.last[2],
            "src": src,
            "dst": dst,
            "evidence": reason,
            "first_frame": self.first[1],
            "last_frame": self.last[1],
            "observed_packets": self.count,
        }
        if self.ports:
            result["distinct_ports"] = len(self.ports)
        if self.times is not None:
            result["packet_timestamps"] = sorted(set(self.times), key=Decimal)
        return result


def arp_dns_labels(path, name):
    arp = defaultdict(lambda: Observation(exact=True))
    dns = defaultdict(lambda: Observation(exact=True))
    legitimate = defaultdict(list)
    gateway_claims = Counter()
    for row in rows(path):
        if row["arp.opcode"] == "2" and row["arp.src.proto_ipv4"] == GATEWAY:
            gateway_claims[row["arp.src.hw_mac"]] += 1
            if row["arp.src.hw_mac"] == CLAIMANT_MAC:
                arp[row["arp.dst.proto_ipv4"]].add(row)
        if name != "dns" or row["dns.flags.response"] != "True":
            continue
        key = (row["ip.src"], row["ip.dst"])
        if key[0] not in RESOLVERS or not key[1] or not row["dns.response_to"]:
            continue
        if row["eth.src"] == CLAIMANT_MAC:
            # The same claimant impersonates several resolver IPs; include its
            # correlated error responses as well as redirected A answers.
            dns[key].add(row)
        elif row["eth.src"] == GATEWAY_MAC and row["dns.a"] != REDIRECT_ADDRESS:
            # AAAA, PTR and HTTPS queries can legitimately have no A answer.
            # Require an independently decoded response code and answer count
            # before treating such established-path replies as reviewed negatives.
            other_type = row["dns.qry.type"] in {"12", "28", "65"}
            decoded = row["dns.flags.rcode"] != "" and row["dns.count.answers"] != ""
            if row["dns.a"] or (other_type and decoded):
                legitimate[key].append(row["frame.time_epoch"])

    references = [
        group.interval(
            f"{name}-arp-{target.rsplit('.', 1)[-1]}",
            "ARP Spoofing",
            CLAIMANT_MAC,
            target,
            f"ARP replies claim {GATEWAY} from the conflicting MAC; established gateway "
            f"MAC {GATEWAY_MAC} also sends replies in this capture.",
        )
        for target, group in sorted(arp.items())
    ]
    references.extend(
        group.interval(
            f"dns-{resolver}-{target.rsplit('.', 1)[-1]}",
            "DNS Spoofing",
            resolver,
            target,
            f"Correlated DNS replies impersonate {resolver} using the ARP claimant MAC; "
            f"the campaign redirects answers to {REDIRECT_ADDRESS} or returns errors.",
        )
        for (resolver, target), group in sorted(dns.items())
    )
    negatives = [
        {
            "attack": "DNS Spoofing",
            "src": resolver,
            "dst": target,
            "packet_timestamps": sorted(set(times), key=Decimal),
            "evidence": "Correlated response from established gateway MAC with a "
            "nonredirected A answer or a decoded PTR, AAAA or HTTPS response.",
            "rules": ["DNS-2", "DNS-3"],
        }
        for (resolver, target), times in sorted(legitimate.items())
    ]
    return references, negatives, {"gateway_reply_counts_by_mac": dict(gateway_claims)}


def syn_label(path):
    attack = Observation()
    replies, other = 0, Counter()
    for row in rows(path):
        flags = int(row["tcp.flags"], 16) if row["tcp.flags"] else 0
        if flags & 2 and not flags & 16:
            if (row["ip.src"], row["ip.dst"]) == (FLOOD_SOURCE, FLOOD_TARGET):
                attack.add(row, row["tcp.dstport"])
            else:
                other[row["ip.dst"]] += 1
        elif flags & 0x12 == 0x12 and (row["ip.src"], row["ip.dst"]) == (
            FLOOD_TARGET,
            FLOOD_SOURCE,
        ):
            replies += 1
    ref = attack.interval(
        "syn-single-target",
        "SYN Flood",
        None,
        FLOOD_TARGET,
        f"One source ({FLOOD_SOURCE}) sends {attack.count} SYN packets to one port; "
        f"{replies} reverse SYN-ACK packets. Largest other destination count: "
        f"{max(other.values(), default=0)}.",
    )
    return [ref], [], {"syn_ack_responses": replies, "other_destination_max": max(other.values())}


def scan_labels(path):
    tcp = [Observation(), Observation()]
    udp = Observation()
    reverse = Observation()
    resets = Counter()
    forward_udp = defaultdict(list)
    reverse_udp = []
    dns_responses = defaultdict(list)
    for row in rows(path):
        pair = (row["ip.src"], row["ip.dst"])
        timestamp = Decimal(row["frame.time_epoch"])
        flags = int(row["tcp.flags"], 16) if row["tcp.flags"] else 0
        if row["udp.srcport"] == "53" and row["dns.flags.response"] == "True":
            dns_responses[pair].append(row["frame.time_epoch"])
        if pair == (SCANNER, SCAN_TARGET):
            if flags & 2 and not flags & 16:
                if Decimal(1499449900) <= timestamp < Decimal(1499450000):
                    tcp[0].add(row, row["tcp.dstport"])
                elif Decimal(1499450050) <= timestamp < Decimal(1499450170):
                    tcp[1].add(row, row["tcp.dstport"])
            if row["udp.dstport"]:
                udp.add(row, row["udp.dstport"])
                forward_udp[row["udp.srcport"], row["udp.dstport"]].append(timestamp)
        elif pair == (SCAN_TARGET, SCANNER):
            if flags & 4 or flags & 0x12 == 0x12:
                resets[row["tcp.flags"]] += 1
            if row["udp.dstport"]:
                reverse.add(row, row["udp.dstport"])
                reverse_udp.append(((row["udp.srcport"], row["udp.dstport"]), timestamp))
    refs = [
        group.interval(
            f"scan-tcp-{i}",
            "Port Scan",
            SCANNER,
            SCAN_TARGET,
            f"Distinct TCP destination ports: {len(group.ports)}; burst of SYN probes "
            "with reverse RST/ACK or SYN/ACK responses.",
        )
        for i, group in enumerate(tcp, 1)
    ]
    refs.append(
        udp.interval(
            "scan-udp",
            "Port Scan",
            SCANNER,
            SCAN_TARGET,
            f"UDP probing of {len(udp.ports)} distinct destination ports.",
        )
    )
    paired = sum(
        any(abs(timestamp - other) <= Decimal("0.001") for other in forward_udp[key])
        for key, timestamp in reverse_udp
    )
    # The reversed addresses preserve both UDP ports and nearly identical
    # timestamps. Treat these observations as mirror copies of the same probes.
    if paired != len(reverse_udp) or not paired:
        raise ValueError("Reverse UDP observations require renewed analyst review")
    negatives = [
        {
            "attack": "Port Scan",
            "src": SCAN_TARGET,
            "dst": SCANNER,
            "start": reverse.first[2],
            "end": reverse.last[2],
            "evidence": f"All {paired} reversed UDP packets preserve source/destination ports "
            "and occur within 1 ms of a forward probe; treated as mirror copies.",
        },
        {
            "attack": "SYN Flood",
            "dst": SCAN_TARGET,
            "start": tcp[0].first[2],
            "end": tcp[1].last[2],
            "evidence": "The two TCP scan bursts sweep about 1,000 ports and receive "
            f"{resets['0x0014']} RST/ACK and {resets['0x0012']} SYN/ACK responses; "
            "the reviewed bursts represent scanning rather than a separate SYN flood campaign.",
        },
    ]
    negatives.extend(
        {
            "attack": "Port Scan",
            "src": source,
            "dst": destination,
            "packet_timestamps": sorted(set(times), key=Decimal),
            "rules": ["SCAN-UDP", "SCAN-3"],
            "evidence": "Tshark dissects UDP source port 53 with the DNS response flag set; "
            "client-port fanout is DNS response traffic.",
        }
        for (source, destination), times in sorted(dns_responses.items())
    )
    return (
        refs,
        negatives,
        {
            "reverse_udp_mirror_packets": paired,
            "tcp_reverse_flags": dict(resets),
            "observed_udp_dns_responses": sum(len(times) for times in dns_responses.values()),
        },
    )


def build_references(review_directory):
    review_directory = Path(review_directory)
    review = json.loads((review_directory / "review.json").read_text(encoding="utf-8"))
    captures = []
    for entry in review["captures"]:
        name = entry["capture"]
        path = review_directory / entry["export"]
        if sha256(path) != entry["export_sha256"]:
            raise ValueError(f"Review export changed: {name}")
        evidence = {}
        if name in {"arp", "dns"}:
            refs, negatives, evidence = arp_dns_labels(path, name)
        elif name == "syn":
            refs, negatives, evidence = syn_label(path)
        elif name == "scan":
            refs, negatives, evidence = scan_labels(path)
        elif name.startswith("benign-"):
            refs = []
            negatives = [
                {"attack": attack, "evidence": "University-provided benign scenario baseline."}
                for attack in ATTACKS
            ]
        else:
            refs, negatives = [], []
        captures.append(
            {
                **entry,
                "incidents": refs,
                "negative_scopes": negatives,
                "observations": evidence,
            }
        )
    return {
        "schema_version": 1,
        "tool": review["tool"],
        "method": "Analyst-reviewed tshark records, independent of Mini-NIDS alerts",
        "captures": captures,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = build_references(args.review)
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(data, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
