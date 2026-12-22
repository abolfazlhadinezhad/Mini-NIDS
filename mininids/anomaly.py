"""Streaming directional traffic features and portable Isolation Forest scoring."""

import gzip
import hashlib
import json
from array import array
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .bounded import scope
from .protocols import ACK, RST, SYN

WINDOW_SECONDS = 30
MAX_GROUPS = 20_000
MAX_PORTS = 1024
MODEL_PATH = Path(__file__).with_name("forest.json.gz")
FEATURES = (
    "packets",
    "wire_bytes",
    "source_ports",
    "destination_ports",
    "syn_attempts",
    "resets",
    "dns_responses",
    "arp_replies",
    "mean_size",
)


@dataclass(slots=True)
class Window:
    start: int
    vlan: tuple
    src: str
    dst: str
    protocol: str
    first_ns: int
    last_ns: int
    packets: int = 0
    wire_bytes: int = 0
    sources: set = field(default_factory=set)
    destinations: set = field(default_factory=set)
    syn_attempts: int = 0
    resets: int = 0
    dns_responses: int = 0
    arp_replies: int = 0

    def add(self, packet):
        self.packets += 1
        self.wire_bytes += packet.record.original_length
        self.first_ns = min(self.first_ns, packet.record.timestamp_ns)
        self.last_ns = max(self.last_ns, packet.record.timestamp_ns)
        transport = packet.tcp or packet.udp
        if transport:
            if len(self.sources) < MAX_PORTS:
                self.sources.add(transport.src_port)
            if len(self.destinations) < MAX_PORTS:
                self.destinations.add(transport.dst_port)
        if packet.tcp:
            flags = packet.tcp.flags
            self.syn_attempts += int(bool(flags & SYN) and not flags & ACK)
            self.resets += int(bool(flags & RST))
        if packet.dns and packet.dns.response:
            self.dns_responses += 1
        if packet.arp and packet.arp.operation == 2:
            self.arp_replies += 1

    def features(self):
        return (
            self.packets,
            self.wire_bytes,
            len(self.sources),
            len(self.destinations),
            self.syn_attempts,
            self.resets,
            self.dns_responses,
            self.arp_replies,
            self.wire_bytes // self.packets,
        )


class Windows:
    """Flush closed UTC buckets. Count late packets and capacity losses explicitly."""

    def __init__(self, consume):
        self.consume = consume
        self.groups = {}
        self.start = None
        self.late = self.overflow = 0

    def flush(self):
        for window in self.groups.values():
            self.consume(window)
        self.groups.clear()

    def observe(self, packet):
        timestamp = packet.record.timestamp_ns
        start = timestamp // (WINDOW_SECONDS * 10**9) * WINDOW_SECONDS
        if self.start is None or start > self.start:
            self.flush()
            self.start = start
        if start < self.start:
            self.late += 1
            return
        if packet.malformed:
            return
        if packet.arp:
            src, dst = packet.arp.sender_mac, packet.arp.target_ip
            protocol = "ARP"
        elif packet.ip and not packet.ip.fragmented:
            src, dst = packet.ip.src, packet.ip.dst
            if packet.dns:
                protocol = "DNS"
            elif packet.tcp:
                protocol = "TCP"
            elif packet.udp:
                protocol = "UDP"
            else:
                protocol = f"IP/{packet.ip.protocol}"
        else:
            return
        key = (scope(packet), src, dst, protocol)
        window = self.groups.get(key)
        if window is None:
            if len(self.groups) >= MAX_GROUPS:
                self.overflow += 1
                return
            window = self.groups[key] = Window(start, *key, timestamp, timestamp)
        window.add(packet)


@lru_cache(maxsize=1)
def load_model():
    with gzip.open(MODEL_PATH, "rt", encoding="utf-8") as stream:
        model = json.load(stream)
    if tuple(model["features"]) != FEATURES or model["window_seconds"] != WINDOW_SECONDS:
        raise ValueError("Anomaly model and feature schema disagree")
    return model


def score(model, features):
    features = array("f", features)  # Match scikit-learn's float32 tree inputs.
    # Each leaf stores the path length including the correction for tied samples.
    path_sum = 0.0
    for node in model["trees"]:
        while isinstance(node, list):
            feature, threshold, left, right = node
            node = left if features[feature] <= threshold else right
        path_sum += node
    return 2 ** (-path_sum / model["normalizer"])


class AnomalyDetector:
    def __init__(self, outputs):
        self.model = load_model()
        self.outputs = outputs
        self.windows = Windows(self._score)
        self.count = self.flagged = 0

    def _score(self, window):
        values = window.features()
        result = score(self.model, values)
        self.count += 1
        if result <= self.model["threshold"]:
            return
        self.flagged += 1
        self.outputs.anomalies.writerow(
            {
                "start": window.start,
                "first_ns": window.first_ns,
                "last_ns": window.last_ns,
                "vlan": ".".join(map(str, window.vlan)),
                "src": window.src,
                "dst": window.dst,
                "protocol": window.protocol,
                "score": result,
                **dict(zip(FEATURES, values, strict=True)),
            }
        )

    def finish(self):
        self.windows.flush()
        return {
            "model_sha256": hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest(),
            "window_seconds": WINDOW_SECONDS,
            "threshold": self.model["threshold"],
            "windows": self.count,
            "flagged": self.flagged,
            "late_packets": self.windows.late,
            "overflow_packets": self.windows.overflow,
        }
