from ..bounded import scope
from ..protocols import ACK
from .common import Counts, Items, table


class Attempts(Counts):
    """Keep refusals in the same time bucket as the SYN they close."""

    def __init__(self, config, now):
        super().__init__(config.window_seconds)
        self.started = now
        self.closed_ports = Items(config.max_window_items, config.window_seconds)

    def observe_reset(self, event, packet, now):
        flow = event.flow
        if (
            event.direction == flow.initiator
            or flow.synack_seq is not None
            or not packet.tcp.flags & ACK
            or packet.tcp.acknowledgment != (flow.syn_seq + 1) % (1 << 32)
        ):
            return
        start = flow.syn_timestamp_ns / 1e9
        if not self.started <= start <= now:
            return
        slot = int(start / self.width)
        for index, bucket in reversed(self.buckets):
            if index == slot:
                if bucket["refused"] < bucket["syn"]:
                    bucket["refused"] += 1
                    self.total["refused"] += 1
                    self.closed_ports.put(packet.tcp.src_port, None, now)
                break
            if index < slot:
                break


class SYNRule:
    """Aggregate by destination IP, not spoofable/distributed source identity."""

    def __init__(self, config, emit):
        self.config, self.emit = config, emit
        self.destinations = table(config)
        self.tables = [self.destinations]

    def process(self, packet, now, event):
        if not event or event.flow.initiator is None:
            return
        flow = event.flow
        victim = flow.dst if flow.initiator == 0 else flow.src
        key = (scope(packet), victim)
        counts = self.destinations.get(key, now)
        if counts is None:
            counts = self.destinations.put(key, Attempts(self.config, now), now)
        name = (
            "syn"
            if event.syn_new
            else "synack"
            if event.synack_new
            else "complete"
            if event.established_new
            else "reset"
            if event.reset_new
            else None
        )
        if name is None:
            return
        metrics = counts.add(now, name)
        if event.reset_new:
            counts.observe_reset(event, packet, now)
        syns = metrics["syn"]
        rate = syns / self.config.window_seconds
        incomplete = max(0, syns - metrics["complete"]) / max(1, syns)
        if rate >= self.config.syn_rate and incomplete >= self.config.syn_incomplete_ratio:
            counts.closed_ports.prune(now)
            fanout = len(counts.closed_ports.items)
            # A broad sweep of explicitly closed ports can also satisfy the raw
            # rate test. Preserve concurrent pressure from non-refused attempts.
            remaining_rate = (syns - metrics["refused"]) / self.config.window_seconds
            if fanout >= self.config.scan_ports and remaining_rate < self.config.syn_rate:
                return
            self.emit(
                packet,
                "SYN-1",
                "SYN Flood",
                "multiple-or-unverified",
                victim,
                {
                    "syn_count": syns,
                    "syn_rate": rate,
                    "completed_handshakes": metrics["complete"],
                    "synack_count": metrics["synack"],
                    "reset_count": metrics["reset"],
                    "refused_attempts": metrics["refused"],
                    "distinct_refused_ports": fanout,
                    "non_refused_rate": remaining_rate,
                    "incomplete_ratio": incomplete,
                    "rate_threshold": self.config.syn_rate,
                    "ratio_threshold": self.config.syn_incomplete_ratio,
                    "window_seconds": self.config.window_seconds,
                    "current_source": packet.ip.src,
                    "current_destination_port": packet.tcp.dst_port,
                    "tcp_flags": packet.tcp.flags,
                    "payload_length": packet.tcp.payload_length,
                    "wire_length": packet.record.original_length,
                },
                key,
            )
