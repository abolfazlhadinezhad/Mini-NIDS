"""Shared single-pass pipeline; input and output adapters own file handles."""

from .anomaly import AnomalyDetector, Windows
from .config import Config
from .output import AlertSink
from .protocols import parse_packet
from .rules.arp import ARPRule
from .rules.arp_history import ARPHistory
from .rules.dns import DNSRule
from .rules.scan import ScanRule
from .rules.slowloris import SlowlorisRule
from .rules.syn import SYNRule
from .state import ARPTable, DNSTable, FlowTable
from .stats import Statistics


class Engine:
    def __init__(self, outputs, config=None, *, on_alert=None, on_window=None):
        self.config = config or Config()
        self.outputs = outputs
        self.stats = Statistics(outputs)
        self.anomaly = AnomalyDetector(outputs) if on_window is None else None
        self.windows = Windows(self.anomaly.evaluate if self.anomaly else on_window)
        self.packet_rules = set()

        # A rule can emit more than once. Keep one ID per packet for the
        # hybrid window, while the alert sink keeps the full evidence.
        def record_alert(alert, timestamp_ns):
            self.packet_rules.add(alert["rule_id"])
            if on_alert:
                on_alert(alert, timestamp_ns)

        self.alerts = AlertSink(self.config, outputs, on_alert=record_alert)
        self.slowloris_rule = SlowlorisRule(self.config, self.alerts.emit)
        self.flows = FlowTable(self.config, outputs.flow)
        self.arps, self.dns = ARPTable(self.config), DNSTable(self.config)
        self.arp_rule = ARPRule(self.config, self.alerts.emit)
        self.arp_history = ARPHistory(self.config, self.alerts.emit)
        self.scan_rule = ScanRule(self.config, self.alerts.emit)
        self.syn_rule = SYNRule(self.config, self.alerts.emit)
        self.dns_rule = DNSRule(self.config, self.alerts.emit, self.arps)
        self.tables = {
            "flows": self.flows.table,
            "arp_mappings": self.arps.mappings,
            "arp_requests": self.arps.requests,
            "dns_transactions": self.dns.table,
            "arp_conflicts": self.arp_rule.conflicts,
            "arp_history": self.arp_history.history.mappings,
            "arp_history_requests": self.arp_history.history.requests,
            "arp_episodes": self.arp_history.episodes,
            "scan_windows": self.scan_rule.probes,
            "syn_windows": self.syn_rule.destinations,
            "http_request_headers": self.slowloris_rule.requests,
            "resolver_macs": self.dns_rule.resolver_macs,
            "dns_arp_claims": self.dns_rule.arp_claims,
            "dns_arp_reply_macs": self.dns_rule.arp_reply_macs,
            "alert_aggregation": self.alerts.pending,
        }
        self.watermark_ns = None
        self.last_cleanup = None
        self.closed = False

    def process(self, record):
        if self.closed:
            raise RuntimeError("engine already finalized")
        self.watermark_ns = max(record.timestamp_ns, self.watermark_ns or record.timestamp_ns)
        now = self.watermark_ns / 1e9
        self.alerts.now = now

        # Expire old state on capture time, even when replay runs faster
        # than the original network session.
        if self.last_cleanup is None or now - self.last_cleanup >= 1:
            for table in self.tables.values():
                table.expire(now)
            self.last_cleanup = now

        packet = parse_packet(record)
        self.packet_rules.clear()
        self.stats.observe(packet, self.watermark_ns)
        window = self.windows.observe(packet)

        # Statistics include damaged packets. Only usable packets should
        # change learned addresses, connections and detection state.
        if not packet.malformed:
            event = self.flows.update(packet, now)
            previous, requested = self.arps.observe(packet, now)
            if packet.arp:
                self.dns_rule.observe_arp(packet, now, previous, requested)
            tx = self.dns.observe(packet, now)

            self.arp_rule.process(packet, now, previous, requested)
            observation = None
            if packet.arp:
                observation = self.arp_history.observe(packet, now, "ARP-1" in self.packet_rules)

            self.scan_rule.process(packet, now, event)
            self.syn_rule.process(packet, now, event)
            incomplete_http = self.slowloris_rule.process(packet, now, event)
            dns_changed = self.dns_rule.process(packet, now, tx)

            # Collect evidence after all rules have seen this packet.
            if window:
                window.enrich(event, observation, incomplete_http, dns_changed, self.packet_rules)
            if packet.dns:
                self.outputs.dns_packet(packet, tx)
        return packet

    def finish(self):
        if self.closed:
            raise RuntimeError("engine already finalized")
        self.closed = True
        for table in self.tables.values():
            table.close()
        summary = self.stats.summary()

        # Score the final partial window before reporting the totals.
        self.windows.flush()
        if self.anomaly:
            summary["anomaly"] = self.anomaly.summary(self.windows)
        summary["alerts_emitted"] = dict(self.alerts.emitted)
        summary["rule_matches"] = dict(self.alerts.matches)
        summary["scan_item_capacity_evictions"] = self.scan_rule.item_evictions
        summary["state_tables"] = {
            name: {
                "capacity": table.capacity,
                "peak_entries": table.peak,
                "removals": dict(table.removals),
            }
            for name, table in self.tables.items()
        }
        return summary
