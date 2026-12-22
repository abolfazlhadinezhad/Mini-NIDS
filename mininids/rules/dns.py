import hashlib
import json

from ..bounded import BoundedTable, scope


class DNSRule:
    """Separate L2 ARP, cross-layer and DNS transaction conflict evidence."""

    def __init__(self, config, emit, arp_table):
        self.config, self.emit, self.arp_table = config, emit, arp_table
        self.resolver_macs = BoundedTable(
            config.max_mappings, config.arp_timeout, config.arp_timeout * 2
        )
        self.arp_claims = BoundedTable(
            config.max_mappings, config.arp_timeout, config.arp_timeout * 2
        )

    def observe_arp(self, packet, now, previous, requested):
        arp = packet.arp
        eth = packet.ethernet
        if (
            arp.operation != 2
            or requested
            or arp.sender_ip == arp.target_ip
            or arp.sender_mac != eth.src
            or arp.target_mac != eth.dst
        ):
            return
        key = (scope(packet), arp.target_ip, arp.target_mac, arp.sender_mac)
        claim = self.arp_claims.get(key, now, touch=False)
        if previous is None or previous.mac == arp.sender_mac:
            # Keep evidence for an existing claimant if the general ARP table
            # has since expired and relearned the disputed binding.
            if claim and claim[0] == arp.sender_ip:
                self.arp_claims.put(key, claim, now)
            return
        if previous.observations < self.config.arp_stable_observations:
            return
        count = claim[2] + 1 if claim and claim[0] == arp.sender_ip else 1
        self.arp_claims.put(key, (arp.sender_ip, previous.mac, count), now)

    def process(self, packet, now, tx):
        dns = packet.dns
        if dns is None or not dns.response or tx is None:
            return  # Unsolicited responses alone can mean asymmetric capture.
        ip, eth = packet.ip, packet.ethernet
        if packet.record.timestamp_ns < tx.timestamp_ns:
            return  # Negative RTT is not evidence of a race.
        prefix = scope(packet)
        canonical = tuple(sorted({(r.name, r.type, r.cls, r.value) for r in dns.answers}))
        fingerprint = hashlib.sha256(
            json.dumps([dns.rcode, canonical], separators=(",", ":"), ensure_ascii=True).encode()
        ).hexdigest()
        evidence = {
            "transaction_id": dns.transaction_id,
            "questions": [q.name for q in dns.questions],
            "response_mac": eth.src,
            "resolver_ip": ip.src,
            "client_port": packet.udp.dst_port,
            "answers": [r.value for r in dns.answers],
            "ttls": [r.ttl for r in dns.answers],
            "rcode": dns.rcode,
            "ip_ttl": ip.ttl,
            "rtt_seconds": (packet.record.timestamp_ns - tx.timestamp_ns) / 1e9,
        }
        key = (prefix, ip.dst, ip.src, dns.questions[0].name)
        # DNS-1: application conflict, only exact same outstanding/recent transaction.
        if tx.answer_digest is not None and tx.answer_digest != fingerprint and not dns.truncated:
            self.emit(
                packet,
                "DNS-1",
                "DNS Spoofing",
                ip.src,
                ip.dst,
                {
                    **evidence,
                    "previous_answers": list(tx.answers),
                    "previous_answer_sample_limit": 8,
                    "previous_mac": tx.response_mac,
                    "response_gap_seconds": (packet.record.timestamp_ns - tx.response_ns) / 1e9,
                },
                key,
            )
        if not dns.truncated and eth.dst == tx.query_mac:
            self.check_response_path(packet, now, tx, prefix, key, evidence)
        if not dns.truncated and tx.answers is None:
            # Retain a fingerprint of the complete response and a bounded sample.
            # Full record content is streamed separately to dns.csv.
            tx.answers, tx.response_mac, tx.response_ns = (
                tuple((name, kind, cls, value[:256]) for name, kind, cls, value in canonical[:8]),
                eth.src,
                packet.record.timestamp_ns,
            )
            tx.answer_digest = fingerprint

    def check_response_path(self, packet, now, tx, prefix, key, evidence):
        ip, eth = packet.ip, packet.ethernet
        path_key = (prefix, ip.dst, tx.query_mac, ip.src)
        known = self.resolver_macs.get(path_key, now, touch=False)
        response_claim = self.arp_claims.get(
            (prefix, ip.dst, tx.query_mac, eth.src), now, touch=False
        )
        query_claim = self.arp_claims.get(
            (prefix, ip.dst, tx.query_mac, tx.next_hop_mac), now, touch=False
        )
        # A reply on the established path can follow a query sent toward a
        # conflicting claimant. The direction of that mismatch matters.
        redirected = (
            eth.src == tx.next_hop_mac
            and response_claim is not None
            and response_claim[2] >= self.config.arp_stable_observations
        )
        unexpected = eth.src != tx.next_hop_mac and query_claim is None
        evidence = {**evidence, "query_next_hop_mac": tx.next_hop_mac}
        if redirected:
            evidence.update(
                arp_claimed_ip=response_claim[0],
                arp_incumbent_mac=response_claim[1],
                arp_conflicting_replies=response_claim[2],
            )

        # DNS-2 corroborates a local resolver mismatch with stable ARP or
        # targeted conflicting ARP replies for the resolver itself.
        mapping = self.arp_table.mappings.get((prefix, ip.src), now, touch=False)
        arp_mismatch = (
            unexpected
            and mapping is not None
            and mapping.mac == tx.next_hop_mac
            and mapping.observations >= self.config.arp_stable_observations
        )
        if arp_mismatch or (redirected and response_claim[0] == ip.src):
            arp_evidence = (
                {"arp_mac": mapping.mac, "arp_observations": mapping.observations}
                if arp_mismatch
                else {}
            )
            self.emit(
                packet,
                "DNS-2",
                "DNS Spoofing",
                ip.src,
                ip.dst,
                {**evidence, **arp_evidence},
                key,
            )
        # DNS-3 also covers a redirected next hop for a remote resolver.
        path_mismatch = unexpected and known and known[0] == tx.next_hop_mac and known[1] >= 2
        if path_mismatch or redirected:
            path_evidence = (
                {"learned_resolver_mac": known[0], "learned_observations": known[1]}
                if path_mismatch
                else {}
            )
            self.emit(
                packet,
                "DNS-3",
                "DNS Spoofing",
                ip.src,
                ip.dst,
                {**evidence, **path_evidence},
                key,
            )
        if eth.src == tx.next_hop_mac and response_claim is None and tx.answers is None:
            observations = known[1] + 1 if known and known[0] == eth.src else 1
            self.resolver_macs.put(path_key, (eth.src, observations), now)
