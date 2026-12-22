"""Track low-rate conflicting ARP replies separately from short burst detection."""

from collections import deque
from dataclasses import dataclass, field, replace

from ..bounded import BoundedTable, scope
from ..state import ARPTable

HISTORY_SECONDS = 1800
CONFLICT_SECONDS = 60


@dataclass(slots=True)
class Episode:
    times: deque = field(default_factory=deque)
    reported: bool = False


@dataclass(slots=True)
class Observation:
    unsolicited: bool
    changed: bool
    stable_observations: int
    conflicts: int = 0


class ARPHistory:
    def __init__(self, config, emit):
        self.config = config
        self.emit = emit
        self.history = ARPTable(replace(config, arp_timeout=HISTORY_SECONDS))
        self.episodes = BoundedTable(config.max_rule_keys, CONFLICT_SECONDS, HISTORY_SECONDS)

    def observe(self, packet, now, already_reported):
        arp = packet.arp
        previous, requested = self.history.observe(packet, now)
        changed = previous is not None and previous.mac != arp.sender_mac
        unsolicited = arp.operation == 2 and not requested and arp.sender_ip != arp.target_ip
        observed = Observation(unsolicited, changed, previous.observations if previous else 0)
        if not changed or not unsolicited:
            return observed
        if previous.observations < self.config.arp_stable_observations:
            return observed
        key = (scope(packet), arp.sender_ip, previous.mac, arp.sender_mac, arp.target_ip)
        episode = self.episodes.get(key, now)
        if episode is None:
            episode = self.episodes.put(key, Episode(), now)
        episode.reported |= already_reported
        times = episode.times
        while times and now - times[0] >= CONFLICT_SECONDS:
            times.popleft()
        if len(times) >= self.config.max_window_items:
            times.popleft()
        times.append(now)
        observed.conflicts = len(times)
        if not episode.reported and len(times) >= self.config.arp_conflicts:
            episode.reported = True
            self.emit(
                packet,
                "ARP-2",
                "ARP Spoofing",
                arp.sender_mac,
                arp.target_ip,
                {
                    "claimed_ip": arp.sender_ip,
                    "incumbent_mac": previous.mac,
                    "incumbent_observations": previous.observations,
                    "claimant_mac": arp.sender_mac,
                    "unsolicited_conflicts": len(times),
                    "window_seconds": CONFLICT_SECONDS,
                    "history_idle_seconds": HISTORY_SECONDS,
                    "span_seconds": round(now - times[0], 6),
                },
                key,
            )
        return observed
