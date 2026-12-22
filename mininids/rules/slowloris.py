"""Passive detection of sustained, concurrent incomplete HTTP/1.x headers."""

import re
from dataclasses import dataclass, field

from ..bounded import BoundedTable
from ..protocols import ACK, FIN, RST, SYN

_REQUEST_LINE = re.compile(rb"[A-Z]{3,16} [\x21-\x7e]+ HTTP/1\.[01]\r\n")
MIN_HEADER_AGE = 20
MIN_CONCURRENT_HEADERS = 8
MAX_HEADER_BYTES = 8192
HEADER_IDLE_SECONDS = 210
HEADER_LIFETIME_SECONDS = 900


@dataclass(slots=True)
class RequestHeader:
    key: tuple
    group: tuple
    start_sequence: int
    started_ns: int
    data: bytearray = field(default_factory=bytearray)
    request_line_seen: bool = False
    extensions: int = 0
    age: float = 0


class SlowlorisRule:
    def __init__(self, config, emit):
        self.emit = emit
        self.qualified: dict[tuple, set[tuple]] = {}
        self.requests = BoundedTable(
            min(config.max_flows, 4096),
            HEADER_IDLE_SECONDS,
            HEADER_LIFETIME_SECONDS,
            self._remove_request,
        )

    def _remove_request(self, request, _reason):
        group = self.qualified.get(request.group)
        if group is not None:
            group.discard(request.key)
            if not group:
                del self.qualified[request.group]

    def process(self, packet, now, event):
        tcp = packet.tcp
        if tcp is None or event is None:
            return
        if not tcp.payload_length and not tcp.flags & (FIN | RST | SYN):
            return
        flow = event.flow
        src, dst = packet.ip.src, packet.ip.dst
        key = (flow.vlan, src, dst, tcp.src_port, tcp.dst_port)
        reverse = (flow.vlan, dst, src, tcp.dst_port, tcp.src_port)
        if tcp.flags & (FIN | RST):
            self.requests.remove(key, "connection_closed")
            self.requests.remove(reverse, "connection_closed")
            return
        if tcp.flags & SYN:
            if not tcp.flags & ACK:
                self.requests.remove(key, "new_connection")
                self.requests.remove(reverse, "new_connection")
            return
        if not tcp.flags & ACK:
            return
        self.requests.remove(reverse, "server_data")
        payload = tcp.captured_payload
        request = self.requests.get(key, now, touch=False)
        if request is None:
            if (
                flow.state != "ESTABLISHED"
                or flow.fin_directions
                or event.direction != flow.initiator
                or flow.http_request_started
            ):
                return
            flow.http_request_started = True
            start_sequence = (flow.syn_seq + 1) & 0xFFFFFFFF
            if tcp.sequence != start_sequence or not payload or not 65 <= payload[0] <= 90:
                return
            group = (flow.vlan, src, dst, tcp.dst_port)
            request = RequestHeader(key, group, start_sequence, packet.record.timestamp_ns)

        offset = (tcp.sequence - request.start_sequence) & 0xFFFFFFFF
        size = len(request.data)
        if len(payload) != tcp.payload_length or offset > size:
            self.requests.remove(key, "incomplete_capture")
            return
        overlap = min(size - offset, len(payload))
        if request.data[offset : offset + overlap] != payload[:overlap]:
            self.requests.remove(key, "conflicting_overlap")
            return
        if overlap == len(payload):
            return

        request.data.extend(payload[overlap : overlap + MAX_HEADER_BYTES - size])
        if b"\r\n\r\n" in request.data or len(request.data) >= MAX_HEADER_BYTES:
            self.requests.remove(key, "header_finished")
            return
        if not request.request_line_seen:
            line_end = request.data.find(b"\r\n")
            if line_end >= 0:
                request.request_line_seen = bool(
                    _REQUEST_LINE.fullmatch(request.data, 0, line_end + 2)
                )
                if not request.request_line_seen:
                    self.requests.remove(key, "non_http")
                    return

        self.requests.put(key, request, now)
        if size:
            request.extensions += 1
        request.age = (packet.record.timestamp_ns - request.started_ns) / 1e9
        if request.request_line_seen and request.extensions >= 2 and request.age >= MIN_HEADER_AGE:
            self._check_group(packet, request)
        return request.request_line_seen

    def _check_group(self, packet, request):
        group = self.qualified.setdefault(request.group, set())
        group.add(request.key)
        if len(group) < MIN_CONCURRENT_HEADERS:
            return
        _, src, dst, port = request.group
        self.emit(
            packet,
            "HTTP-1",
            "Slowloris",
            src,
            dst,
            {
                "destination_port": port,
                "concurrent_incomplete_headers": len(group),
                "header_age_seconds": round(request.age, 3),
                "header_extensions": request.extensions,
                "minimum_header_age_seconds": MIN_HEADER_AGE,
                "minimum_concurrent_headers": MIN_CONCURRENT_HEADERS,
            },
            request.group,
        )
