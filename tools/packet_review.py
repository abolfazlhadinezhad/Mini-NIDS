"""Independent, offline packet checks for the course alert review."""

import re
import subprocess
from collections import defaultdict
from decimal import Decimal
from ipaddress import IPv4Address


def fields(exe, capture, expression, names):
    command = [
        str(exe),
        "-n",
        "-r",
        str(capture),
        "-Y",
        expression,
        "-T",
        "fields",
        "-o",
        "tcp.relative_sequence_numbers:TRUE",
    ]
    for name in names.split():
        command.extend(["-e", name])
    with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            yield line.decode("ascii").rstrip("\r\n").split("\t")
        if proc.wait():
            raise ValueError(f"TShark could not read {capture}")


def http_frames(exe, capture, alerts):
    pairs = {(IPv4Address(a["src"]), IPv4Address(a["dst"])) for a in alerts}
    expr = " || ".join(f"(ip.addr=={src} && ip.addr=={dst})" for src, dst in sorted(pairs))
    return fields(
        exe,
        capture,
        f"({expr}) && tcp.port==80",
        "frame.number frame.time_epoch ip.src ip.dst tcp.srcport tcp.dstport "
        "tcp.stream tcp.seq tcp.ack tcp.flags tcp.len tcp.payload",
    )


def inspect_http(frames, alerts):
    """Check contiguous client bytes, later peer ACKs and the final HTTP response."""
    streams = defaultdict(list)
    for frame in frames:
        streams[frame[6]].append(frame)
    targets = {(a["src"], a["dst"], Decimal(a["timestamp"])) for a in alerts}
    matches = {}
    intervals = defaultdict(list)
    for stream, packets in streams.items():
        client = packets[0][2]
        server = packets[0][3]
        if packets[0][5] != "80" or int(packets[0][9], 16) != 2:
            continue
        data = bytearray()
        chunks = []
        acks = {}
        bad_request = None
        closed = None
        for row in packets:
            number, time, src, dst, _, _, _, seq, ack, flags, size, raw = row
            flags = int(flags, 16)
            payload = bytes.fromhex(raw)
            if closed is None and flags & 5:
                closed = Decimal(time)
            if src == server:
                if flags & 16 and not flags & 4:
                    acks.setdefault(int(ack), int(number))
                if re.match(rb"HTTP/1\.[01] 400 ", payload):
                    bad_request = int(number)
                elif payload:
                    break
                continue
            if not payload or closed is not None:
                continue
            offset = int(seq) - 1
            if len(payload) != int(size) or not 0 <= offset <= len(data):
                break
            overlap = min(len(data) - offset, len(payload))
            if data[offset : offset + overlap] != payload[:overlap]:
                break
            if overlap == len(payload):
                continue
            part = payload[overlap:]
            data.extend(part)
            if b"\r\n\r\n" in data:
                chunks.clear()
                break
            chunks.append((int(number), Decimal(time), part, len(data) + 1))
        if not (bad_request and closed and len(chunks) >= 3):
            continue
        if not re.match(rb"[A-Z]+ \S+ HTTP/1\.[01]\r\n", chunks[0][2]):
            continue
        first = chunks[0][1]
        extension = chunks[1][2]
        if not re.fullmatch(rb"[\w-]+: [^\r\n]+\r\n", extension):
            continue
        for index, (frame, ts, part, end) in enumerate(chunks[1:], 1):
            if part != extension:
                break
            if index < 2 or ts - first < 60 or not frame < acks.get(end, 0) < bad_request:
                continue
            if index == 2:
                intervals[client, server].append((ts, closed))
            key = (client, server, ts)
            if key in targets:
                if key in matches:
                    raise ValueError("Ambiguous HTTP trigger")
                matches[key] = dict(
                    frame=frame,
                    stream=int(stream),
                    age_seconds=round(float(ts - first), 3),
                    extensions=index,
                    ack_frame=acks[end],
                    response_frame=bad_request,
                )
    results = []
    for alert in alerts:
        key = (alert["src"], alert["dst"], Decimal(alert["timestamp"]))
        details = matches.get(key)
        concurrent = sum(start <= key[2] < end for start, end in intervals[key[:2]])
        if not details or concurrent < 8:
            raise ValueError(f"HTTP evidence requires manual review for {key}")
        results.append({**alert, **details, "parallel_streams": concurrent, "verdict": "supported"})
    return results
