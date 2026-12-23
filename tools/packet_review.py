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


def udp_frames(exe, capture, alerts):
    times = [Decimal(a["timestamp"]) for a in alerts]
    hosts = " || ".join(f"ip.addr=={ip}" for ip in sorted({IPv4Address(a["src"]) for a in alerts}))
    expression = (
        f"({hosts}) && udp && frame.time_epoch >= {min(times) - 10} "
        f"&& frame.time_epoch <= {max(times) + 2}"
    )
    return fields(
        exe,
        capture,
        expression,
        "frame.number frame.time_epoch ip.src ip.dst udp.srcport udp.dstport "
        "udp.length icmp.type icmp.code",
    )


def udp_window(packets, timestamp):
    """Match reverse UDP tuples and quoted ICMP refusals within 2 s of a send."""
    requests = {}
    ports, replies, refused = set(), set(), set()
    sizes = defaultdict(set)
    triggers = []
    for frame, ts, kind, local, remote, length in packets:
        if not timestamp - 10 < ts <= timestamp + 2:
            continue
        key = (local, remote)
        if kind == "sent":
            if ts == timestamp:
                triggers.append(frame)
            if ts <= timestamp:
                ports.add(remote)
                requests[key] = (ts, length)
            else:
                requests.pop(key, None)
        elif key in requests and 0 <= ts - requests[key][0] <= 2:
            if kind == "reply":
                replies.add(remote)
                sizes[requests[key][1], length].add(remote)
            elif kind == "refused" and length == requests[key][1]:
                refused.add(remote)
    if len(triggers) != 1 or len(ports) < 20:
        raise ValueError(f"Missing or ambiguous UDP evidence at {timestamp}")
    common = max(map(len, sizes.values()), default=0)
    if common >= 0.75 * len(ports) and not refused:
        verdict = "likely_false"
    elif not replies:
        verdict = "scan_like"
    else:
        verdict = "uncertain"
    return dict(
        frame=triggers[0],
        ports=len(ports),
        reply_ports=len(replies),
        same_size_pairs=common,
        refused_ports=len(refused),
        verdict=verdict,
    )


def inspect_udp(frames, alerts):
    pairs = {(a["src"], a["dst"]): [] for a in alerts}
    for number, time, src, dst, sport, dport, length, kind, code in frames:
        if not kind and (src, dst) in pairs:
            pair, direction = (src, dst), "sent"
        elif not kind and (dst, src) in pairs:
            pair, direction = (dst, src), "reply"
            sport, dport = dport, sport
        elif (kind, code) == ("3", "3"):
            # TShark lists outer addresses followed by the embedded UDP datagram.
            remote, _, local = src.partition(",")
            if dst != f"{local},{remote}" or (local, remote) not in pairs:
                continue
            pair, direction = (local, remote), "refused"
        else:
            continue
        pairs[pair].append((int(number), Decimal(time), direction, sport, dport, int(length)))
    results = []
    for alert in alerts:
        packets = pairs[alert["src"], alert["dst"]]
        window = udp_window(packets, Decimal(alert["timestamp"]))
        context_ports = len({p[4] for p in packets if p[2] == "sent"})
        context_refusals = sum(p[2] == "refused" for p in packets)
        if window["verdict"] == "scan_like" and (
            context_ports < 1000 or not context_refusals or any(p[2] == "reply" for p in packets)
        ):
            window["verdict"] = "uncertain"
        results.append(
            {
                **alert,
                **window,
                "context_ports": context_ports,
                "context_refusals": context_refusals,
            }
        )
    return results
