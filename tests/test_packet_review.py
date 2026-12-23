import pytest

from tools.packet_review import inspect_http, inspect_udp


def test_udp_review_requires_matched_reverse_tuple_and_repeated_sizes():
    alert = {"src": "a", "dst": "b", "timestamp": "20"}
    sent = [[str(i), str(i + 1), "a", "b", "55", str(i), "90", "", ""] for i in range(20)]
    for row in sent:
        row[1] = "19"
    sent[-1][1] = "20"
    replies = [[str(100 + i), "21", "b", "a", str(i), "55", "96", "", ""] for i in range(15)]
    result = inspect_udp(sent + replies, [alert])[0]
    assert result["verdict"] == "likely_false" and result["reply_ports"] == 15
    replies[0][5] = "56"
    replies[1][1] = "21.01"
    replies[2][6] = "97"
    refused = ["120", "21", "b,a", "a,b", "55", "16", "90", "3", "3"]
    result = inspect_udp(sent + replies + [refused], [alert])[0]
    assert result["verdict"] == "uncertain" and result["refused_ports"] == 1
    assert result["reply_ports"] == 13 and result["same_size_pairs"] == 12
    assert inspect_udp(sent, [alert])[0]["verdict"] == "uncertain"
    with pytest.raises(ValueError):
        inspect_udp(sent[:-1], [alert])


def test_http_reviewer_requires_independent_evidence():
    alert = {"src": "client", "dst": "server", "timestamp": "100"}
    with pytest.raises(ValueError, match="manual review"):
        inspect_http([], [alert])
    # A completed request followed by an error is insufficient.
    rows = [
        ["1", "1", "client", "server", "123", "80", "1", "0", "0", "2", "0", ""],
        [
            "2",
            "2",
            "client",
            "server",
            "123",
            "80",
            "1",
            "1",
            "1",
            "16",
            "18",
            b"GET / HTTP/1.1\r\n\r\n".hex(),
        ],
        [
            "3",
            "100",
            "server",
            "client",
            "80",
            "123",
            "1",
            "1",
            "19",
            "17",
            "13",
            b"HTTP/1.1 400 ".hex(),
        ],
    ]
    with pytest.raises(ValueError, match="manual review"):
        inspect_http(rows, [alert])
