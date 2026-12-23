import pytest

from tools.packet_review import inspect_http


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
