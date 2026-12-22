# Slowloris course results

HTTP-1 ran in the shared offline and live engine. It follows the first plaintext
HTTP/1.x request on established TCP connections, checks the request line and
header terminator, and groups long-lived incomplete headers by VLAN, source,
destination and service port. Each qualifying connection contributed new
header bytes across multiple observed TCP segments. Retransmitted bytes do not
count as progress. Candidate storage has explicit time and memory limits.

The seven original captures were hash-verified and rerun with the same default
settings for the pre-existing rules. Their per-rule alert counts were unchanged.

| Capture group | Packets | HTTP-1 alerts |
| --- | ---: | ---: |
| DoS-slowloris-stu.pcap | 549,214 | 34 |
| Two benign captures | 213,106 | 0 |
| Four mandatory attack captures | 2,915,317 | 0 |

The most concurrent incomplete headers recorded in any emitted alert was 275.
An alert aggregates evidence for a source and service. Multiple alerts can refer
to the same activity. Independent incident intervals and adjudication are needed
for precision and recall. These course captures informed development.

Coverage requires observing the initial handshake and contiguous request header
bytes. HTTP inside TLS, subsequent requests on persistent connections, missing
or out-of-order bytes, and connections split across live sessions can be missed.
HTTP header framing follows [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.1).

## Reproduce the summary

Run the course pipeline from the repository root with the original captures in
`DataSet/` and an `editcap` path as needed. Use a fresh output directory.

```powershell
python -m tools.course_dataset --out outputs/course-slowloris-replay
python -m tools.course_slowloris --inventory outputs/course-slowloris-replay/inventory.json --analysis outputs/course-slowloris-replay/analysis --out outputs/course-slowloris-replay/http-results.json
```

[Published summary](evidence/course-slowloris.json)
