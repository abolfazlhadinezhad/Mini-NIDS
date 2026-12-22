# University dataset findings

Date: 2026-12-13 (Asia/Tehran). The exact seven university files in ignored
DataSet/ are the required inputs. Original SHA-256 hashes are unchanged.
Full outputs: outputs/course-final-2026-12-13/. Reusable configuration:
config/course-manifest.json. Evidence: reports/evidence/course-*.json.

## Complete capture analysis

| Capture | Original bytes | Packets | Duration (s) | Emitted rule alerts |
|---|---:|---:|---:|---|
| benign1.pcap | 28,536,224 | 109,689 | 1799.632652 | None |
| benign2.pcap | 24,082,200 | 103,417 | 1798.936885 | None |
| ARPspoofing-stu.pcap | 193,214,898 | 192,845 | 960.162203 | ARP-1: 1 |
| DNSspoofing-stu.pcap | 237,174,604 | 593,288 | 4620.152587 | ARP-1: 6, DNS-2: 524, DNS-3: 154, SCAN-UDP: 26 |
| DoS-SYN-stu.pcap | 160,853,020 | 1,545,418 | 716.304921 | SYN-1: 12 |
| portScan-stu.pcap | 61,201,140 | 583,766 | 1499.901786 | SCAN-TCP: 19, SCAN-UDP: 110, SYN-1: 18 |
| DoS-slowloris-stu.pcap | 315,444,276 | 549,214 | 2219.713988 | None |

Total: 3,677,637 packets; every run.json records complete status. Counts are
emitted alert episodes; suppression is separately exported. Every mandatory
detector runs on every capture. Zero alerts on Slowloris does not establish
benign traffic: a dedicated Slowloris detector is optional and unimplemented.

## Input normalization

benign1, benign2, DNSspoofing, DoS-SYN and portScan contain PCAPNG despite
their .pcap extensions. editcap -F nsecpcap creates nanosecond PCAP copies.
ARP declares snaplen 1500 but records reach 49014 captured bytes. Only the
four-byte global snaplen in a copy is changed; record bytes and timestamps
remain unchanged. The strict core still rejects inconsistent originals.
DataSet/ is ignored as a whole and excluded from source packages.

| Original file | SHA-256 |
|---|---|
| benign1.pcap | b1823f9cea4237f8b80c4888b1e930430d78ca96177b6c90e4879693b63bcb4e |
| benign2.pcap | 4cca4fc889e199cbde4752964e9b8516d21d29a2ac10e2c9c0e9d842497ed922 |
| ARPspoofing-stu.pcap | 029bf08d537611abb70f83a957726ca9484777c6524d81d8da23531f7acd4208 |
| DNSspoofing-stu.pcap | 879f6ca0dcf1b27efd403c1e9de4a06d1b3c80fecdec4431555729aac98f6f0d |
| DoS-SYN-stu.pcap | 956601e20a9b0345e78786f60636397cc11264c374bcea7bcb631a4c1d0fdf43 |
| portScan-stu.pcap | be323375e6631e48adc2d4346c7a0d06490be788c7a82cd1094c6b0321b6f44f |
| DoS-slowloris-stu.pcap | 43f2ebd411f4d280d0a63fe7c9347a4dc71655a4cf73332fcec4f1cc10a37f0f |

## Independent comparison

tshark 4.6.10 reads each ORIGINAL file; the manual parser reads its normalized
equivalent. Across 3,677,637 packets and 78,250,701 supported field comparisons,
there are zero mismatches, including capture order, timestamps and lengths.
The 5,457 length-based 802.3/LLC/ISL frames are compared only at the
capture-envelope layer; tshark may expose inner Ethernet fields. TCP flags
use mask 0x01ff for nine supported flags. Reserved bits are not named flags:
Slowloris frame 508414 has raw bits 0x0611 and FIN+ACK 0x11. Unsupported
dissections and reserved bits are not claimed validated.

## Benign false-alert fix

Before correction, benign1 had one SCAN-UDP episode at 1665163793.038861000.
Independent tshark inspection identifies frame 61031 as a DNS response from
UDP/53 to client port 51852 for dh.amcrestsecurity.com. Earlier responses
target changing client ports. The scan rule now excludes decoded DNS responses
from probe fanout. Source port 53 alone is not exempt; generic UDP probes
still alert. Regression tests cover both. Both benign captures now have zero
alerts with unchanged thresholds. These files informed the fix and therefore
are not independent held-out validation or an estimate of population accuracy.

## Attack evidence and unresolved cross-family alerts

Independent ARP inspection shows gateway MAC 3c:18:a0:41:c3:a0 replaced in
claims by dc:a6:32:dc:27:d5 at frames 3200, 3310 and 3382, timestamps
1666098027.066042 through 1666098029.086435. ARP-1 fires on the third conflict.
These visible addresses do not establish physical attribution. The DNS file
has the same ARP conflict pattern plus correlated DNS L2 changes, consistent
with a multistage attack. DNS-1 does not fire; synthetic DNS-1 coverage must
not be represented as real-capture DNS-1 detection. SYN alerts identify high
incomplete-handshake rates toward 192.168.137.187. The scan file has TCP
fanout plus UDP and SYN-rate alerts; DNS has 26 UDP episodes. Remaining
cross-family episodes require independent incident labels and protocol review,
not a verdict based on filenames. The scan file has 135810 truncated packets;
ARP and DNS have 38 and 171 malformed packets. Full stats retain visibility
limits and table capacity losses.

## Scan threshold sensitivity

| Port threshold | SCAN-TCP | SCAN-UDP | SCAN-3 | SYN-1 |
|---:|---:|---:|---:|---:|
| 10 | 19 | 145 | 7 | 18 |
| 20 | 19 | 110 | 0 | 18 |
| 40 | 19 | 82 | 0 | 18 |

This is alert-count sensitivity, not a precision/recall tradeoff without
labels. Default threshold 20 remains unchanged.

## Performance

reports/evidence/course-benchmark.json records the full traced run of
DoS-slowloris-stu.pcap (315444276 bytes; 549214 packets), the largest by bytes.
DoS-SYN has the most packets. CSV/JSONL and tracing overhead are included;
RSS is process lifetime peak. This measures mandatory rules, not Slowloris.

The final run processed 549214 packets in 109.177 s (5030.5 packets/s), including
tracemalloc and output I/O. Peak Python allocations: 7.09 MiB; process RSS:
42.48 MiB. These are measurements on this Windows/Python 3.13.13 environment,
not a claim of live line rate. All state tables remained within their caps.

## Reproduction and remaining evidence

From the repository run python -m tools.course_dataset --out outputs/course-new.
Wireshark editcap must be available; --editcap PATH overrides tool discovery.
Use tools.compare_tshark --reference-pcap ORIGINAL paired with --pcap NORMALIZED
to independently check conversion and fields. README.md gives full commands.
Local validation: 136 tests pass, Ruff lint/format pass, synthetic regression
suite passes, source archive and wheel build successfully with datasets excluded.

Rebuild the measured PDF with the saved local analysis outputs (fresh PDF path):

    python -m tools.report --suite outputs/course-synthetic-validation/suite.json --comparison reports/evidence/tshark-comparison.json --benchmark reports/evidence/benchmark.json --junit outputs/course-pytest-final.xml --timeseries outputs/course-synthetic-validation/syn/timeseries.csv --course-summary outputs/course-final-2026-12-13/summary.json --course-comparison reports/evidence/course-tshark-comparison.json --course-benchmark reports/evidence/course-benchmark.json --date 2026-12-13 --out outputs/course-report-new.pdf

The nine-page report's text bounds were checked and its new course appendix
and real SYN traffic plot were rendered and visually inspected.

The original course summary has null accuracy fields because no independent
labels were supplied at that time. A subsequent [packet review and accuracy
evaluation](COURSE_ACCURACY.md) records 27 independently reviewed incidents,
alert precision, incident recall, onset delays, and remaining uncertain alerts.
Held-out tuning and exhaustive labels remain outstanding. Live capture and a
dedicated Slowloris detector remain optional extensions.
