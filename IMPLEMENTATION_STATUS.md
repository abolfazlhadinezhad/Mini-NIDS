# Implementation status

Updated: 2026-12-22. Mandatory offline implementation delivered. All seven
university captures are now supplied in DataSet/ and used by the course runner;
an incident evaluation using partial independent packet review is available. Exhaustive
labels and held-out validation remain pending.

- Repository inspected: clean `main`, baseline 0fe5f48; correct origin and identity.
- All 22 specification pages read and visually inspected, including tables,
  evaluation, report questions, grading and final submission requirements.
- Existing virtual environment preserved; Python 3.13 and test tools available.
- Mandatory parsers, bounded state, four attack families, CLI, outputs and
  evaluation merged into main at 1d80b4c; origin/main SHA verified equal.
- Local regression tests and Ruff checks pass; current counts and course
  evidence are recorded in reports/COURSE_DATASET.md.
- GitHub Actions run 45802235847 at main merge 1d80b4c passed all five jobs:
  Windows/Linux Python 3.11/3.13 tests/builds and independent Linux tshark.
- Local tshark 4.6.10: 1,270 packets / 27,652 fields; zero mismatches.
- Five synthetic scenarios: benign has no alerts; four attacks detected;
  threshold sensitivity and detector/capture matrix generated.
- Streaming stress run: 100,000 generated packets; all table caps respected.
- Four mandatory student captures, two benign captures and optional Slowloris:
  supplied, hashed and fully analyzed with originals preserved.
- PCAPNG is detected by file magic and normalized with editcap; understated
  ARP snaplen is corrected in a copy without altering any record bytes.
- Independent inspection of benign1 frame 61031 found DNS response fanout
  counted as UDP probes; the rule now excludes decoded DNS responses. Both
  benign captures produce zero alerts after the correction.
- tshark is available as a workspace-local ignored portable tool; no capture
  driver was installed and no attack/replay packets were transmitted.
- Academic dataset review after the DNS-2 and DNS-3 changes: 27 reviewed
  incidents, 23 detected (85.2% recall), with 279 true, 127 false and 26
  unreviewed alerts. See reports/COURSE_DNS_COMPARISON.md for the paired rerun.

## Deliverables

README/configuration; requirements/architecture/plan/Git workflow; rule catalog,
dataset workflow, limitations; report source and generated engineering PDF; tests,
CI, benchmark and reference tools. Ignored outputs/ retains full synthetic
per-capture exports. Small reports/evidence/ summaries are intentional project
assets without payloads, secrets or course datasets.

## Outstanding academic work

E01/E03: 27 packet-reviewed incident references and partial alert adjudication
are recorded in reports/COURSE_ACCURACY.md. E04: the 10/20/40 threshold experiment
is measured; calibrate thresholds before held-out validation and adjudicate the
remaining alerts.
Cross-file counts, scan threshold sensitivity, benign baselines, independent
field comparison and E05 largest-file benchmark are now recorded in
reports/COURSE_DATASET.md. R01: analyst screenshots remain pending.
Synthetic metrics do not fulfill these external evidence requirements.

Optional X01 live monitoring has a local dashboard and a shared streaming parser.
The stream, alert feed, stop control and export passed fixture-based integration
checks. A subsequent Windows Wi-Fi session with Npcap processed 638 packets and
reported zero drops. Optional X02 detected Slowloris on the university capture.
REQUIREMENTS.md maps each
requirement to its implementation, tests, validation status and evidence.
