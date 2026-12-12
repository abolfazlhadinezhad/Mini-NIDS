# Implementation status

Updated: 2026-12-13. Mandatory offline implementation delivered. All seven
university captures are now supplied in DataSet/ and used by the course runner;
independent incident labels and held-out accuracy evaluation remain pending.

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
- Academic dataset metrics: **not measured**, no claim of validated accuracy.

## Deliverables

README/configuration; requirements/architecture/plan/Git workflow; rule catalog,
dataset workflow, limitations; report source and generated six-page PDF; tests,
CI, benchmark and reference tools. Ignored outputs/ retains full synthetic
per-capture exports. Small reports/evidence/ summaries are intentional project
assets without payloads, secrets or course datasets.

## Outstanding academic work

E01/E03: independently label exact course incident intervals/participants for
precision, recall and onset delay. E04: calibrate/freeze thresholds on development
data before held-out validation and inspect remaining cross-family alerts.
Cross-file counts, scan threshold sensitivity, benign baselines, independent
field comparison and E05 largest-file benchmark are now recorded in
reports/COURSE_DATASET.md. R01: analyst screenshots remain pending.
Synthetic metrics do not fulfill these external evidence requirements.

Optional X01 live monitoring and X02 Slowloris are deferred. REQUIREMENTS.md maps
each requirement to its implementation, tests, validation status and evidence.
