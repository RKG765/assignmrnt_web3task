# BlueMoon Chrome-to-Windows exploit chain: defensive research

Take-home assignment: Senior Security Researcher / Browser Exploitation Engineer.

## Scope and safety boundaries

This repo analyses a publicly reported chain: CVE-2026-85046 (V8 type confusion), CVE-2026-87491 (V8 sandbox escape) and CVE-2026-85880 (Windows ALPC elevation of privilege).

It covers vendor advisories, the public V8 fix, version-based exposure checks, synthetic telemetry, detection rules, and the upstream regression test, which checks an invariant and builds no exploit.

It contains no exploit code, sandbox escape, kernel privilege escalation, payloads or persistence, and nothing here targets real systems. The fixtures are synthetic (`labuser`, `example.invalid`) and hold no real user data.

## Layout

| Path | Content |
|---|---|
| [docs/REPORT.md](docs/REPORT.md) | Tasks 1 and 3: CVEs, root causes, annotated chain diagram, boundaries, confidence labels |
| [docs/REPRODUCTION.md](docs/REPRODUCTION.md) | Task 2: environment, steps, artifacts, what the evidence proves and doesn't |
| [docs/DETECTION.md](docs/DETECTION.md) | Task 4: telemetry, detections with false-positive notes, patch validation, IR |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Limitations and unverified hypotheses |
| `tools/exposure_check.py` | Read-only version check for the three CVEs |
| `tools/hunt.py` | Offline Sysmon NDJSON hunt and chain correlation |
| `tools/v8_regression.py` | Runs V8's stage 1 regression test on official d8 builds before and after the fix |
| `detection/bluemoon-browser-chain.yml` | Sigma rules |
| `fixtures/sysmon-synthetic.ndjson` | Synthetic events: one malicious host, one with benign lookalikes |
| `tests/test_tools.py` | Unit tests |
| `evidence/` | Saved vendor data (MSRC, V8 commit), test and tool output |

## Setup and run

Needs Python 3.8+ only (stdlib). Works on any OS; the local host read in `exposure_check.py` is Windows-only.

```
python -m unittest discover -s tests -v
python tools/hunt.py fixtures/sysmon-synthetic.ndjson
python tools/exposure_check.py                                   # this Windows host
python tools/exposure_check.py --chrome 152.0.7977.70 --windows 10.0.19045.7000
```

The stage 1 regression run needs Windows x64. It downloads about 35 MB of official d8 builds (110 MB more with `--flavor dbg`) into the folder you give it. Use a folder outside the repo, ideally inside a VM:

```
python tools/v8_regression.py --lab ../lab > evidence/d8-regression-rel.json
python tools/v8_regression.py --lab ../lab --flavor dbg > evidence/d8-regression-dbg.json
```

To hunt real data, export Sysmon events (EID 1, 11, 22) as one JSON object per line with the fields `EventID`, `UtcTime`, `Computer`, `Image`, `ParentImage`, `CommandLine`, `TargetFilename` and `QueryName`. Remove usernames and internal URLs before sharing.

## Evidence labels

Every claim in the report carries one label: [S] source-verified, [R] reproduced here, [I] inference, [U] unknown.
