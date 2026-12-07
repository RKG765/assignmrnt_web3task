# Safe reproduction and debugging notes (Task 2)

Nothing here runs exploit code, triggers memory corruption in a browser, or touches the Windows kernel.

## Environment

| Item | Value |
|---|---|
| Host | Windows 11 Home, build 10.0.26200.9974 (analysis workstation, not a target) |
| Chrome on host | 158.0.8127.107 |
| Python | 3.10 (stdlib only, no packages) |
| Tools | git, GitHub CLI `gh`, curl |
| Network | Read-only HTTPS to github.com, api.msrc.microsoft.com, chromereleases.googleblog.com |

## What we did, and the artifacts

| # | Step | Command | Artifact | Proves |
|---|---|---|---|---|
| 1 | Pulled the V8 fix commit and diff | `gh api repos/v8/v8/commits/e0562d87ad9c17042b581582c99237d798572e67` | `evidence/v8-commit-e0562d87.json`, `.diff` | The fix exists, its date (7 Aug 2026), its three files, and the root cause in its authors' words |
| 2 | Patch comparison | Read the diff; see REPORT §2.1 | Same | Before the fix, sort was inlined on the union elements kind. After it, only when all receiver kinds agree |
| 3 | Pulled MSRC data for CVE-2026-85880 | MSRC Security Update Guide API (`api.msrc.microsoft.com/sug/v2.0`) | `evidence/msrc-cve-2026-85880*.json` | Bug class, CVSS, exploited flag, and the KB and fixed build for each OS |
| 4 | Read the Chrome Releases posts | curl + text extraction | Cited in REPORT | Fixed Chrome versions and the in-the-wild notes |
| 5 | Version-based exposure check on this host | `python tools/exposure_check.py` | `evidence/local-exposure-check.json` | This host has both Chrome fixes, and its Windows build is not in MSRC's list |
| 6 | Detection logic on synthetic Sysmon data | `python tools/hunt.py fixtures/sysmon-synthetic.ndjson` | `evidence/hunt-findings-synthetic.json` | The rules fire on the published process tree and stay quiet on known-benign lookalikes |
| 7 | Unit tests | `python -m unittest discover -s tests -v` | `evidence/unittest-output.txt` (5 tests, OK) | Version boundaries (off-by-one, numeric compare), the rule and chain logic, and the d8 result classifier |
| 8 | Stage 1 regression test on d8 before and after the fix | `python tools/v8_regression.py --lab ../lab` | `evidence/d8-regression-rel.json`, `evidence/d8-regression-dbg.json` | The bug triggers in V8 15.3.47 and not in 15.3.48, and only when the optimizing JIT runs |

## Stage 1 regression test in d8 (run on 8 Dec 2026)

The upstream commit ships `test/mjsunit/regress/regress-crbug-542403045.js`. The test trains `sort` with mixed feedback, has `comparefn` call `a.fill(0)`, then checks one invariant at line 34:

> A Smi-elements array must never hold a HeapObject.

It never builds a read/write primitive, which makes it a safe artifact for Stage 1.

### Picking the builds

V8 tags each canary build. The GitHub compare API shows that tag 15.3.47 does not contain commit `e0562d87` and tag 15.3.48 does, so 15.3.47 is the last build without the fix and 15.3.48 the first with it. Google publishes official prebuilt d8 for each tag at `storage.googleapis.com/chromium-v8/official/canary/v8-win64-{rel,dbg}-<version>.zip`. We used both the release and the debug builds.

| File | SHA-256 |
|---|---|
| v8-rel-15.3.47.zip | c7ec7064b25dfe86f93c40c3aa708bb52a8864edebc1c9722722523845208d15 |
| v8-rel-15.3.48.zip | 58b8bf93e8624bfc596bbad6dec99b1a7e3e97834465a41fcd52c299a33d0d41 |
| v8-dbg-15.3.47.zip | 3e721172254e8b07b114b413cbafcd9f5955482864faacf0a62105987127149c |
| v8-dbg-15.3.48.zip | 6a571d3a2dfeb64053ef5d9ec50d9cc7863571fad39c1b0abc91ccd4bfae57ad |
| regress-crbug-542403045.js (at e0562d87) | 0e518b948a62541b34554f74df54b2bedc46d15f269eb982b8fbf21c69ab4609 |
| mjsunit.js (at e0562d87) | ca814db437324f483bae98a82e5b4bef2f9ac11c05267dd4c4bc611f35dd52e5 |

### Results

Command per build: `d8 --allow-natives-syntax <mode flags> tests/mjsunit.js tests/regress-crbug-542403045.js`

| V8 build | JIT on (`--maglev`) | JIT off (`--no-maglev --no-turbofan`) |
|---|---|---|
| 15.3.47 release | Invariant broken at line 34, exit 1 | Invariant held |
| 15.3.47 debug | Invariant broken at line 34, exit 1 | Invariant held |
| 15.3.48 release | All checks pass, exit 0 | Invariant held |
| 15.3.48 debug | All checks pass, exit 0 | Invariant held |

The failing output on 15.3.47 is `Failure: expected <false> found <true>` at `regress-crbug-542403045.js 34:1`. The 15.3.47 result repeated in 5 of 5 manual runs, and 15.3.48 passed 5 of 5.

With the JIT off, the full test fails later at line 84, where `assertOptimized` needs the JIT. Line 34 runs first and passes, so the invariant held. A trimmed copy of the test ending at line 34 confirms this: it prints "invariant held" on 15.3.47 with `--no-maglev --no-turbofan` and with `--jitless`, and breaks with `--maglev`.

The debug builds broke the invariant the same way and did not hit a `DCHECK` first.

### Lab note

d8 ran on the analysis workstation, not a disposable VM. d8 is V8's bare shell with no browser, network stack or user data, and the only input was Google's test file. A VM is still the better choice for anyone repeating this. The downloads live in `../lab`, outside the repo, and are not committed.

## What the evidence proves, and what it doesn't

It proves:
- The three CVEs, their fixed versions and their KBs, from saved vendor data.
- The Stage 1 root cause at code level, from the fix itself.
- That the Stage 1 bug fires in V8 15.3.47 and is gone in 15.3.48, and that it needs the optimizing JIT.
- That our detection logic matches the published post-exploitation process tree and ignores the benign cases we modelled.
- That this workstation is not exposed, going by version.

It does not prove:
- That the broken invariant is exploitable. The test shows the type confusion happens; it builds no read/write primitive.
- Which Chrome stable builds carried V8 15.3.47 or earlier. The Chrome fix version (152.0.7977.82) comes from Google's release notes.
- Anything about Stage 2 or Stage 3 internals beyond what vendors published. We have no Wasm or ALPC artifact, and building one would be exploit work, which is out of scope.
- That the rules catch real attacks or have an acceptable false-positive rate. Synthetic data only shows that the logic works as written.
- That a host is safe. Version checks miss backported or bundled Chromium builds (Electron apps, embedded WebView2).
