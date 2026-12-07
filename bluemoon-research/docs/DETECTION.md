# Detection and mitigation plan (Task 4)

## 1. Telemetry to collect

| Source | Events | Why |
|---|---|---|
| Sysmon | EID 1 process create, 11 file create, 13 registry set, 22 DNS query | Process tree, TEMP drops, Secure Preferences / CLSID tampering, C2 lookups |
| Windows Security | 4688 (with command line), 4698 scheduled task created | Fallback when Sysmon is missing |
| EDR | Handle opens to chrome.exe from its renderers; token privilege changes | Stage 3 and 4 behaviour, which only the EDR sees |
| Browser | Chrome Enterprise reporting: version, extensions, crash counts; `chrome://crashes` | Patch state, the fake-Gemini extension, failed attempts |
| Network | DNS/proxy logs, ET SIDs 2071919 to 2071924 (loader/C2) and 2071996+ (GemStone C2) | Delivery and C2 |
| Inventory | Chrome/Edge versions, OS build + UBR, KB list | Exposure |

## 2. Detection logic

Rules live in `tools/hunt.py` (offline, tested) and `detection/*.yml` (Sigma, for a SIEM).

| ID | Logic | Severity | False positives and handling |
|---|---|---|---|
| BM-01 | Parent `chrome.exe`/`msedge.exe` starts `cmd`, `powershell`, `curl`, `mshta`, `wscript`, `rundll32`, `msiexec`, `certutil` | High | Chrome starts native-messaging hosts with `cmd.exe /d /c host.exe chrome-extension://…`, so we exclude command lines containing `chrome-extension://`. Files opened from the downloads bar and dev tooling also fire it. Baseline per fleet |
| BM-02 | `curl.exe` writes an `.exe` into `%TEMP%` | High | Installers and admin scripts. Pair it with a browser-spawned shell as the parent |
| BM-03 | `schtasks` with a published task name (`Windows Scheduled System`, `EdgeCore_AutoUpdate`, `GeForceService`, `Avpcheckup`) | High | Real NVIDIA and Edge tasks use different names, so compare whole names, never prefixes |
| BM-04 | Non-browser process writes `…\User Data\*\Secure Preferences` | Medium | Enterprise management tools and backup/sync software. Allowlist signed admin tools |
| BM-05 | DNS lookup to published infrastructure | High | Few false positives, but IOCs go stale fast. Use it for hunting and retro-search, with the behaviour rules as the main control |
| BM-CHAIN | BM-01 then BM-02 on the same host within 10 min | Critical | Very rare. This is the published end-to-end process tree |
| EDR-only ideas | Renderer (`--type=renderer`) opens a handle to the browser process; renderer token with SeDebugPrivilege enabled | Critical | Should never happen in normal use. Needs EDR or ETW-TI handle and token visibility |

The actors swapped payloads but kept the browser-to-shell step, so the behaviour rules (BM-01, 02, 04 and CHAIN) will keep working after the IOCs in BM-05 go stale.

## 3. Patch validation and regression tests

1. Inventory: run `tools/exposure_check.py`, or the same check through the EDR/MDM, on every host. A host passes with Chrome ≥ 153.0.8010.36 and a Windows UBR at or above the fixed build in REPORT §2.3.
2. Chrome relaunch: Chrome that updated but never relaunched still runs the old binary. Check the version of the running `chrome.exe`, not only the registry, and enforce `RelaunchNotification`.
3. Other Chromium builds: Edge, Brave, Electron apps and WebView2 ship their own V8. Check each vendor's fix version separately.
4. V8 regression: in CI or a lab, run the upstream `regress-crbug-542403045.js` against the d8 that matches the shipped Chrome (see REPRODUCTION.md). It only checks an invariant and builds no exploit.
5. Windows: confirm the KB with `Get-HotFix` and also check the UBR. A later cumulative update that supersedes the KB also counts.
6. Detection regression: keep `fixtures/` and `tests/` in CI so a rule edit can't quietly break BM-CHAIN or bring back the native-messaging false positive.

## 4. Containment and incident response priorities

1. Patch first: Chrome to 153.0.8010.36 or later, plus the Windows September 2026 cumulative update. Isolate unsupported Win10 and Win11 21H2 hosts or take them off the network.
2. Scope: retro-hunt from 28 Aug 2026 with BM-CHAIN, BM-03, BM-05 and the published hashes. Search mail for the lure themes (internships, AAS-in-Asia, RFQs, vaccination, Indonesian conferences).
3. Contain hosts with hits: isolate them and take memory and disk images before cleanup, since the `pp` stage runs in memory.
4. Remove persistence: scheduled tasks, the `HKCU\…\CLSID\{5D4CFCB7-…}\InprocServer32` COM hijack, sideloaded DLL pairs in TEMP and AppData, and any unknown extension such as the fake "Gemini". Reset Chrome profiles whose Secure Preferences file was tampered with.
5. Credentials: GemStone and LONGTALE steal cookies and keystrokes. Revoke sessions and tokens and reset passwords for users of affected hosts, and assume their browser cookies are stolen.
6. Block the published domains and IPs at DNS/proxy, and turn on the extension allowlist policy.
7. Lessons: measure how long each host ran vulnerable Chrome after 3 Sep and 8 Sep.

## 5. Verifying remediation without running an exploit

- Version evidence is the main proof: per-host Chrome binary version, OS build and UBR, and KB list, checked against vendor advisories with `tools/exposure_check.py`.
- Code evidence: the shipped Chrome's V8 revision contains commit `e0562d87`, and the upstream regression test passes in a matching d8.
- Binary diff (optional): compare `ntoskrnl.exe` before and after the KB in a lab VM. A change in the `RtlpCreateServerAcl` / ALPC code supports that the fix is present. It says nothing about whether a host is exploitable.
- Detection evidence: replay the synthetic fixture into the SIEM and confirm BM-CHAIN fires end to end. This tests the logging and alerting pipeline only.
- Control evidence: GPO or Intune reports for the JIT and extension policies and for Chrome auto-update.
