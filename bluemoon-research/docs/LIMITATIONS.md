# Limitations and unverified hypotheses

## Limitations

- No exploit code was written, run or analysed in binary form. All stage internals come from vendor and researcher write-ups.
- Stage 1 was reproduced only as far as the regression invariant, on official d8 builds and on the analysis workstation instead of a disposable VM (see REPRODUCTION.md). We did not test it inside Chrome.
- Stages 2 and 3 have no safe public artifact (no published regression test or patch diff we could read). Root causes beyond "Wasm metadata corruption" and "ALPC heap overflow in RtlpCreateServerAcl" are unknown to us.
- Proofpoint's IOC tables were read through a summary. Check exact IOC values against the original page before blocking.
- The BleepingComputer article named in the brief could not be found.
- Detection rules were tested on synthetic data only. False-positive rates on a real fleet are unmeasured.
- Edge, Brave, Electron and WebView2 fix versions were not collected.
- The exposure checker uses version numbers. It can't see backported fixes, can't tell whether Chrome was relaunched, and treats builds missing from MSRC's list as "not listed", not "safe".

## Unverified hypotheses (labelled [I] in the report)

| # | Hypothesis | What would confirm it |
|---|---|---|
| H1 | Stage 3's SeDebugPrivilege is what lets the renderer open the browser process in stage 4 | Kernel/EDR trace of the `pp` stage, or vendor confirmation |
| H2 | Stage 2 targets Wasm because the renderer can't enable Arbitrary Code Guard (V8 and Wasm generate code at runtime) | Stage 2 patch diff once public |
| H3 | Windows 11 21H2 (22000) is vulnerable but unpatched because it is out of support | Microsoft statement, or a binary diff of 22000 vs 22621 |
| H4 | Failed exploit attempts show up as renderer crashes clustered per user | Crash telemetry from an affected fleet |
| H5 | Chrome's JIT-blocking policy for untrusted sites blocks stage 1 | Partly confirmed: in d8 the invariant holds with `--jitless` and with `--no-maglev --no-turbofan`. Still to check: that the Chrome policy turns off Maglev for those sites |
| H6 | The kit developer worked from the public V8 fix (patch gap) | Volexity rates it medium confidence. Timing fits but doesn't prove it |
| H7 | The reporting dates for CVE-2026-85046 (28 May per Chrome, 4 Aug per Volexity) refer to different reports or bug IDs | Chromium bug tracker once it is opened |
