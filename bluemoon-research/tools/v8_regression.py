"""Run V8's own regression test for CVE-2026-85046 against official d8 builds from before and after the fix.

The test checks one invariant (a Smi-elements array never holds an object) and builds no exploit.
Downloads Google's official prebuilt d8 (Windows x64) into --lab, outside this repo. Usage:

    python tools/v8_regression.py --lab ../lab > evidence/d8-regression.json
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
import zipfile

FIX = "e0562d87ad9c17042b581582c99237d798572e67"
# 15.3.47 is the last tag without the fix, 15.3.48 the first with it (GitHub compare API, see REPRODUCTION.md).
VERSIONS = ("15.3.47", "15.3.48")
ZIP_URL = "https://storage.googleapis.com/chromium-v8/official/canary/v8-win64-{flavor}-{version}.zip"
TEST_URL = "https://raw.githubusercontent.com/v8/v8/" + FIX + "/test/mjsunit/{path}"
TESTS = ("mjsunit.js", "regress/regress-crbug-542403045.js")
# (label, extra d8 flags). JIT off is the control for hypothesis H5.
MODES = (("maglev", ["--maglev"]), ("jit-off", ["--no-maglev", "--no-turbofan"]))


INVARIANT_LINE = 34  # assertFalse(%HasSmiElements(bad) && bad[0] === object)


def classify(exit_code, output):
    """Map a d8 run to a result, judged on the Smi-array invariant at INVARIANT_LINE."""
    if exit_code == 0:
        return "PASS"
    m = re.search(r"542403045\.js (\d+):", output)
    if not m:
        return "OTHER-FAILURE"
    line = int(m.group(1))
    if line == INVARIANT_LINE:
        return "INVARIANT-BROKEN"
    # The test runs top to bottom, so a later failure (assertOptimized needs the JIT) means line 34 held.
    return "INVARIANT-HELD" if line > INVARIANT_LINE else "OTHER-FAILURE"


def fetch(url, dest):
    if not os.path.exists(dest):
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        urllib.request.urlretrieve(url, dest)
    with open(dest, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lab", required=True, help="folder for downloads, outside the repo")
    ap.add_argument("--flavor", default="rel", choices=["rel", "dbg"])
    a = ap.parse_args(argv)
    lab = os.path.abspath(a.lab)
    tests = [os.path.join(lab, "tests", os.path.basename(p)) for p in TESTS]
    hashes = {os.path.basename(t): fetch(TEST_URL.format(path=p), t) for p, t in zip(TESTS, tests)}

    results = []
    for version in VERSIONS:
        z = os.path.join(lab, f"v8-{a.flavor}-{version}.zip")
        hashes[os.path.basename(z)] = fetch(ZIP_URL.format(flavor=a.flavor, version=version), z)
        build = os.path.join(lab, f"{a.flavor}-{version}")
        if not os.path.exists(build):
            zipfile.ZipFile(z).extractall(build)
        d8 = os.path.join(build, "d8.exe")
        for label, flags in MODES:
            # Relative test paths keep the "542403045.js 34:" stack text stable for classify().
            p = subprocess.run([d8, "--allow-natives-syntax", *flags, *(os.path.relpath(t, lab) for t in tests)],
                               cwd=lab, capture_output=True, text=True, timeout=60)
            out = p.stdout + p.stderr
            results.append({"version": version, "flavor": a.flavor, "mode": label, "flags": flags,
                            "exit": p.returncode, "result": classify(p.returncode, out),
                            "output_head": out.strip().splitlines()[:2]})
    json.dump({"v8_fix_commit": FIX, "sha256": hashes, "runs": results}, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
