"""Check a host's exposure to the three BlueMoon CVEs from version numbers alone.

Read-only. Runs no exploit code. Fixed versions come from vendor advisories
(see evidence/ and docs/REPORT.md). Usage:

    python tools/exposure_check.py                      # read this Windows host
    python tools/exposure_check.py --chrome 152.0.7977.70 --windows 10.0.19045.7000
"""
import argparse
import json
import sys

# Chrome Releases, 2026-09-03 and 2026-09-08 stable updates (Windows builds .82/.83 and .36/.37).
CHROME_FIXES = {
    "CVE-2026-85046": (152, 0, 7977, 82),
    "CVE-2026-87491": (153, 0, 8010, 36),
}

# MSRC CVE-2026-85880 affected-product list, September 2026 update: build -> (fixed UBR, KB).
WINDOWS_FIXES = {
    9200: (26349, "KB5123065"),   # Server 2012
    9600: (23398, "KB5123066"),   # Server 2012 R2
    14393: (9512, "KB5123099"),   # Win10 1607 / Server 2016
    17763: (9245, "KB5122876"),   # Win10 1809 / Server 2019
    19044: (7725, "KB5122878"),   # Win10 21H2
    19045: (7725, "KB5122878"),   # Win10 22H2
    20348: (5622, "KB5122882"),   # Server 2022
}
# The exploit kit also targeted 19041-19043 and 22000 (Win11 21H2); these are out of support and absent from MSRC's list.
UNSUPPORTED_TARGETED = {19041, 19042, 19043, 22000}


def parse(v):
    return tuple(int(p) for p in v.strip().split("."))


def check_chrome(version):
    v = parse(version)
    return {cve: ("patched" if v >= fixed else "EXPOSED") for cve, fixed in CHROME_FIXES.items()}


def check_windows(version):
    """version is major.minor.build.ubr, e.g. 10.0.19045.7725."""
    parts = parse(version)
    build, ubr = parts[2], (parts[3] if len(parts) > 3 else 0)
    if build in WINDOWS_FIXES:
        fixed_ubr, kb = WINDOWS_FIXES[build]
        status = "patched" if ubr >= fixed_ubr else "EXPOSED"
        return {"CVE-2026-85880": status, "required": f"{build}.{fixed_ubr} ({kb})"}
    if build in UNSUPPORTED_TARGETED:
        return {"CVE-2026-85880": "EXPOSED-UNSUPPORTED", "required": "upgrade to a supported release"}
    # Not in MSRC's list (e.g. Win11 22H2+). The kit rejected builds above 22000.
    return {"CVE-2026-85880": "not-listed-by-MSRC", "required": None}


def read_local():
    import winreg
    cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, cv) as k:
        build = winreg.QueryValueEx(k, "CurrentBuildNumber")[0]
        ubr = winreg.QueryValueEx(k, "UBR")[0]
    chrome = None
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, r"Software\Google\Chrome\BLBeacon") as k:
                chrome = winreg.QueryValueEx(k, "version")[0]
                break
        except OSError:
            continue
    return chrome, f"10.0.{build}.{ubr}"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--chrome")
    ap.add_argument("--windows")
    a = ap.parse_args(argv)
    chrome, windows = a.chrome, a.windows
    if not (chrome and windows) and sys.platform == "win32":
        local_chrome, local_windows = read_local()
        chrome, windows = chrome or local_chrome, windows or local_windows
    out = {"chrome_version": chrome, "windows_version": windows}
    if chrome:
        out["chrome"] = check_chrome(chrome)
    if windows:
        out["windows"] = check_windows(windows)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
