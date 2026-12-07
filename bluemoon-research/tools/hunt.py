"""Offline hunt over Sysmon events (NDJSON, one event per line) for BlueMoon post-exploitation behaviour.

A hit is a lead for an analyst to check. On its own it does not show that a CVE was exploited. Usage:

    python tools/hunt.py fixtures/sysmon-synthetic.ndjson
"""
import json
import sys
from datetime import datetime, timedelta

BROWSERS = ("\\chrome.exe", "\\msedge.exe", "\\brave.exe")
SUSPICIOUS_CHILDREN = ("\\cmd.exe", "\\powershell.exe", "\\pwsh.exe", "\\curl.exe", "\\mshta.exe",
                       "\\wscript.exe", "\\cscript.exe", "\\rundll32.exe", "\\msiexec.exe", "\\certutil.exe")
# Task names published by Proofpoint/Volexity for BlueMoon follow-on payloads.
KNOWN_TASKS = ("windows scheduled system", "edgecore_autoupdate", "geforceservice", "avpcheckup")
# Defanged in docs; plain here so they match DNS events (Volexity IOC appendix).
IOC_DOMAINS = ("shinewrist.net", "opusaccel.top", "msbenefit.com", "gitprogram.com",
               "checrity.com", "brianwilli.com", "fracons.com")
CHAIN_WINDOW = timedelta(minutes=10)


def lower(e, k):
    return (e.get(k) or "").lower()


def ts(e):
    return datetime.strptime(e["UtcTime"][:19], "%Y-%m-%d %H:%M:%S")


def rules(e):
    """Yield (rule_id, severity, reason) for one event."""
    eid, img, parent, cmd = e.get("EventID"), lower(e, "Image"), lower(e, "ParentImage"), lower(e, "CommandLine")
    if eid == 1 and parent.endswith(BROWSERS) and img.endswith(SUSPICIOUS_CHILDREN):
        # Chrome starts native-messaging hosts via "cmd.exe /d /c ... chrome-extension://": a known benign case.
        if "chrome-extension://" not in cmd:
            yield "BM-01", "high", "browser spawned a shell/LOLBin"
    if eid == 1 and img.endswith("\\curl.exe") and "\\temp\\" in cmd.replace("%temp%", "\\temp\\") and ".exe" in cmd:
        yield "BM-02", "high", "curl downloads an executable into %TEMP%"
    if eid == 1 and img.endswith("\\schtasks.exe") and any(t in cmd for t in KNOWN_TASKS):
        yield "BM-03", "high", "scheduled task name from BlueMoon reporting"
    if eid == 11 and lower(e, "TargetFilename").endswith("\\secure preferences") and not img.endswith(BROWSERS):
        yield "BM-04", "medium", "non-browser process wrote Chrome Secure Preferences (extension sideload)"
    if eid == 22 and any(lower(e, "QueryName").endswith(d) for d in IOC_DOMAINS):
        yield "BM-05", "high", "DNS query to published BlueMoon infrastructure"


def hunt(events):
    findings = []
    for e in events:
        for rid, sev, why in rules(e):
            findings.append({"rule": rid, "severity": sev, "reason": why, "host": e.get("Computer"),
                             "time": e.get("UtcTime"), "image": e.get("Image"), "commandline": e.get("CommandLine")})
    # Correlate: browser->shell followed by a TEMP-exe download on the same host within the window.
    by_host = {}
    for f in findings:
        by_host.setdefault(f["host"], []).append(f)
    for host, fs in by_host.items():
        starts = [f for f in fs if f["rule"] == "BM-01"]
        drops = [f for f in fs if f["rule"] == "BM-02"]
        for s in starts:
            t0 = ts({"UtcTime": s["time"]})
            if any(timedelta(0) <= ts({"UtcTime": d["time"]}) - t0 <= CHAIN_WINDOW for d in drops):
                findings.append({"rule": "BM-CHAIN", "severity": "critical", "host": host, "time": s["time"],
                                 "reason": "browser->shell->curl TEMP exe sequence (matches published BlueMoon tree)"})
                break
    return findings


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(json.dumps(hunt(load(sys.argv[1])), indent=2))
