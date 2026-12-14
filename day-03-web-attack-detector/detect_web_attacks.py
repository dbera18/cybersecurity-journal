#!/usr/bin/env python3
"""Day 03: Web attack detector for Nginx/Apache combined-format access logs.

Flags SQL injection, XSS, path traversal, command injection and scanner
activity, then ranks source IPs by how suspicious their traffic looks.
"""
import argparse
import csv
import re
from collections import defaultdict
from urllib.parse import unquote_plus

# Combined log format: IP - user [time] "METHOD PATH PROTO" status size "referer" "UA"
LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)

# (category, MITRE technique, compiled pattern) checked against the decoded URL
RULES = [
    ("SQLi", "T1190", re.compile(
        r"(\bunion\b.+\bselect\b|\bor\b\s+\d+=\d+|'\s*(or|and)\b|"
        r"\bsleep\s*\(|\bbenchmark\s*\(|extractvalue\s*\(|information_schema|--\s*$|'$)",
        re.I)),
    ("XSS", "T1189", re.compile(
        r"(<script\b|javascript:|\bon(error|load|mouseover)\s*=|document\.cookie)", re.I)),
    ("Path traversal", "T1083", re.compile(
        r"(\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini)", re.I)),
    ("Command injection", "T1059", re.compile(
        r"(;\s*(cat|ls|id|whoami|wget|curl)\b|\|\s*sh\b|\$\(|`)", re.I)),
]

# Probes for files that should never be public
SENSITIVE_PATHS = re.compile(
    r"^/(\.env|\.git/|wp-login\.php|phpmyadmin|server-status|backup\.(zip|sql|tar)|"
    r"admin/config|cgi-bin/)", re.I)

SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|zgrab|masscan|gobuster|dirbuster|wpscan|nuclei)", re.I)
SHELLSHOCK_UA = re.compile(r"\(\)\s*\{\s*:;\s*\};")


def analyze(line):
    """Return (ip, time, path, status, [(category, technique)]) or None."""
    m = LOG_RE.match(line)
    if not m:
        return None
    path = unquote_plus(unquote_plus(m["path"]))  # double-decode catches %252e tricks
    hits = [(cat, tech) for cat, tech, rx in RULES if rx.search(path)]
    if SENSITIVE_PATHS.search(path):
        hits.append(("Sensitive file probe", "T1595.003"))
    if SCANNER_UA.search(m["ua"]):
        hits.append(("Scanner user-agent", "T1595"))
    if SHELLSHOCK_UA.search(m["ua"]):
        hits.append(("Shellshock (CVE-2014-6271)", "T1190"))
    return m["ip"], m["time"], path, int(m["status"]), hits


def main():
    ap = argparse.ArgumentParser(description="Detect web attacks in an access log")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=3,
                    help="suspicious requests from one IP before it is flagged (default 3)")
    ap.add_argument("--out", default="findings.csv")
    args = ap.parse_args()

    per_ip = defaultdict(lambda: {"total": 0, "bad": 0, "cats": set(), "codes": defaultdict(int)})
    findings, parsed = [], 0

    with open(args.logfile, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            result = analyze(line.strip())
            if not result:
                continue
            parsed += 1
            ip, ts, path, status, hits = result
            stats = per_ip[ip]
            stats["total"] += 1
            if hits:
                stats["bad"] += 1
                stats["codes"][status] += 1
                for cat, tech in hits:
                    stats["cats"].add(cat)
                    findings.append([ts, ip, status, cat, tech, path])

    print(f"[*] Parsed {parsed} requests from {len(per_ip)} IPs")
    print(f"[*] {len(findings)} rule hits | flag threshold: {args.threshold} suspicious requests\n")
    print(f"{'SOURCE IP':16} {'REQS':>4} {'SUSP':>4}  {'STATUS':8} CATEGORIES")
    print("-" * 90)

    flagged = 0
    for ip, s in sorted(per_ip.items(), key=lambda kv: -kv[1]["bad"]):
        # One Shellshock attempt is enough on its own; everything else needs volume
        high = s["bad"] >= args.threshold or any("Shellshock" in c for c in s["cats"])
        status = "ALERT" if high else ("watch" if s["bad"] else "ok")
        flagged += high
        cats = ", ".join(sorted(s["cats"])) or "-"
        print(f"{ip:16} {s['total']:>4} {s['bad']:>4}  {status:8} {cats}")
        ok = sum(n for code, n in s["codes"].items() if code < 400)
        if s["bad"] and ok:
            print(f"{'':27}^ {ok} suspicious request(s) got a 2xx/3xx response: check whether they worked")

    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["timestamp", "src_ip", "status", "category", "mitre", "decoded_path"])
        w.writerows(findings)

    print(f"\n[+] {flagged} IP(s) flagged. Findings written to {args.out}")


if __name__ == "__main__":
    main()
