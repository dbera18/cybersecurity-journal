#!/usr/bin/env python3
"""Day 04: Phishing email analyzer for raw .eml files.

Checks SPF/DKIM/DMARC results, sender domain alignment, display-name
spoofing, lookalike domains, deceptive links and dangerous attachments,
then gives each email a risk score and a verdict.
"""
import argparse
import csv
import re
import sys
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

# Brands that phishers love to impersonate, mapped to their real domains
BRANDS = {
    "paypal": "paypal.com", "microsoft": "microsoft.com", "apple": "apple.com",
    "amazon": "amazon.com", "google": "google.com", "dhl": "dhl.com",
    "netflix": "netflix.com", "github": "github.com", "bank of america": "bankofamerica.com",
}
FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "protonmail.com", "proton.me"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy", "cutt.ly"}
RISKY_TLDS = {"top", "xyz", "zip", "mov", "click", "country", "gq", "tk", "ml", "ru"}
DANGEROUS_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".hta",
                 ".iso", ".img", ".lnk", ".html", ".htm", ".docm", ".xlsm"}
URGENCY = re.compile(
    r"\b(urgent|immediately|suspended|verify your|within 24 hours|permanently closed|"
    r"payment required|overdue|wire transfer|unusual activity|act now)\b", re.I)
IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>]+", re.I)

# (points, MITRE technique) per finding type; the score decides the verdict
WEIGHTS = {
    "SPF fail": 2, "DKIM fail/none": 1, "DMARC fail/none": 3,
    "From/Return-Path mismatch": 1, "Reply-To mismatch": 2,
    "Display-name spoof": 3, "Lookalike domain": 3, "Risky TLD": 1,
    "Link text/target mismatch": 3, "IP-address link": 3, "URL shortener": 1,
    "Dangerous attachment": 4, "Double extension": 2, "Urgency language": 1,
}


class LinkParser(HTMLParser):
    """Collect (href, visible text) pairs from HTML bodies."""

    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href", ""), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def domain_of(addr):
    return parseaddr(addr or "")[1].rpartition("@")[2].lower()


def base_domain(host):
    """Rough registrable domain: last two labels (good enough for a demo)."""
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def lookalike(domain):
    """Return the brand domain this one imitates, or None."""
    d = base_domain(domain)
    name = d.split(".")[0]
    normalized = name.translate(str.maketrans("10345@", "loeasa"))  # paypa1 -> paypal
    for brand_domain in BRANDS.values():
        if d == brand_domain:
            return None
        real = brand_domain.split(".")[0]
        if (real in normalized and normalized != real) or \
                SequenceMatcher(None, normalized, real).ratio() >= 0.85 or d.startswith("xn--"):
            return brand_domain
    return None


def auth_results(msg):
    raw = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    res = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", raw, re.I)
        res[mech] = m.group(1).lower() if m else "missing"
    return res


def analyze(path):
    msg = BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())
    findings = []  # (type, detail)

    def add(kind, detail):
        findings.append((kind, detail))

    from_name, from_addr = parseaddr(str(msg["From"] or ""))
    from_dom = domain_of(from_addr)
    rp_dom = domain_of(str(msg["Return-Path"] or ""))
    rt_dom = domain_of(str(msg["Reply-To"] or ""))

    # 1. Authentication
    auth = auth_results(msg)
    if auth["spf"] in ("fail", "softfail"):
        add("SPF fail", f"spf={auth['spf']}")
    if auth["dkim"] in ("fail", "none", "missing"):
        add("DKIM fail/none", f"dkim={auth['dkim']}")
    if auth["dmarc"] in ("fail", "none", "missing"):
        add("DMARC fail/none", f"dmarc={auth['dmarc']}")

    # 2. Sender alignment
    if rp_dom and base_domain(rp_dom) != base_domain(from_dom):
        add("From/Return-Path mismatch", f"From {from_dom} vs Return-Path {rp_dom}")
    if rt_dom and base_domain(rt_dom) != base_domain(from_dom):
        extra = " (free webmail)" if rt_dom in FREE_MAIL else ""
        add("Reply-To mismatch", f"replies go to {rt_dom}{extra}")

    # 3. Display-name spoofing and lookalike domains
    for brand, real in BRANDS.items():
        if re.search(rf"\b{brand}\b", from_name, re.I) and base_domain(from_dom) != real:
            add("Display-name spoof", f'"{from_name}" but sent from {from_dom}')
            break
    if (fake := lookalike(from_dom)):
        add("Lookalike domain", f"{from_dom} imitates {fake}")
    if from_dom.rsplit(".", 1)[-1] in RISKY_TLDS or rp_dom.rsplit(".", 1)[-1] in RISKY_TLDS:
        add("Risky TLD", f"{from_dom} / {rp_dom}")

    # 4. Body: links and language
    text_parts = []
    for part in msg.walk():
        if part.get_content_maintype() == "text" and not part.get_filename():
            text_parts.append((part.get_content_subtype(), part.get_content()))
    links = []
    for subtype, content in text_parts:
        if subtype == "html":
            lp = LinkParser()
            lp.feed(content)
            links += lp.links
        else:
            links += [(u, "") for u in URL_IN_TEXT.findall(content)]
    body_text = " ".join(re.sub(r"<[^>]+>", " ", c) for _, c in text_parts)
    subject = str(msg["Subject"] or "")

    for href, shown in links:
        host = (urlparse(href).hostname or "").lower()
        if IP_HOST.match(host):
            add("IP-address link", href)
        if base_domain(host) in SHORTENERS:
            add("URL shortener", href)
        shown_host = (urlparse(shown).hostname or "").lower() if shown.startswith("http") else ""
        if shown_host and base_domain(shown_host) != base_domain(host):
            add("Link text/target mismatch", f"shows {shown_host}, goes to {host}")

    words = sorted({m.lower() for m in URGENCY.findall(subject + " " + body_text)})
    if words:
        add("Urgency language", ", ".join(words))

    # 5. Attachments
    for part in msg.iter_attachments():
        name = part.get_filename() or ""
        suffixes = [s.lower() for s in Path(name).suffixes]
        if suffixes and suffixes[-1] in DANGEROUS_EXT:
            add("Dangerous attachment", name)
        if len(suffixes) >= 2 and suffixes[-1] in DANGEROUS_EXT:
            add("Double extension", name)

    score = sum(WEIGHTS[k] for k, _ in findings)
    verdict = "PHISHING" if score >= 8 else "SUSPICIOUS" if score >= 4 else "CLEAN"
    return {
        "file": Path(path).name, "from": f"{from_name} <{from_addr}>", "subject": subject,
        "auth": auth, "score": score, "verdict": verdict, "findings": findings,
        "received_from": re.split(r"\s+by\s+", " ".join(str(msg.get_all("Received", [""])[-1]).split()))[0],
    }


def main():
    ap = argparse.ArgumentParser(description="Analyze .eml files for phishing indicators")
    ap.add_argument("paths", nargs="+", help=".eml files or folders containing them")
    ap.add_argument("--out", default="report.csv", help="CSV file for all findings")
    args = ap.parse_args()

    files = []
    for p in map(Path, args.paths):
        files += sorted(p.glob("*.eml")) if p.is_dir() else [p]
    if not files:
        sys.exit("[!] No .eml files found")

    results = [analyze(f) for f in files]
    for r in results:
        a = r["auth"]
        print(f"\n=== {r['file']} ===")
        print(f"From     : {r['from']}")
        print(f"Subject  : {r['subject']}")
        print(f"Origin   : {r['received_from']}")
        print(f"Auth     : SPF={a['spf']}  DKIM={a['dkim']}  DMARC={a['dmarc']}")
        for kind, detail in r["findings"]:
            print(f"  [+{WEIGHTS[kind]}] {kind:<26} {detail}")
        print(f"VERDICT  : {r['verdict']} (score {r['score']})")

    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["file", "verdict", "score", "finding", "detail"])
        for r in results:
            for kind, detail in r["findings"] or [("-", "-")]:
                w.writerow([r["file"], r["verdict"], r["score"], kind, detail])

    flagged = sum(r["verdict"] != "CLEAN" for r in results)
    print(f"\n[*] {len(results)} email(s) analyzed, {flagged} flagged. Report: {args.out}")


if __name__ == "__main__":
    main()
