# Day 03: Web Attack Detector

A Python tool (standard library only) that reads an Nginx/Apache **combined-format access log**, URL-decodes every request, and flags common web attacks. Source IPs are ranked by how much suspicious traffic they sent.

## What it detects
| Category | Example from the sample log | MITRE ATT&CK |
|---|---|---|
| SQL injection | `?id=12 UNION SELECT username,password FROM users--` | T1190 Exploit Public-Facing Application |
| Cross-site scripting | `?q=<img src=x onerror=alert(document.cookie)>` | T1189 Drive-by Compromise |
| Path traversal | `?file=../../../../etc/passwd` | T1083 File and Directory Discovery |
| Command injection | `; cat`, `\| sh`, `$( )` | T1059 Command and Scripting Interpreter |
| Sensitive file probes | `/.env`, `/.git/config`, `/phpmyadmin/` | T1595.003 Wordlist Scanning |
| Scanner user-agents | `sqlmap`, `zgrab`, `nikto`, `nuclei` | T1595 Active Scanning |
| Shellshock | `() { :; };` in the User-Agent | T1190 (CVE-2014-6271) |

## How it works
- A regex splits each log line into IP, timestamp, method, path, status code and user-agent
- The path is **URL-decoded twice**, so encoded payloads like `%3Cscript%3E` or `..%2F` can't hide
- Each request is checked against the rule set; every hit is written to `findings.csv`
- An IP is flagged once it sends `--threshold` suspicious requests (default 3). A single Shellshock attempt is enough on its own
- It also warns when a suspicious request got a **2xx/3xx response**, because that may mean the attack worked

## Usage
```bash
python3 detect_web_attacks.py access.log
python3 detect_web_attacks.py access.log --threshold 5 --out findings.csv
```

## Sample output
```
[*] Parsed 24 requests from 6 IPs
[*] 32 rule hits | flag threshold: 3 suspicious requests

SOURCE IP        REQS SUSP  STATUS   CATEGORIES
------------------------------------------------------------------------------------------
192.0.2.88          8    8  ALERT    Scanner user-agent, Sensitive file probe
203.0.113.45        5    5  ALERT    SQLi, Scanner user-agent
                           ^ 3 suspicious request(s) got a 2xx/3xx response: check whether they worked
198.51.100.7        4    4  ALERT    Path traversal, XSS
                           ^ 2 suspicious request(s) got a 2xx/3xx response: check whether they worked
172.16.4.9          1    1  ALERT    Sensitive file probe, Shellshock (CVE-2014-6271)
192.168.56.20       3    0  ok       -
10.0.0.15           3    0  ok       -

[+] 4 IP(s) flagged. Findings written to findings.csv
```

## Analysis
- **203.0.113.45** ran `sqlmap` against `/products?id=`. It tried a tautology (`OR 1=1`), a `UNION SELECT` against the users table, time-based blind (`SLEEP(5)`) and error-based (`extractvalue`) payloads. The `UNION SELECT` returned **200 with a much bigger response (7,781 bytes vs. 3,301 normally)**, which is a strong sign that data was dumped. This is the top priority.
- **198.51.100.7** tested reflected XSS on `/search` (both requests returned 200, so the page should be checked for output encoding) and then path traversal on `/download`. The traversal attempts got **403**, so the server blocked them.
- **192.0.2.88** is an automated `zgrab` sweep for exposed secrets and admin panels (`.env`, `.git/config`, `phpmyadmin`). Every request got 404, so it is noisy but found nothing.
- **172.16.4.9** sent one Shellshock payload that tries to download and run a script. One request is enough to alert on, and the source is **internal**, so that host may already be compromised.
- **10.0.0.15** and **192.168.56.20** browsed, searched and checked out normally with zero hits. The rules did not produce false positives on ordinary traffic.

## Limitations and next steps
- Regex rules can be bypassed with heavier obfuscation (comments inside keywords, mixed encodings). A real WAF like ModSecurity with the OWASP Core Rule Set goes much deeper.
- The tool only sees the URL and user-agent. POST bodies are not in access logs.
- Next: add a time-window rate rule, and compare response sizes per endpoint to catch successful data exfiltration automatically.
