# Day 04: Phishing Email Analyzer

A Python tool (standard library only) that reads raw **.eml** files, checks the headers, links and attachments for phishing indicators, and gives each email a risk score and a verdict: `CLEAN`, `SUSPICIOUS` or `PHISHING`.

## What it checks
| Check | Example from the samples | Points |
|---|---|---|
| SPF / DKIM / DMARC results | `spf=fail`, `dkim=none`, `dmarc=fail` in `Authentication-Results` | 2 / 1 / 3 |
| From vs Return-Path | From `paypa1-security.com`, bounce to `mailer-x7.top` | 1 |
| Reply-To mismatch | Replies go to a `protonmail.com` address | 2 |
| Display-name spoofing | `"PayPal Security"` sent from a non-PayPal domain | 3 |
| Lookalike domains | `paypa1` → `paypal` (digit swap), `invoices-dhl-express` → `dhl`, punycode `xn--` | 3 |
| Risky TLDs | `.top`, `.xyz`, `.zip`, `.ru` | 1 |
| Link text vs real target | Text shows `www.paypal.com`, link goes to `185.220.101.34` | 3 |
| IP-address links / URL shorteners | `http://185.220.101.34/...`, `bit.ly` | 3 / 1 |
| Dangerous attachments | `.exe`, `.js`, `.hta`, `.iso`, `.lnk`, `.html`, macro docs | 4 |
| Double extensions | `Invoice_INV-20931.pdf.exe` | 2 |
| Urgency language | "suspended", "within 24 hours", "wire transfer" | 1 |

Score **≥ 8 = PHISHING**, **4 to 7 = SUSPICIOUS**, **below 4 = CLEAN**.

MITRE ATT&CK: **T1566.001** Spearphishing Attachment, **T1566.002** Spearphishing Link, **T1656** Impersonation.

## How it works
- Python's `email` parser reads the headers and walks every MIME part
- SPF, DKIM and DMARC results are taken from the receiving server's `Authentication-Results` header
- Sender domains (From, Return-Path, Reply-To) are compared by registrable domain
- A small `HTMLParser` pulls every `<a href>` with its visible text, so a link that *shows* one domain but *goes to* another gets caught
- Lookalike detection swaps common character tricks (`1→l`, `0→o`, `3→e`) and uses a similarity ratio against known brand domains
- The original sending server comes from the bottom-most `Received` header
- Every finding is written to `report.csv`

## Usage
```bash
python3 analyze_email.py samples/
python3 analyze_email.py suspicious.eml --out findings.csv
```
To test a real email: in Gmail, open it → ⋮ → **Download message** to get the `.eml`. Only analyze emails you're allowed to share.

## Sample output
```
=== 01_paypal_credential_phish.eml ===
From     : PayPal Security <service@paypa1-security.com>
Subject  : URGENT: Your account has been suspended - verify within 24 hours
Origin   : from mail.mailer-x7.top (unknown [185.220.101.34])
Auth     : SPF=fail  DKIM=none  DMARC=fail
  [+2] SPF fail                   spf=fail
  [+1] DKIM fail/none             dkim=none
  [+3] DMARC fail/none            dmarc=fail
  [+1] From/Return-Path mismatch  From paypa1-security.com vs Return-Path mailer-x7.top
  [+2] Reply-To mismatch          replies go to protonmail.com (free webmail)
  [+3] Display-name spoof         "PayPal Security" but sent from paypa1-security.com
  [+3] Lookalike domain           paypa1-security.com imitates paypal.com
  [+1] Risky TLD                  paypa1-security.com / mailer-x7.top
  [+3] IP-address link            http://185.220.101.34/paypal/login.php?id=8812
  [+3] Link text/target mismatch  shows www.paypal.com, goes to 185.220.101.34
  [+1] URL shortener              https://bit.ly/3xPpL0g
  [+1] Urgency language           immediately, permanently closed, suspended, unusual activity, urgent, verify your, within 24 hours
VERDICT  : PHISHING (score 24)

=== 02_fake_invoice_malware.eml ===
From     : DHL Express Billing <ap@invoices-dhl-express.xyz>
Subject  : Overdue Invoice #INV-20931 - Payment Required
Origin   : from vps-2231.example-host.ru (vps-2231.example-host.ru [45.141.84.120])
Auth     : SPF=softfail  DKIM=fail  DMARC=none
  [+2] SPF fail                   spf=softfail
  [+1] DKIM fail/none             dkim=fail
  [+3] DMARC fail/none            dmarc=none
  [+3] Display-name spoof         "DHL Express Billing" but sent from invoices-dhl-express.xyz
  [+3] Lookalike domain           invoices-dhl-express.xyz imitates dhl.com
  [+1] Risky TLD                  invoices-dhl-express.xyz / invoices-dhl-express.xyz
  [+1] Urgency language           overdue, payment required, wire transfer
  [+4] Dangerous attachment       Invoice_INV-20931.pdf.exe
  [+2] Double extension           Invoice_INV-20931.pdf.exe
VERDICT  : PHISHING (score 20)

=== 03_legit_github_notification.eml ===
From     : GitHub <noreply@github.com>
Subject  : [dbera18/cybersecurity-journal] Your daily streak
Origin   : from out-21.smtp.github.com (out-21.smtp.github.com [192.30.252.204])
Auth     : SPF=pass  DKIM=pass  DMARC=pass
VERDICT  : CLEAN (score 0)

[*] 3 email(s) analyzed, 2 flagged. Report: report.csv
```

## Analysis
- **01 (credential phish)** fails all three authentication checks. The display name says PayPal, but the domain is `paypa1-security.com` with a digit `1` in place of the `l`. The link text shows `https://www.paypal.com/signin` while the real target is a login page on a raw IP address. Replies go to a ProtonMail inbox, so the attacker can talk to victims even if the sending domain is blocked.
- **02 (malware delivery)** pretends to be a DHL invoice. Its attachment `Invoice_INV-20931.pdf.exe` uses a double extension, because Windows hides known extensions by default and the file looks like a PDF. The message came from a VPS in `.ru` and uses payment-pressure language, a common business email compromise (BEC) pattern.
- **03 (legitimate GitHub mail)** passes SPF, DKIM and DMARC, all domains line up, and every link points to `github.com`. It scored 0, so the rules did not produce a false positive.

## Limitations and next steps
- `Authentication-Results` is trusted as written. In real mail, only the header added by **your own** mail server should be trusted, because attackers can add fake ones higher up.
- The "registrable domain" check uses the last two labels, so `example.co.uk` is handled wrong. The `tldextract` library fixes that.
- No live lookups. Next: query DNS for the sender's SPF/DMARC records, check URLs and attachment hashes against VirusTotal or URLhaus, and decode QR codes in images (quishing).
