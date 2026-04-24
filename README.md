# phishing-analyzer (Threat Intelligence)

> Automated phishing email analysis pipeline. Extracts IOCs, scores threat severity using a weighted heuristic engine, and generates structured Markdown reports — built for batch processing at volume.

---

## Quick start

```bash
git clone https://github.com/YOUR_USERNAME/phishing-analyzer.git
cd phishing-analyzer

# Analyse a folder of .eml files
python src/analyze.py --input data/samples/ --output reports/

# Single file
python src/analyze.py --input data/samples/sample1.eml
```

No external dependencies. Pure Python standard library.

---

## Sample output

```
phishing-analyzer
────────────────────────────────────────
IOC feed: 7 known-bad domains loaded

  🔴 [ 90/100] sample1.eml
       Subject : Urgent: Your account has been suspended
       From    : security-alert@paypa1.com
       Signals : 4  →  Report: reports/sample1_threat_report.md

  🔴 [ 90/100] sample2.eml
       Subject : Action Required: Microsoft 365 Password Expiry Notice
       From    : it-helpdesk@micros0ft-support.net
       Signals : 5  →  Report: reports/sample2_threat_report.md

  🟢 [  0/100] sample3.eml
       Subject : Your Amazon order has shipped
       From    : noreply@amazon.com
       Signals : 0  →  Report: reports/sample3_threat_report.md

────────────────────────────────────────
Summary: 3 emails analysed
  🔴 Phishing   : 2
  🟡 Suspicious : 0
  🟢 Clean      : 1
```

---

## IOC extraction

Each email is parsed for:

| IOC Type | Example |
|----------|---------|
| URLs | `http://paypa1-secure-login.xyz/verify?token=abc` |
| Domains | `paypa1-secure-login.xyz` |
| IP addresses | `192.168.1.1` |
| Email addresses | `security-alert@paypa1.com` |
| Suspicious attachments | `invoice.exe`, `reset.ps1` |

---

## Threat scoring heuristics

| Signal | Max Score | Logic |
|--------|-----------|-------|
| IOC feed match | +40 | Domain in known-bad list |
| Sender spoofing | +30 | Brand name in sender but wrong domain |
| Suspicious attachment | +35 | .exe, .bat, .ps1, .vbs, .js, etc. |
| Homoglyph / typosquat | +25 | Digit-substituted brand domains (paypa**1**, micros**0**ft) |
| Suspicious TLD | +20 | .xyz, .tk, .ru, .pw, .ga, .cf, .ml |
| High urgency language | +20 | 3+ urgency indicators in subject/body |
| Urgency language | +10 | 1–2 urgency indicators |

**Verdicts:** 0–29 = Clean · 30–59 = Suspicious · 60–100 = Phishing

---

## Project structure

```
phishing-analyzer/
├── src/
│   ├── analyze.py      # Batch CLI entry point
│   ├── extractor.py    # IOC extraction from .eml files
│   ├── scorer.py       # Weighted threat scoring engine
│   └── reporter.py     # Markdown report generator
├── data/
│   ├── samples/        # .eml test files
│   └── ioc_feeds/      # Known-bad domain lists (.txt)
├── reports/            # Generated reports (gitignored)
├── tests/
│   └── test_scorer.py  # Unit tests for scoring engine
└── README.md
```

---

## IOC feed format

Plain text, one domain per line. Drop any `.txt` file into `data/ioc_feeds/`:

```
paypa1-secure-login.xyz
m1crosoft-365.login-reset.ru
login-verify-account.tk
```

Compatible with threat feeds from URLhaus, OpenPhish, PhishTank exports.

---

## Running tests

```bash
python tests/test_scorer.py
```

---

## Skills demonstrated

| Security competency | Implementation |
|---|---|
| IOC extraction | Regex-based URL, domain, IP, email parsing from raw .eml |
| Phishing analysis | Sender spoofing, homoglyph, urgency, TLD heuristics |
| Threat feed integration | Pluggable IOC feed loader (URLhaus / PhishTank format) |
| Python automation | Batch pipeline processing high volumes of email artifacts |
| Threat reporting | Structured per-email reports with recommended actions |
| Test automation | 7 unit tests covering all scoring signal types |

---

## Roadmap

- [ ] VirusTotal API enrichment for URL reputation
- [ ] MISP integration for IOC sharing
- [ ] YARA rule scanning on attachment bodies
- [ ] Slack/Teams alert webhook for high-severity hits
- [ ] CSV export for SIEM ingestion

---

## License

MIT
