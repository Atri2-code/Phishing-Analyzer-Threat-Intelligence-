"""
reporter.py — Generates structured Markdown threat reports.
"""
from datetime import datetime, timezone
from extractor import EmailIOCs
from scorer    import ThreatScore

VERDICT_LABEL = {'phishing': '🔴 PHISHING', 'suspicious': '🟡 SUSPICIOUS', 'clean': '🟢 CLEAN'}


def generate(iocs: EmailIOCs, threat: ThreatScore) -> str:
    now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    lines = [
        '# Phishing Threat Analysis Report',
        f'*Generated: {now}*',
        '', '---', '',
        '## Verdict',
        '',
        f'**{VERDICT_LABEL[threat.verdict]}** — Threat Score: **{threat.total}/100**',
        '', '---', '',
        '## Email Headers',
        '',
        f'| Field | Value |',
        f'|-------|-------|',
        f'| File | `{iocs.filepath}` |',
        f'| Subject | {iocs.subject} |',
        f'| From | `{iocs.sender}` |',
        f'| Reply-To | `{iocs.reply_to or "Not set"}` |',
        f'| Date | {iocs.date or "Unknown"} |',
        '', '---', '',
        '## Extracted IOCs',
        '',
    ]

    if iocs.urls:
        lines += ['### URLs', '']
        for u in iocs.urls:
            lines.append(f'- `{u}`')
        lines.append('')

    if iocs.domains:
        lines += ['### Domains', '']
        for d in iocs.domains:
            lines.append(f'- `{d}`')
        lines.append('')

    if iocs.ip_addresses:
        lines += ['### IP Addresses', '']
        for ip in iocs.ip_addresses:
            lines.append(f'- `{ip}`')
        lines.append('')

    if iocs.email_addresses:
        lines += ['### Email Addresses', '']
        for e in iocs.email_addresses:
            lines.append(f'- `{e}`')
        lines.append('')

    if iocs.suspicious_attachments:
        lines += ['### Suspicious Attachments', '']
        for a in iocs.suspicious_attachments:
            lines.append(f'- `{a}`')
        lines.append('')

    lines += ['---', '', '## Threat Signals', '']

    if threat.signals:
        for s in sorted(threat.signals, key=lambda x: x.score, reverse=True):
            bar = '🔴' if s.score >= 30 else '🟡' if s.score >= 15 else '🔵'
            lines.append(f'### {bar} {s.name} (+{s.score})')
            lines.append('')
            lines.append(s.detail)
            lines.append('')
    else:
        lines.append('No threat signals detected.')

    lines += ['---', '', '## Recommended Actions', '']
    if threat.verdict == 'phishing':
        lines += [
            '- ⛔ Block sender domain immediately',
            '- ⛔ Submit URLs to threat intelligence platforms (VirusTotal, URLhaus)',
            '- ⛔ Alert affected users and reset credentials if clicked',
            '- ⛔ Add domains to email gateway blocklist',
            '- ⛔ File IOCs in SIEM for campaign tracking',
        ]
    elif threat.verdict == 'suspicious':
        lines += [
            '- ⚠️  Quarantine email pending manual review',
            '- ⚠️  Submit domains to threat intelligence for enrichment',
            '- ⚠️  Monitor for similar patterns across mailboxes',
        ]
    else:
        lines += ['- ✅ No action required. Continue monitoring.']

    return '\n'.join(lines)
