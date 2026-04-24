"""
extractor.py — IOC extraction from raw email files.

Extracts:
  - URLs (href and plain text)
  - Domains (from URLs and email headers)
  - IP addresses
  - Email addresses (sender, reply-to)
  - Suspicious file attachments
  - Email headers (From, Subject, Date, Reply-To)
"""
import re
import email
from email import policy
from dataclasses import dataclass, field
from urllib.parse import urlparse
from pathlib import Path


URL_PATTERN    = re.compile(r'https?://[^\s\'"<>]+', re.IGNORECASE)
EMAIL_PATTERN  = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')
IP_PATTERN     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
SUSPICIOUS_EXTS = {'.exe', '.bat', '.js', '.vbs', '.ps1', '.cmd', '.scr', '.hta', '.jar', '.zip', '.rar'}


@dataclass
class EmailIOCs:
    filepath: str
    subject: str
    sender: str
    reply_to: str | None
    date: str | None
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    email_addresses: list[str] = field(default_factory=list)
    suspicious_attachments: list[str] = field(default_factory=list)
    raw_body: str = field(default='', repr=False)


def extract_domain(url: str) -> str | None:
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return None


def parse_email(filepath: str) -> EmailIOCs:
    path = Path(filepath)
    raw  = path.read_text(errors='replace')

    msg = email.message_from_string(raw, policy=policy.default)

    subject  = msg.get('Subject', '')
    sender   = msg.get('From', '')
    reply_to = msg.get('Reply-To')
    date     = msg.get('Date')

    # Extract body text
    body = ''
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct in ('text/plain', 'text/html'):
                body += part.get_content() or ''
    else:
        body = msg.get_content() or ''

    full_text = f"{raw}\n{body}"

    urls    = list(dict.fromkeys(URL_PATTERN.findall(full_text)))
    domains = list(dict.fromkeys(filter(None, (extract_domain(u) for u in urls))))
    ips     = list(dict.fromkeys(IP_PATTERN.findall(full_text)))
    emails  = list(dict.fromkeys(EMAIL_PATTERN.findall(full_text)))

    # Detect suspicious attachment references
    attachments = []
    for part in msg.walk():
        filename = part.get_filename()
        if filename:
            ext = Path(filename).suffix.lower()
            if ext in SUSPICIOUS_EXTS:
                attachments.append(filename)
    # Also scan body for mentioned filenames
    for word in re.findall(r'\S+\.(?:exe|bat|js|vbs|ps1|cmd|scr|hta|jar)', full_text, re.IGNORECASE):
        if word not in attachments:
            attachments.append(word)

    return EmailIOCs(
        filepath=str(path),
        subject=subject,
        sender=sender,
        reply_to=reply_to,
        date=date,
        urls=urls,
        domains=domains,
        ip_addresses=ips,
        email_addresses=emails,
        suspicious_attachments=attachments,
        raw_body=body,
    )
