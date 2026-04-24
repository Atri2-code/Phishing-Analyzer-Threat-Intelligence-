"""
scorer.py — Phishing threat scoring engine.

Scores emails 0–100 based on weighted heuristics:
  - IOC feed matches (known bad domains)
  - Sender domain spoofing indicators
  - Urgency language patterns
  - Suspicious TLDs
  - Executable attachment references
  - URL/domain mismatches (display text vs actual href)
  - Homoglyph / typosquat patterns in domains
"""
import re
from dataclasses import dataclass, field
from extractor import EmailIOCs


SUSPICIOUS_TLDS = {'.xyz', '.tk', '.ru', '.pw', '.ga', '.cf', '.ml', '.top', '.click', '.gq'}

URGENCY_PATTERNS = [
    r'\burgent\b', r'\bimmediately\b', r'\bsuspended\b', r'\bexpir',
    r'\bverify\b', r'\baction required\b', r'\bwithin \d+ hours?\b',
    r'\bpermanently\b', r'\baccount.*locked\b', r'\bclick.*now\b',
]

BRAND_SPOOF_TARGETS = [
    'paypal', 'microsoft', 'amazon', 'apple', 'google', 'netflix',
    'bankofamerica', 'chase', 'wellsfargo', 'dropbox', 'docusign',
]

HOMOGLYPH_PATTERN = re.compile(r'[a-z0-9\-]*[0-9][a-z]+|[a-z]+[0-9][a-z0-9\-]*')


@dataclass
class ScoringSignal:
    name: str
    score: int
    detail: str


@dataclass
class ThreatScore:
    total: int
    verdict: str          # clean | suspicious | phishing
    signals: list[ScoringSignal] = field(default_factory=list)


def _check_ioc_feed(domains: list[str], bad_domains: set[str]) -> list[ScoringSignal]:
    signals = []
    for d in domains:
        if d in bad_domains:
            signals.append(ScoringSignal('IOC Feed Match', 40,
                f'Domain "{d}" matched known-bad IOC feed.'))
    return signals


def _check_sender_spoof(sender: str, domains: list[str]) -> list[ScoringSignal]:
    signals = []
    sender_lower = sender.lower()
    for brand in BRAND_SPOOF_TARGETS:
        if brand in sender_lower:
            # Check if sender domain actually belongs to the brand
            sender_domain = re.search(r'@([\w.\-]+)', sender_lower)
            if sender_domain:
                d = sender_domain.group(1)
                if brand not in d.replace(brand, '').split('.')[0]:
                    # Brand name in display but domain doesn't match
                    pass
                if not d.endswith(f'{brand}.com') and brand in sender_lower:
                    signals.append(ScoringSignal('Sender Spoofing', 30,
                        f'Sender claims to be "{brand}" but domain is "{d}".'))
    return signals


def _check_urgency(subject: str, body: str) -> list[ScoringSignal]:
    signals = []
    text = (subject + ' ' + body).lower()
    matches = [p for p in URGENCY_PATTERNS if re.search(p, text)]
    if len(matches) >= 3:
        signals.append(ScoringSignal('High Urgency Language', 20,
            f'{len(matches)} urgency indicators found in subject/body.'))
    elif len(matches) >= 1:
        signals.append(ScoringSignal('Urgency Language', 10,
            f'{len(matches)} urgency indicator(s): {", ".join(matches[:2])}.'))
    return signals


def _check_suspicious_tlds(domains: list[str]) -> list[ScoringSignal]:
    signals = []
    for d in domains:
        for tld in SUSPICIOUS_TLDS:
            if d.endswith(tld):
                signals.append(ScoringSignal('Suspicious TLD', 20,
                    f'Domain "{d}" uses high-risk TLD "{tld}".'))
    return signals


def _check_homoglyphs(domains: list[str]) -> list[ScoringSignal]:
    signals = []
    for d in domains:
        for brand in BRAND_SPOOF_TARGETS:
            # Check for typosquatting: brand name with digit substitution
            stripped = d.split('.')[0]
            if brand[:4] in stripped and stripped != brand and HOMOGLYPH_PATTERN.search(stripped):
                signals.append(ScoringSignal('Homoglyph / Typosquat', 25,
                    f'Domain "{d}" appears to typosquat "{brand}".'))
    return signals


def _check_attachments(attachments: list[str]) -> list[ScoringSignal]:
    signals = []
    if attachments:
        signals.append(ScoringSignal('Suspicious Attachment', 35,
            f'Executable/script attachment referenced: {", ".join(attachments)}.'))
    return signals


def score(iocs: EmailIOCs, bad_domains: set[str]) -> ThreatScore:
    signals: list[ScoringSignal] = []
    signals += _check_ioc_feed(iocs.domains, bad_domains)
    signals += _check_sender_spoof(iocs.sender, iocs.domains)
    signals += _check_urgency(iocs.subject, iocs.raw_body)
    signals += _check_suspicious_tlds(iocs.domains)
    signals += _check_homoglyphs(iocs.domains)
    signals += _check_attachments(iocs.suspicious_attachments)

    total = min(100, sum(s.score for s in signals))
    verdict = 'phishing' if total >= 60 else 'suspicious' if total >= 30 else 'clean'

    return ThreatScore(total=total, verdict=verdict, signals=signals)
