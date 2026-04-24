"""
test_scorer.py — Unit tests for the threat scoring engine.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from extractor import EmailIOCs
from scorer    import score, ThreatScore


def make_iocs(**overrides) -> EmailIOCs:
    defaults = dict(
        filepath='test.eml', subject='Hello', sender='sender@legit.com',
        reply_to=None, date='2025-04-14', urls=[], domains=[],
        ip_addresses=[], email_addresses=[], suspicious_attachments=[], raw_body='',
    )
    return EmailIOCs(**{**defaults, **overrides})


BAD_DOMAINS = {'paypa1-secure-login.xyz', 'm1crosoft-365.login-reset.ru', 'micros0ft-support.net'}


def test_clean_email_scores_zero():
    result = score(make_iocs(), BAD_DOMAINS)
    assert result.total == 0
    assert result.verdict == 'clean'
    print('  PASS  clean email scores 0')


def test_ioc_feed_match_scores_high():
    result = score(make_iocs(domains=['paypa1-secure-login.xyz']), BAD_DOMAINS)
    assert result.total >= 40
    assert result.verdict in ('suspicious', 'phishing')
    print(f'  PASS  IOC feed match scores {result.total}')


def test_phishing_verdict_threshold():
    result = score(make_iocs(
        domains=['paypa1-secure-login.xyz'],
        sender='security@paypa1.com',
        subject='Urgent: Account suspended',
        raw_body='Your account will be permanently suspended within 24 hours. Verify immediately.',
    ), BAD_DOMAINS)
    assert result.verdict == 'phishing'
    print(f'  PASS  phishing verdict triggered at score {result.total}')


def test_suspicious_attachment_flagged():
    result = score(make_iocs(suspicious_attachments=['invoice.exe']), BAD_DOMAINS)
    assert any(s.name == 'Suspicious Attachment' for s in result.signals)
    print('  PASS  suspicious attachment flagged')


def test_urgency_language_detected():
    result = score(make_iocs(
        subject='Urgent: Action Required',
        raw_body='Your account is suspended. Verify immediately or it will be permanently closed within 24 hours.',
    ), BAD_DOMAINS)
    assert any('Urgency' in s.name for s in result.signals)
    print('  PASS  urgency language detected')


def test_suspicious_tld_flagged():
    result = score(make_iocs(domains=['login-verify.xyz']), BAD_DOMAINS)
    assert any(s.name == 'Suspicious TLD' for s in result.signals)
    print('  PASS  suspicious TLD flagged')


def test_score_capped_at_100():
    result = score(make_iocs(
        domains=['paypa1-secure-login.xyz', 'login-verify.xyz'],
        suspicious_attachments=['mal.exe'],
        subject='Urgent Urgent Urgent Action Required',
        raw_body='Suspended permanently immediately verify within 24 hours action required.',
        sender='paypal-security@paypa1.com',
    ), BAD_DOMAINS)
    assert result.total <= 100
    print(f'  PASS  score capped at 100 (got {result.total})')


if __name__ == '__main__':
    print('\nRunning tests...\n')
    test_clean_email_scores_zero()
    test_ioc_feed_match_scores_high()
    test_phishing_verdict_threshold()
    test_suspicious_attachment_flagged()
    test_urgency_language_detected()
    test_suspicious_tld_flagged()
    test_score_capped_at_100()
    print('\nAll tests passed.\n')
