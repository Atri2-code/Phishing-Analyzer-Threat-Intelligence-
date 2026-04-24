#!/usr/bin/env python3
"""
analyze.py — Phishing analysis CLI.

Batch-processes .eml files, extracts IOCs, scores threat level,
and generates per-email Markdown reports with an aggregate summary.

Usage:
  python src/analyze.py --input data/samples/           # batch folder
  python src/analyze.py --input data/samples/sample1.eml  # single file
"""
import argparse, os, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from extractor import parse_email
from scorer    import score
from reporter  import generate, VERDICT_LABEL


def load_ioc_feed(feed_dir: str) -> set[str]:
    bad = set()
    feed_path = Path(feed_dir)
    if feed_path.exists():
        for f in feed_path.glob('*.txt'):
            for line in f.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith('#'):
                    bad.add(line.lower())
    return bad


def process_file(eml_path: str, bad_domains: set[str], output_dir: str) -> dict:
    iocs   = parse_email(eml_path)
    threat = score(iocs, bad_domains)
    report = generate(iocs, threat)

    os.makedirs(output_dir, exist_ok=True)
    stem     = Path(eml_path).stem
    out_path = Path(output_dir) / f'{stem}_threat_report.md'
    out_path.write_text(report)

    return {
        'file':    Path(eml_path).name,
        'subject': iocs.subject,
        'sender':  iocs.sender,
        'score':   threat.total,
        'verdict': threat.verdict,
        'signals': len(threat.signals),
        'report':  str(out_path),
    }


def main():
    p = argparse.ArgumentParser(description='Phishing email threat analyzer')
    p.add_argument('--input',    required=True, help='Single .eml file or folder of .eml files')
    p.add_argument('--output',   default='reports/', help='Output directory for reports')
    p.add_argument('--ioc-feed', default='data/ioc_feeds/', help='Folder of IOC feed .txt files')
    a = p.parse_args()

    bad_domains = load_ioc_feed(a.ioc_feed)
    print(f'\nphishing-analyzer')
    print(f'{"─" * 40}')
    print(f'IOC feed: {len(bad_domains)} known-bad domains loaded\n')

    input_path = Path(a.input)
    eml_files  = sorted(input_path.glob('*.eml')) if input_path.is_dir() \
                 else [input_path] if input_path.suffix == '.eml' else []

    if not eml_files:
        print('No .eml files found.')
        sys.exit(1)

    results = []
    for eml in eml_files:
        r = process_file(str(eml), bad_domains, a.output)
        verdict_icon = {'phishing': '🔴', 'suspicious': '🟡', 'clean': '🟢'}[r['verdict']]
        print(f"  {verdict_icon} [{r['score']:>3}/100] {r['file']}")
        print(f"       Subject : {r['subject'][:60]}")
        print(f"       From    : {r['sender']}")
        print(f"       Signals : {r['signals']}  →  Report: {r['report']}")
        print()
        results.append(r)

    # Aggregate summary
    phishing   = sum(1 for r in results if r['verdict'] == 'phishing')
    suspicious = sum(1 for r in results if r['verdict'] == 'suspicious')
    clean      = sum(1 for r in results if r['verdict'] == 'clean')

    print(f'{"─" * 40}')
    print(f'Summary: {len(results)} emails analysed')
    print(f'  🔴 Phishing   : {phishing}')
    print(f'  🟡 Suspicious : {suspicious}')
    print(f'  🟢 Clean      : {clean}')
    print(f'  Reports saved → {a.output}\n')


if __name__ == '__main__':
    main()
