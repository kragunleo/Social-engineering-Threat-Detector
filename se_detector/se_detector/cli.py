import argparse, json, sys
from .core import analyze_text
from .email_parser import parse_email_file


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Social engineering threat detector (heuristic)'
    )
    parser.add_argument('input', nargs='?', help='Text to analyze. If omitted, reads stdin')
    parser.add_argument('--format', choices=['json','human'], default='human', help='Output format')
    parser.add_argument('--threshold', type=float, default=0.5, help='Risk threshold for high risk')
    parser.add_argument('--file', help='Path to a plain text file')
    parser.add_argument('--email-file', help='Path to a .eml email file')
    args = parser.parse_args(argv)

    text = None
    if args.email_file:
        try:
            eml = parse_email_file(args.email_file)
        except Exception as ex:
            print(f"Error reading email file: {ex}", file=sys.stderr)
            sys.exit(2)
        header = f"From: {eml.get('from','')} Subject: {eml.get('subject','')}"
        body = eml.get('text') or eml.get('html_text') or ''
        text = header + "\n\n" + body
    elif args.file:
        with open(args.file, 'r', encoding='utf-8', errors='ignore') as f:
            text = f.read()
    elif args.input is not None:
        text = args.input
    else:
        text = sys.stdin.read()
    result = analyze_text(text)
    if args.format == 'json':
        print(json.dumps(result, indent=2))
    else:
        score = result['score']
        risk = 'HIGH' if score >= args.threshold else 'LOW'
        print(f"Risk: {risk} (score={score:.2f})")
        if result.get('signals'):
            print('Signals:')
            for s in result['signals']:
                print(f" - {s}")
        if result.get('indicators'):
            print('Indicators:')
            for k, v in result['indicators'].items():
                print(f" - {k}: {v}")


if __name__ == '__main__':
    main()
