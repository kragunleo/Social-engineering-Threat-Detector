from typing import Dict, Optional
from email import policy
from email.parser import BytesParser
from email.header import decode_header, make_header
from html.parser import HTMLParser


class _HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self._texts = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self._skip = True

    def handle_endtag(self, tag):
        if tag in ('script', 'style'):
            self._skip = False
        if tag in ('p', 'br', 'div', 'li'):
            self._texts.append('\n')

    def handle_data(self, data):
        if not self._skip and data:
            self._texts.append(data)

    def get_text(self) -> str:
        text = ''.join(self._texts)
        # normalize whitespace
        return '\n'.join(line.strip() for line in text.splitlines() if line.strip())


def _html_to_text(html: str) -> str:
    parser = _HTMLTextExtractor()
    parser.feed(html)
    return parser.get_text()


def _decode_header_value(value: Optional[str]) -> str:
    if not value:
        return ''
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def parse_email_file(path: str) -> Dict:
    """Parse a .eml file and return headers and text content.

    Returns keys: subject, from, to, text, html_text, attachments_count
    """
    with open(path, 'rb') as f:
        data = f.read()
    msg = BytesParser(policy=policy.default).parsebytes(data)

    subject = _decode_header_value(msg['Subject'])
    from_ = _decode_header_value(msg['From'])
    to = _decode_header_value(msg['To'])

    attachments_count = 0
    text_parts = []
    html_text_parts = []

    if msg.is_multipart():
        for part in msg.walk():
            # Skip container parts
            if part.is_multipart():
                continue
            content_disposition = (part.get_content_disposition() or '').lower()
            filename = part.get_filename()
            if content_disposition == 'attachment' or filename:
                attachments_count += 1
                continue
            ctype = part.get_content_type()
            try:
                if ctype == 'text/plain':
                    text_parts.append(part.get_content())
                elif ctype == 'text/html':
                    html_text_parts.append(_html_to_text(part.get_content()))
            except Exception:
                # ignore decode errors for robustness
                continue
    else:
        ctype = msg.get_content_type()
        try:
            if ctype == 'text/plain':
                text_parts.append(msg.get_content())
            elif ctype == 'text/html':
                html_text_parts.append(_html_to_text(msg.get_content()))
        except Exception:
            pass

    text = '\n'.join(tp for tp in text_parts if tp).strip()
    html_text = '\n'.join(tp for tp in html_text_parts if tp).strip()

    return {
        'subject': subject,
        'from': from_,
        'to': to,
        'text': text,
        'html_text': html_text,
        'attachments_count': attachments_count,
    }
