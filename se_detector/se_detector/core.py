import re
from typing import Dict, List
from .url_utils import analyze_urls

URGENT_PATTERNS = [
    r"urgent", r"immediately", r"asap", r"now", r"24 hours", r"final notice",
    r"account.*suspend", r"verify.*account", r"password.*reset", r"confirm.*identity",
]
AUTHORITY_PATTERNS = [
    r"ceo|cto|cfo|hr|it support|help ?desk|security team|bank|irs|revenue service",
]
FINANCIAL_PATTERNS = [
    r"gift ?card|wire transfer|bitcoin|crypto|bank details|routing number|invoice|payment",
]
ATTACHMENT_PATTERNS = [r"attachment|attached|document|pdf|invoice|statement"]
CREDENTIAL_PATTERNS = [r"login|password|one-time code|otp|2fa|mfa|security code"]

URL_REGEX = re.compile(r"https?://[\w.-]+(?:/[\w./?%&=+#-]*)?", re.IGNORECASE)
EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def extract_urls(text: str) -> List[str]:
    return list(dict.fromkeys(URL_REGEX.findall(text)))


def extract_emails(text: str) -> List[str]:
    return list(dict.fromkeys(EMAIL_REGEX.findall(text)))


def analyze_text(text: str) -> Dict:
    lowered = text.lower()
    signals: List[str] = []
    score = 0.0

    def add(patterns, label, weight):
        nonlocal score
        for p in patterns:
            if re.search(p, lowered):
                signals.append(label + f" (pattern: {p})")
                score += weight
                break

    add(URGENT_PATTERNS, 'Urgency', 0.25)
    add(AUTHORITY_PATTERNS, 'Authority impersonation', 0.2)
    add(FINANCIAL_PATTERNS, 'Financial request', 0.2)
    add(ATTACHMENT_PATTERNS, 'Attachment mention', 0.1)
    add(CREDENTIAL_PATTERNS, 'Credential request', 0.25)

    urls = extract_urls(text)
    emails = extract_emails(text)
    url_analysis = analyze_urls(urls)
    if url_analysis['shortener_count'] > 0:
        signals.append(f"URL shortener detected ({url_analysis['shortener_count']})")
        score += 0.1
    if url_analysis['suspicious_tld_count'] > 0:
        signals.append(f"Suspicious TLDs in URLs ({url_analysis['suspicious_tld_count']})")
        score += min(0.1, 0.05 * url_analysis['suspicious_tld_count'])
    if (url_analysis['punycode_count'] + url_analysis['non_ascii_host_count']) > 0:
        signals.append('Potential homograph risk in hostname')
        score += 0.15
    if url_analysis['ip_address_count'] > 0:
        signals.append('URL uses raw IP address')
        score += 0.1
    if url_analysis['at_symbol_in_url_count'] > 0:
        signals.append('URL contains "@" userinfo or obfuscation')
        score += 0.05

    # Heuristic: authority role using free webmail domain
    if re.search(r'(ceo|cto|cfo|support|help ?desk).+@gmail\.com', lowered):
        signals.append('Authority role using free webmail domain')
        score += 0.15

    # Normalize score to [0,1]
    score = min(1.0, score)

    indicators = {
        'url_count': len(urls),
        'email_count': len(emails),
        'urls': urls[:10],
        'emails': emails[:10],
        'url_analysis': url_analysis,
    }
    return {
        'score': round(score, 3),
        'signals': signals,
        'indicators': indicators,
    }
