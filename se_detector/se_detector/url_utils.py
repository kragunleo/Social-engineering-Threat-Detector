from urllib.parse import urlparse
from typing import Dict, List
import re

SHORTENER_DOMAINS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
    'cutt.ly', 'tiny.one', 'rebrand.ly', 'bit.do'
}
SUSPICIOUS_TLDS = {
    'ru', 'cn', 'zip', 'mov', 'xyz', 'top'
}


def _hostname_from_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ''
        return host.lower()
    except Exception:
        return ''


def _is_ip_address(hostname: str) -> bool:
    # IPv4 simple check; IPv6 if ':' in host
    if not hostname:
        return False
    if ':' in hostname:
        return True  # treat any IPv6 literal as IP
    m = re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", hostname)
    if not m:
        return False
    parts = [int(p) for p in hostname.split('.')]
    return all(0 <= p <= 255 for p in parts)


def _tld_of(hostname: str) -> str:
    if not hostname:
        return ''
    pieces = hostname.split('.')
    return pieces[-1] if pieces else ''


def _is_shortener(hostname: str) -> bool:
    if not hostname:
        return False
    return any(hostname == d or hostname.endswith('.' + d) for d in SHORTENER_DOMAINS)


def analyze_urls(urls: List[str]) -> Dict:
    """Return aggregate URL safety indicators for scoring.

    The result includes counts for shorteners, suspicious TLDs, punycode, non-ascii hosts,
    raw IP addresses, and occurrences of '@' indicating userinfo/obfuscation.
    """
    suspicious_examples: List[str] = []
    shortener_count = 0
    suspicious_tld_count = 0
    punycode_count = 0
    non_ascii_host_count = 0
    ip_address_count = 0
    at_symbol_in_url_count = 0

    for u in urls:
        host = _hostname_from_url(u)
        if not host:
            # still check for '@' in the URL string itself
            if '@' in u:
                at_symbol_in_url_count += 1
                suspicious_examples.append(u)
            continue

        if _is_shortener(host):
            shortener_count += 1
            suspicious_examples.append(u)

        tld = _tld_of(host)
        if tld in SUSPICIOUS_TLDS:
            suspicious_tld_count += 1
            suspicious_examples.append(u)

        if host.startswith('xn--'):
            punycode_count += 1
            suspicious_examples.append(u)

        if any(ord(ch) > 127 for ch in host):
            non_ascii_host_count += 1
            suspicious_examples.append(u)

        if _is_ip_address(host):
            ip_address_count += 1
            suspicious_examples.append(u)

        # '@' may indicate userinfo or obfuscation
        parsed = urlparse(u)
        if '@' in (parsed.netloc or '') or '@' in (parsed.path or ''):
            at_symbol_in_url_count += 1
            suspicious_examples.append(u)

    return {
        'count': len(urls),
        'shortener_count': shortener_count,
        'suspicious_tld_count': suspicious_tld_count,
        'punycode_count': punycode_count,
        'non_ascii_host_count': non_ascii_host_count,
        'ip_address_count': ip_address_count,
        'at_symbol_in_url_count': at_symbol_in_url_count,
        'suspicious_examples': list(dict.fromkeys(suspicious_examples))[:10],
    }
