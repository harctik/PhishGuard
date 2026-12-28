"""
Vanguard detection engine.

Scores a web address against ten fixed rules, using only the text of the address. Nothing is
fetched or looked up. The module imports only the standard library, so the same file runs
behind the API and, through Pyodide, inside the project page.
"""

import ipaddress
import math
import re
import unicodedata
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlsplit

# Brands whose names are commonly imitated
TARGET_BRANDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "netflix",
    "chase", "wellsfargo", "bankofamerica", "binance", "coinbase"
]

# These are also parts of ordinary words ("pineapple", "purchase", "amazonas"), so they only
# count as a whole word, on their own or joined to one of the words below ("appleid").
WORD_BRANDS = {"apple", "amazon", "chase"}
_JOINED = (
    "(?:account|accounts|auth|bank|banking|billing|help|icloud|id|login|online|pay|prime|secure|"
    "security|service|signin|store|support|update|verify|wallet)"
)

# Domains a brand runs that contain its name. A short built-in list; ownership is not looked up.
BRAND_OWNED_DOMAINS = {
    "amazon": {"amazon.jobs", "amazon.science", "media-amazon.com", "ssl-images-amazon.com"},
    "apple": {"apple-cloudkit.com", "apple.news", "cdn-apple.com"},
    "google": {
        "google.dev", "google.org", "google-analytics.com", "googleadservices.com", "googleapis.com",
        "googlesyndication.com", "googletagmanager.com", "googleusercontent.com", "googlevideo.com"
    },
    "microsoft": {"microsoftonline.com"},
    "paypal": {"paypal.me", "paypalobjects.com"}
}

# Words commonly used in sign-in phishing paths
AUTH_KEYWORDS = [
    "login", "signin", "verify", "secure", "update", "banking",
    "account", "password", "credential", "auth", "wallet", "recover"
]

# Endings often used for throwaway phishing sites
HIGH_RISK_TLDS = {
    ".xyz", ".top", ".buzz", ".club", ".work", ".cfd", ".sbs", ".cam"
}

# Longest address the API will score
MAX_URL_LENGTH = 8192

MALICIOUS_AT = 60
SUSPICIOUS_AT = 25
ENTROPY_LIMIT = 4.2

# Every rule in the order it is applied. "lookalike" scores the higher figure when the
# characters spell a listed brand, and the lower one otherwise.
RULES = [
    {"rule": "lookalike", "title": "Lookalike characters", "points": 45, "brand_points": 60},
    {"rule": "idn", "title": "Internationalised name", "points": 15},
    {"rule": "brand", "title": "Brand name", "points": 40},
    {"rule": "ip", "title": "IP address", "points": 35},
    {"rule": "at", "title": "At sign", "points": 30},
    {"rule": "tld", "title": "Risky ending", "points": 20},
    {"rule": "words", "title": "Sign-in words", "points": 20},
    {"rule": "entropy", "title": "Random-looking host", "points": 20},
    {"rule": "depth", "title": "Deep subdomains", "points": 15},
    {"rule": "http", "title": "No HTTPS", "points": 10},
]

# Common two-part public suffixes. This is not the full Public Suffix List.
# A brand name directly in front of a "co." or "com." ending here counts as the brand's own domain.
BRAND_TWO_PART_SUFFIXES = {
    "co.uk", "co.in", "co.jp", "co.kr", "co.nz", "co.za", "co.id", "co.il", "co.th", "co.cr",
    "co.ke", "com.au", "com.br", "com.cn", "com.hk", "com.sg", "com.mx", "com.ar", "com.tr",
    "com.tw", "com.my", "com.ph", "com.pk", "com.sa", "com.eg", "com.co", "com.pe", "com.vn",
    "com.ng", "com.ua", "com.bd"
}
TWO_PART_SUFFIXES = BRAND_TWO_PART_SUFFIXES | {
    "org.uk", "me.uk", "ac.uk", "gov.uk", "net.au", "org.au", "edu.au", "gov.au", "net.in",
    "org.in", "ac.in", "gov.in", "or.jp", "ne.jp", "ac.jp", "or.kr", "org.nz", "org.za",
    "net.br", "org.br", "gov.br", "net.cn", "org.cn", "gov.cn", "org.hk", "edu.sg"
}
# Endings on which "<brand>.<ending>" is accepted. Ownership is not verified.
BRAND_SUFFIXES = BRAND_TWO_PART_SUFFIXES | {
    "com", "de", "fr", "it", "es", "nl", "ca", "in", "ie", "at", "be", "ch", "se", "pl"
}

# Non-Latin (and unusual Latin) letters that pass for an ASCII letter
CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
    "ѕ": "s", "і": "i", "ј": "j", "һ": "h", "ӏ": "l", "ԁ": "d",
    "ԛ": "q", "ԝ": "w", "α": "a", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "ı": "i", "ɑ": "a",
    "ɡ": "g"
})
# The stricter subset used to flag a label written wholly in lookalike Cyrillic or Greek letters
WHOLE_LABEL_CONFUSABLES = set(
    "аеорсухѕіјһӏԁԛԝο"
)
CJK_SCRIPTS = ("CJK", "HIRAGANA", "KATAKANA", "HANGUL", "BOPOMOFO", "IDEOGRAPHIC")

# Digits used in place of letters. "1" stands for either "l" or "i", so both are tried.
DIGIT_SWAPS = [
    str.maketrans("013457", "oleast"),
    str.maketrans("013457", "oieast"),
]

# Schemes that are not web pages, typed without "//"
_OTHER_SCHEMES = re.compile(r"^(?:mailto|javascript|data|tel|file|about|chrome|blob):", re.IGNORECASE)
_ANY_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_BAD_HOST_CHARS = re.compile(r"[\s\x00-\x1f\x7f<>\\^|\"'`{}%#/?@\[\]]")


def registrable_domain(hostname: str) -> str:
    """Returns the registrable part of a hostname, e.g. 'google.co.uk' for 'www.google.co.uk'."""
    labels = hostname.split(".")
    size = 3 if ".".join(labels[-2:]) in TWO_PART_SUFFIXES else 2
    return ".".join(labels[-size:])


def is_brand_domain(hostname: str, brand: str) -> bool:
    """True when the registrable domain is the brand's own, as far as the built-in lists know."""
    domain = registrable_domain(hostname)
    name, _, suffix = domain.partition(".")
    return (name == brand and suffix in BRAND_SUFFIXES) or domain in BRAND_OWNED_DOMAINS.get(brand, ())


def _decode_label(label: str) -> Optional[str]:
    """Returns the Unicode form of a hostname label, or None for broken punycode."""
    if label.startswith("xn--"):
        try:
            label = label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError, IndexError, OverflowError):
            return None
        if not label or label.isascii():
            return None
    return unicodedata.normalize("NFKC", label).lower()


def _scripts(label: str) -> set:
    """Names the writing systems used by the letters in a label."""
    found = set()
    for char in label:
        if char.isalpha():
            script = unicodedata.name(char, "UNKNOWN").split()[0]
            found.add("CJK" if script.startswith(CJK_SCRIPTS) else script)
    return found


def _brands_in(label: str) -> set:
    """Listed brand names that appear in a label."""
    found = set()
    words = re.split(r"[\W\d_]+", label)
    for brand in TARGET_BRANDS:
        if brand not in WORD_BRANDS:
            if brand in label:
                found.add(brand)
        elif any(re.fullmatch(f"{_JOINED}*{brand}{_JOINED}*", word) for word in words):
            found.add(brand)
    return found


def _plain_letters(label: str) -> str:
    """Swaps lookalike letters for ASCII ones and removes accents."""
    decomposed = unicodedata.normalize("NFKD", label.translate(CONFUSABLES))
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def _imitated_brands(label: str) -> set:
    """Brand names that only appear once lookalike letters, accents or digits are read as letters."""
    plain = _plain_letters(label)
    readings = [plain] + [plain.translate(table) for table in DIGIT_SWAPS]
    seen = _brands_in(label)
    return {brand for reading in readings for brand in _brands_in(reading)} - seen


def _swapped_characters(index: int, label: str, imitated: set) -> List[Dict[str, Any]]:
    """The characters in a flagged label that are not the ordinary letters they look like."""
    swaps = []
    digit_table = DIGIT_SWAPS[0]
    for table in DIGIT_SWAPS:
        if imitated & _brands_in(_plain_letters(label).translate(table)):
            digit_table = table
            break
    for position, char in enumerate(label):
        if char.isascii():
            if not (imitated and char.isdigit()):
                continue
            looks_like = char.translate(digit_table)
            if looks_like == char:
                continue
        else:
            looks_like = _plain_letters(char)
            if not looks_like.isascii():
                looks_like = ""
        swaps.append({
            "label": index,
            "index": position,
            "char": char,
            "codepoint": f"U+{ord(char):04X}",
            "name": unicodedata.name(char, "UNNAMED CHARACTER"),
            "looks_like": looks_like
        })
    return swaps


def calculate_entropy(text: str) -> float:
    """Computes the Shannon entropy of a string, in bits per character."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    text_len = len(text)
    for count in freq.values():
        p = count / text_len
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_homoglyphs(domain: str) -> Dict[str, Any]:
    """
    Inspects a hostname for lookalike characters, decoding punycode labels first.

    'spoofed' is set only for lookalike patterns: Latin, Cyrillic, Greek or other scripts mixed
    in one label (Latin with CJK is allowed), a label made entirely of Latin-lookalike Cyrillic
    or Greek letters, a label that spells a listed brand with lookalike letters, accents or
    digits, or punycode that does not decode. Other internationalised names set only 'is_idn'.
    """
    labels = domain.lower().split(".")
    is_punycode = any(label.startswith("xn--") for label in labels)
    non_ascii_count = sum(1 for char in domain if ord(char) > 127)

    mixed = False
    lookalike = False
    imitated: set = set()
    swaps: List[Dict[str, Any]] = []
    for index, raw in enumerate(labels):
        label = _decode_label(raw)
        if label is None:
            lookalike = True
            continue
        brands = _imitated_brands(label)
        brands = {brand for brand in brands if not is_brand_domain(domain.lower(), brand)}
        imitated |= brands

        flagged = bool(brands)
        if not (raw.isascii() and not raw.startswith("xn--")):
            scripts = _scripts(label)
            if len(scripts) > 1 and scripts != {"LATIN", "CJK"}:
                mixed = True
                flagged = True
            letters = [char for char in label if char.isalpha()]
            if letters and all(char in WHOLE_LABEL_CONFUSABLES for char in letters):
                lookalike = True
                flagged = True
        if flagged:
            swaps.extend(_swapped_characters(index, label, brands))

    return {
        "is_punycode": is_punycode,
        "is_idn": is_punycode or non_ascii_count > 0,
        "has_mixed_script": mixed,
        "non_ascii_count": non_ascii_count,
        "imitates": sorted(imitated),
        "swaps": swaps,
        "spoofed": mixed or lookalike or bool(imitated)
    }


def _ipv4_number(part: str) -> Optional[int]:
    """One dot-separated piece of an IPv4 address, written in decimal, octal (0..) or hex (0x..)."""
    if part[:2].lower() == "0x":
        digits, base = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        digits, base = part[1:], 8
    else:
        digits, base = part, 10
    if not part or any(char not in "0123456789abcdef"[:base] for char in digits.lower()):
        return None
    return int(digits, base) if digits else 0


def ip_of(hostname: str) -> Optional[str]:
    """
    The IP address a hostname stands for, or None if it is a name.

    Browsers read "2130706433", "0x7f000001" and "0177.0.0.1" as 127.0.0.1, so those count.
    """
    hostname = unicodedata.normalize("NFKC", hostname)
    if ":" in hostname:
        try:
            return str(ipaddress.IPv6Address(hostname.split("%")[0]))
        except ValueError:
            return None
    pieces = hostname.split(".")
    if len(pieces) > 4 or any(len(piece) > 32 for piece in pieces):
        return None
    numbers = [_ipv4_number(piece) for piece in pieces]
    if any(number is None for number in numbers):
        return None
    if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = numbers[-1] + sum(number * 256 ** (3 - i) for i, number in enumerate(numbers[:-1]))
    return str(ipaddress.IPv4Address(value))


def _split(url: str):
    """
    Parses an address the way a browser would reach it. Returns (address with a scheme, parts,
    hostname, whether the scheme was assumed). Raises ValueError if it is not a web address.
    """
    lowered = url.lower()
    assumed = not lowered.startswith(("http://", "https://"))
    if assumed:
        if _ANY_SCHEME.match(url) or _OTHER_SCHEMES.match(url):
            raise ValueError("Only http and https addresses can be scored")
        url = "http://" + url

    # Browsers treat "\" as "/" in web addresses
    parsed = urlsplit(url.replace("\\", "/"))
    hostname = parsed.hostname or ""
    if "%" in hostname and ":" not in hostname:
        hostname = unquote(hostname).lower()
    hostname = hostname.rstrip(".")
    if not hostname:
        raise ValueError("URL has no hostname")
    parsed.port  # raises ValueError for a port that is not a number in range

    hostport = parsed.netloc.rpartition("@")[2]
    if "[" in hostport or "]" in hostport:
        ipaddress.IPv6Address(hostname.split("%")[0])  # raises ValueError
    elif _BAD_HOST_CHARS.search(hostname) or ":" in hostname:
        raise ValueError("Hostname contains characters that are not allowed")
    return url, parsed, hostname, assumed


def extract_lexical_features(url: str) -> Dict[str, Any]:
    """Extracts structural and lexical indicators from a URL. Raises ValueError if it cannot be parsed."""
    url, parsed, hostname, _ = _split(url)
    path = parsed.path.lower()
    query = parsed.query.lower()
    is_ip = ip_of(hostname) is not None

    # Subdomain depth
    subdomain_count = 0
    if not is_ip:
        subdomain_count = len(hostname.split(".")) - len(registrable_domain(hostname).split("."))

    # Sign-in words
    keywords_found = [kw for kw in AUTH_KEYWORDS if kw in path or kw in query]

    # Brand names used by a domain that is not the brand's. The last label is left out:
    # endings such as ".google" belong to the brand itself.
    brand_mentions: List[str] = []
    if not is_ip:
        labels = [_decode_label(label) or label for label in hostname.split(".")]
        named = set()
        for label in labels[:-1] or labels:
            named |= _brands_in(label)
        brand_mentions = [b for b in TARGET_BRANDS if b in named and not is_brand_domain(hostname, b)]

    return {
        "hostname": hostname,
        "url_length": len(url),
        "is_ip_host": is_ip,
        "subdomain_count": subdomain_count,
        "keywords_found": keywords_found,
        "brand_mentions": brand_mentions,
        "has_risky_tld": not is_ip and any(hostname.endswith(tld) for tld in HIGH_RISK_TLDS),
        "uses_https": parsed.scheme == "https",
        # Only an "@" before the hostname changes where the browser goes
        "has_at_symbol": "@" in parsed.netloc
    }


def address_parts(url: str) -> Dict[str, Any]:
    """The address cut into the pieces a browser sees, for display."""
    _, parsed, hostname, assumed = _split(url)
    if ip_of(hostname) is not None:
        labels = [{"raw": hostname, "text": hostname, "role": "domain"}]
    else:
        pieces = hostname.split(".")
        first = max(len(pieces) - len(registrable_domain(hostname).split(".")), 0)
        labels = [
            {
                "raw": piece,
                "text": _decode_label(piece) or piece,
                "role": "subdomain" if i < first else "domain" if i == first else "suffix"
            }
            for i, piece in enumerate(pieces)
        ]
    return {
        "scheme": parsed.scheme,
        "scheme_assumed": assumed,
        "userinfo": parsed.netloc.rpartition("@")[0] if "@" in parsed.netloc else None,
        "labels": labels,
        "port": parsed.port,
        "path": parsed.path,
        "query": parsed.query,
        "fragment": parsed.fragment
    }


def evaluate_url(url: str) -> Dict[str, Any]:
    """
    Scores an address from 0 to 100 and names the rules that matched. Raises ValueError if the
    text is not a web address.

    'reasons' holds one fixed sentence per matched rule. 'matches' holds the same rules with
    their points, a plain-language explanation and the part of the address they look at.
    'warn' is true when the extension should draw its warning bar.
    """
    features = extract_lexical_features(url)
    hostname = features["hostname"]
    domain = hostname if features["is_ip_host"] else registrable_domain(hostname)
    entropy = calculate_entropy(hostname)
    homoglyphs = detect_homoglyphs("" if features["is_ip_host"] else hostname)
    parts = address_parts(url)

    matches: List[Dict[str, Any]] = []
    titles = {rule["rule"]: rule for rule in RULES}

    def match(rule: str, part: str, reason: str, detail: str, points: Optional[int] = None) -> None:
        matches.append({
            "rule": rule,
            "title": titles[rule]["title"],
            "points": titles[rule]["points"] if points is None else points,
            "part": part,
            "reason": reason,
            "detail": detail
        })

    if homoglyphs["imitates"]:
        names = ", ".join(homoglyphs["imitates"])
        match(
            "lookalike", "host",
            f"Lookalike characters spell a brand name: {names}",
            f"Some characters only look like the letters of “{names}”.",
            titles["lookalike"]["brand_points"]
        )
    elif homoglyphs["spoofed"]:
        match(
            "lookalike", "host",
            "Punycode or non-ASCII homoglyph character spoofing detected",
            "The name mixes alphabets, or uses letters that pass for Latin ones, so it can be "
            "mistaken for a different name."
        )
    elif homoglyphs["is_idn"]:
        match(
            "idn", "host",
            "Internationalised domain name (no lookalike pattern recognised)",
            "The name uses non-Latin or accented letters. That is normal in many languages; "
            "check it is the one you meant."
        )

    if features["is_ip_host"]:
        match(
            "ip", "host",
            "Raw IP address used instead of legitimate registered domain",
            "The site is given as a number, not a name, so there is no name to recognise."
        )

    if features["brand_mentions"]:
        names = ", ".join(features["brand_mentions"])
        match(
            "brand", "host",
            f"Targeted brand spoofing detected: {names}",
            f"The name includes “{names}”, but {domain} is not a domain this tool "
            "recognises as that brand's."
        )

    if features["has_at_symbol"]:
        match(
            "at", "userinfo",
            "Embedded '@' credential character in URL",
            f"The browser ignores everything before the @. The site you would reach is {hostname}."
        )

    if features["has_risky_tld"]:
        ending = "." + hostname.rsplit(".", 1)[-1]
        match(
            "tld", "suffix",
            "Domain registered under high-risk phishing TLD",
            f"The ending {ending} is on this tool's list of endings often used for throwaway sites."
        )

    if len(features["keywords_found"]) >= 2:
        words = ", ".join(features["keywords_found"])
        match(
            "words", "path",
            f"Multiple credential-harvesting keywords found: {words}",
            f"The path or query uses sign-in words: {words}."
        )

    if entropy > ENTROPY_LIMIT:
        match(
            "entropy", "host",
            f"High domain entropy ({entropy}) indicates algorithmic domain generation (DGA)",
            "The name looks like random characters, as machine-generated domains often do."
        )

    if features["subdomain_count"] >= 3:
        levels = features["subdomain_count"]
        match(
            "depth", "subdomain",
            f"Excessive subdomain depth ({levels} levels)",
            f"{levels} names sit in front of the real domain, {domain}. Long chains can hide it."
        )

    if not features["uses_https"]:
        assumed = " No https:// was given, so plain http is assumed." if parts["scheme_assumed"] else ""
        match(
            "http", "scheme",
            "Unencrypted HTTP transmission",
            "The connection is not encrypted, so anything typed can be read on the way." + assumed
        )

    # Clamp score to [0, 100]
    score = min(100, sum(item["points"] for item in matches))

    if score >= MALICIOUS_AT:
        verdict = "MALICIOUS"
    elif score >= SUSPICIOUS_AT:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {
        "url": url,
        "hostname": hostname,
        "domain": domain,
        "risk_score": score,
        "verdict": verdict,
        "warn": score >= MALICIOUS_AT or homoglyphs["spoofed"],
        "entropy": entropy,
        "reasons": [item["reason"] for item in matches],
        "matches": matches,
        "parts": parts,
        "features": features,
        "homoglyph_analysis": homoglyphs
    }
