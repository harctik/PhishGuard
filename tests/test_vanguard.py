"""
Tests for the detector and the local API.
"""

import os
import sys
import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "backend"))

from fastapi.testclient import TestClient

from detector import (
    MAX_URL_LENGTH, calculate_entropy, detect_homoglyphs, extract_lexical_features, evaluate_url,
    ip_of, registrable_domain
)
from main import app

client = TestClient(app, raise_server_exceptions=False)


def test_entropy_zero_and_distinct():
    assert calculate_entropy("") == 0.0
    # Repeating string has low entropy
    low_entropy = calculate_entropy("aaaaaaa")
    assert low_entropy == 0.0

    # Complex random-like string has higher entropy
    high_entropy = calculate_entropy("x8k29a1pl0mz4v")
    assert high_entropy > 3.0


def test_homoglyph_punycode_detection():
    # Legitimate ASCII domain
    clean = detect_homoglyphs("paypal.com")
    assert clean["spoofed"] is False

    # Punycode lookalike (Cyrillic 'a' inside a Latin label)
    puny = detect_homoglyphs("xn--pypal-4ve.com")
    assert puny["is_punycode"] is True
    assert puny["spoofed"] is True

    # Mixed-script Cyrillic 'а' replacing Latin 'a'
    mixed_script = "pаypal.com"
    mixed = detect_homoglyphs(mixed_script)
    assert mixed["has_mixed_script"] is True
    assert mixed["spoofed"] is True


def test_lexical_ip_detection():
    ip_url = "http://192.168.1.1/login/banking"
    features = extract_lexical_features(ip_url)
    assert features["is_ip_host"] is True
    assert "login" in features["keywords_found"]
    assert "banking" in features["keywords_found"]


def test_evaluate_malicious_url():
    # Phishing URL containing brand spoofing, IP host, and credential keywords
    phishing_url = "http://192.168.1.50/paypal-update/secure/verify"
    result = evaluate_url(phishing_url)
    assert result["verdict"] in ["SUSPICIOUS", "MALICIOUS"]
    assert result["risk_score"] >= 50
    assert len(result["reasons"]) > 0


def test_evaluate_clean_url():
    clean_url = "https://github.com/harctik"
    result = evaluate_url(clean_url)
    assert result["verdict"] == "SAFE"
    assert result["risk_score"] < 25


@pytest.mark.parametrize("host", [
    "evilpaypal.com", "paypal.com.evil.net", "paypal-login.com", "paypal.evil.co.uk",
    "paypal.co.com", "paypal.org.uk", "google.co.uk.attacker.com",
])
def test_brand_lookalike_hosts_are_flagged(host):
    result = evaluate_url(f"https://{host}/")
    assert result["features"]["brand_mentions"]
    assert result["risk_score"] >= 40


@pytest.mark.parametrize("host", [
    "paypal.com", "www.paypal.com", "paypal.com.", "google.co.uk", "www.google.co.uk",
    "accounts.google.com", "amazon.in", "amazon.com.au", "WWW.PayPal.COM",
])
def test_brand_own_domains_are_not_flagged(host):
    result = evaluate_url(f"https://{host}/")
    assert result["features"]["brand_mentions"] == []
    assert result["risk_score"] == 0


def test_registrable_domain_and_subdomain_depth():
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("a.b.example.com") == "example.com"
    assert extract_lexical_features("https://a.b.example.co.uk/")["subdomain_count"] == 2
    assert extract_lexical_features("https://a.b.c.example.co.uk/")["subdomain_count"] == 3


@pytest.mark.parametrize("host", [
    "xn--mnchen-3ya.de", "m\u00fcnchen.de", "xn--p1ai.ru",
    "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444",  # a Russian word
    "\u65e5\u672c\u306e\u30b5\u30fc\u30d3\u30b9.jp",  # Japanese: kanji, hiragana, katakana
])
def test_ordinary_international_domain_scores_low(host):
    result = evaluate_url(f"https://{host}/")
    assert result["homoglyph_analysis"]["is_idn"] is True
    assert result["homoglyph_analysis"]["spoofed"] is False
    assert (result["risk_score"], result["verdict"]) == (15, "SAFE")


@pytest.mark.parametrize("host, brand", [
    ("xn--pypal-4ve.com", "paypal"),
    ("p\u0430ypal.com", "paypal"),  # mixed Latin and Cyrillic
    ("xn--80ak6aa92e.com", "apple"),  # wholly Cyrillic, as punycode
    ("\u0430\u0440\u0440\u04cf\u0435.com", "apple"),
    ("p\u00e0ypal.com", "paypal"),  # accented Latin
    ("paypa1.com", "paypal"),  # digit one for the letter l
    ("app1e.com", "apple"),
    ("g00gle.com", "google"),
    ("micr0soft.com", "microsoft"),
    ("netf1ix.com", "netflix"),
    ("login.paypa1.com", "paypal"),
])
def test_lookalike_of_a_brand_warns(host, brand):
    result = evaluate_url(f"https://{host}/")
    assert result["homoglyph_analysis"]["imitates"] == [brand]
    assert result["homoglyph_analysis"]["spoofed"] is True
    assert (result["risk_score"], result["verdict"], result["warn"]) == (60, "MALICIOUS", True)
    assert result["homoglyph_analysis"]["swaps"]


@pytest.mark.parametrize("host", [
    "ex\u0430mple.com",  # mixed Latin and Cyrillic, no brand
    "\u0441\u043e\u0441\u043e.com",  # wholly Cyrillic lookalike of "coco"
    "xn--!!!.com",  # punycode that does not decode
])
def test_other_lookalikes_score_45_and_still_warn(host):
    result = evaluate_url(f"https://{host}/")
    assert result["homoglyph_analysis"]["spoofed"] is True
    assert (result["risk_score"], result["verdict"], result["warn"]) == (45, "SUSPICIOUS", True)


def test_swapped_characters_are_named():
    swap = evaluate_url("https://xn--pypal-4ve.com/")["homoglyph_analysis"]["swaps"][0]
    assert swap == {
        "label": 0, "index": 1, "char": "\u0430", "codepoint": "U+0430",
        "name": "CYRILLIC SMALL LETTER A", "looks_like": "a"
    }
    digit = evaluate_url("https://paypa1.com/")["homoglyph_analysis"]["swaps"]
    assert [(s["char"], s["looks_like"]) for s in digit] == [("1", "l")]


@pytest.mark.parametrize("url", [
    "https://www.googleapis.com/", "https://storage.googleapis.com/x", "https://s3.amazonaws.com/",
    "https://lh3.googleusercontent.com/", "https://login.microsoftonline.com/",
    "https://www.paypalobjects.com/", "https://www.purchase.com/", "https://www.pineapple.com/",
    "https://amazonas.am.gov.br/", "https://blog.google/", "https://paypal1.example.net/x",
    "https://paypal.me/someone", "https://www.amazon.jobs/", "https://research.google.org/",
])
def test_words_and_brand_run_domains_are_left_alone(url):
    result = evaluate_url(url)
    if "paypal1" not in url:
        assert (result["risk_score"], result["warn"]) == (0, False)
    else:  # a brand name followed by a digit is still a brand mention
        assert result["features"]["brand_mentions"] == ["paypal"]


@pytest.mark.parametrize("host", [
    "apple-login.com", "appleid-help.com", "secureapple.net", "chasebank-secure.com",
    "amazon-account.example", "my.chase.example.org",
])
def test_word_brands_are_flagged_as_words(host):
    assert evaluate_url(f"https://{host}/")["features"]["brand_mentions"]


def test_brand_run_domain_does_not_excuse_another_brand():
    result = evaluate_url("https://paypal-login.s3.amazonaws.com/")
    assert result["features"]["brand_mentions"] == ["paypal"]


@pytest.mark.parametrize("url", [
    "https://example.com/?email=a@b.com", "https://example.com/@user", "https://example.com/#a@b",
])
def test_at_sign_outside_userinfo_is_ignored(url):
    assert evaluate_url(url)["risk_score"] == 0


def test_at_sign_before_the_host_is_flagged():
    result = evaluate_url("https://paypal.com@evil.example/")
    assert [m["rule"] for m in result["matches"]] == ["at"]
    assert result["hostname"] == "evil.example"
    assert result["parts"]["userinfo"] == "paypal.com"


def test_backslash_is_read_as_a_slash():
    assert evaluate_url("https://evil.example\\@paypal.com/")["hostname"] == "evil.example"


@pytest.mark.parametrize("host, address", [
    ("192.168.1.1", "192.168.1.1"),
    ("2130706433", "127.0.0.1"),
    ("0x7f000001", "127.0.0.1"),
    ("0177.0.0.1", "127.0.0.1"),
    ("127.1", "127.0.0.1"),
    ("%31%32%37.0.0.1", "127.0.0.1"),
    ("[::1]", "::1"),
    ("[2001:db8::1]:8080", "2001:db8::1"),
    ("[::ffff:192.0.2.1]", "::ffff:192.0.2.1"),
])
def test_ip_addresses_in_any_notation_are_recognised(host, address):
    result = evaluate_url(f"https://{host}/")
    assert result["features"]["is_ip_host"] is True
    assert result["risk_score"] == 35
    assert ip_of(result["hostname"]) == ip_of(address)


@pytest.mark.parametrize("host", ["999.999.999.999", "1.2.3.4.5", "09.example.com", "123.example.com"])
def test_names_that_only_look_numeric_are_not_addresses(host):
    assert evaluate_url(f"https://{host}/")["features"]["is_ip_host"] is False


@pytest.mark.parametrize("url", [
    "hello world", "ftp://example.com/", "mailto:a@b.com", "javascript:alert(1)",
    "http://example.com:99999/", "http://example.com:abc/", "http://a<b.com/", "http://[nonsense]/",
])
def test_text_that_is_not_a_web_address_is_refused(url):
    with pytest.raises(ValueError):
        evaluate_url(url)


def test_points_and_reasons_agree_with_the_score():
    result = evaluate_url("http://paypal.account-check.xyz/signin/verify")
    assert [(m["rule"], m["points"]) for m in result["matches"]] == [
        ("brand", 40), ("tld", 20), ("words", 20), ("http", 10)
    ]
    assert result["reasons"] == [m["reason"] for m in result["matches"]]
    assert result["risk_score"] == 90


def test_address_parts():
    parts = evaluate_url("www.example.co.uk:8443/a?b=1#c")["parts"]
    assert parts["scheme_assumed"] is True
    assert [(label["text"], label["role"]) for label in parts["labels"]] == [
        ("www", "subdomain"), ("example", "domain"), ("co", "suffix"), ("uk", "suffix")
    ]
    assert (parts["port"], parts["path"], parts["query"], parts["fragment"]) == (8443, "/a", "b=1", "c")


@pytest.mark.parametrize("url", ["http://[abc", "http://abc]/", "http://", "https:///path", "//["])
def test_malformed_url_returns_400(url):
    response = client.post("/scan", json={"url": url})
    assert response.status_code == 400


@pytest.mark.parametrize("route, body", [
    ("/scan", rb'{"url": "http://\ud800.com"}'), ("/scan/bulk", rb'{"urls": ["http://\ud800.com"]}')
])
def test_lone_surrogate_returns_400(route, body):
    response = client.post(route, content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 400


def test_uppercase_scheme_is_recognised():
    features = extract_lexical_features("HTTPS://example.com/")
    assert features["hostname"] == "example.com"
    assert features["uses_https"] is True


def test_bulk_malformed_item_is_unknown_not_fatal():
    response = client.post("/scan/bulk", json={"urls": ["https://example.com", "http://[abc"]})
    assert response.status_code == 200
    assert [item["verdict"] for item in response.json()] == ["SAFE", "UNKNOWN"]
    assert response.json()[1]["risk_score"] is None


def test_bulk_count_limit():
    assert client.post("/scan/bulk", json={"urls": ["https://a.com"] * 100}).status_code == 200
    assert client.post("/scan/bulk", json={"urls": ["https://a.com"] * 101}).status_code == 400


@pytest.mark.parametrize("route, wrap", [("/scan", lambda u: {"url": u}), ("/scan/bulk", lambda u: {"urls": [u]})])
def test_url_length_limit(route, wrap):
    base = "https://a.com/"
    at_limit = base + "x" * (MAX_URL_LENGTH - len(base))
    assert client.post(route, json=wrap(at_limit)).status_code == 200
    assert client.post(route, json=wrap(at_limit + "x")).status_code == 400


@pytest.mark.parametrize("origin", [
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
    "moz-extension://12345678-1234-1234-1234-123456789abc",
    "http://localhost:8000", "http://127.0.0.1:5173", "http://[::1]:3000",
])
def test_cors_allows_extension_and_local_origins(origin):
    headers = {"Origin": origin, "Access-Control-Request-Method": "POST",
               "Access-Control-Request-Headers": "content-type"}
    preflight = client.options("/scan", headers=headers)
    assert preflight.status_code == 200
    assert preflight.headers["access-control-allow-origin"] == origin
    assert "access-control-allow-credentials" not in preflight.headers


@pytest.mark.parametrize("origin", [
    "https://evil.example", "http://localhost.evil.example", "http://127.0.0.1.evil.example",
    "https://evil.example/http://localhost", "null", "chrome-extension://short",
])
def test_cors_refuses_other_origins(origin):
    headers = {"Origin": origin, "Access-Control-Request-Method": "POST"}
    assert client.options("/scan", headers=headers).status_code == 400
    response = client.post("/scan", json={"url": "https://a.com"}, headers={"Origin": origin})
    assert "access-control-allow-origin" not in response.headers
