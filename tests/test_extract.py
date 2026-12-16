import base64

import pytest

from ioc_triage.extract import decode_email, extract_iocs, is_public_ip, refang
from ioc_triage.models import IOCType

MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def values(text, kind, **kwargs):
    return [i.value for i in extract_iocs(text, **kwargs) if i.type is kind]


@pytest.mark.parametrize(
    ("defanged", "expected"),
    [
        ("hxxps://evil[.]com/a", "https://evil.com/a"),
        ("hxxp[:]//evil(.)com", "http://evil.com"),
        ("hxxp[://]evil{.}com", "http://evil.com"),
        ("evil[dot]com", "evil.com"),
        ("10[.]0[.]0[.]1", "10.0.0.1"),
    ],
)
def test_refang(defanged, expected):
    assert refang(defanged) == expected


def test_all_types_from_mixed_text():
    text = f"GET http://evil.com/x from 8.8.8.8 hashes {MD5} {SHA1.upper()} {SHA256}"
    found = {(i.type, i.value) for i in extract_iocs(text)}
    assert found == {
        (IOCType.IPV4, "8.8.8.8"),
        (IOCType.DOMAIN, "evil.com"),
        (IOCType.URL, "http://evil.com/x"),
        (IOCType.MD5, MD5),
        (IOCType.SHA1, SHA1),
        (IOCType.SHA256, SHA256),
    }


def test_deduplicates_across_defanging_and_case():
    assert values("evil.com EVIL.com evil[.]com", IOCType.DOMAIN) == ["evil.com"]


@pytest.mark.parametrize("text", ["999.1.1.1", "1.2.3.4.5", "v1.2.3"])
def test_rejects_invalid_ips(text):
    assert values(text, IOCType.IPV4) == []


def test_ip_with_port_and_sentence_end():
    assert values("from 8.8.8.8:443 to 1.1.1.1.", IOCType.IPV4) == ["8.8.8.8", "1.1.1.1"]


@pytest.mark.parametrize("text", ["invoice.pdf", "svchost.exe", "archive.zip", "run.py", "a.local"])
def test_filenames_are_not_domains(text):
    assert values(text, IOCType.DOMAIN) == []


def test_url_path_is_not_a_domain():
    assert values("http://evil.com/files.net/login.php", IOCType.DOMAIN) == ["evil.com"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("see http://evil.com/a.", "http://evil.com/a"),
        ("(http://evil.com/a)", "http://evil.com/a"),
        ("http://evil.com/a_(b)", "http://evil.com/a_(b)"),
        ('<a href="http://evil.com/a?b=1">', "http://evil.com/a?b=1"),
        ("HTTP://EVIL.com/CaseKept", "http://evil.com/CaseKept"),
    ],
)
def test_url_boundaries(text, expected):
    assert values(text, IOCType.URL) == [expected]


def test_userinfo_trick_uses_the_real_host():
    assert values("http://paypal.com@evil.com/", IOCType.DOMAIN) == ["evil.com"]


def test_malformed_urls_do_not_crash():
    assert extract_iocs("http://[bad http://evil.com:99999/ http://localhost/") == []


def test_homoglyph_domain_becomes_punycode():
    assert values("visit pаypal.com", IOCType.DOMAIN) == ["xn--pypal-4ve.com"]


def test_hash_length_must_match_exactly():
    assert extract_iocs("a" * 33) == []


def test_ignore_covers_subdomains_and_urls_but_not_lookalikes():
    text = "http://mail.corp.com/x corp.com notcorp.com"
    assert [i.value for i in extract_iocs(text, ignore=["corp.com"])] == ["notcorp.com"]


def test_context_surrounds_first_occurrence():
    [ioc] = extract_iocs("please\nopen evil.com now")
    assert ioc.context == "please open evil.com now"


@pytest.mark.parametrize(
    ("ip", "public"),
    [("8.8.8.8", True), ("203.0.113.5", True), ("10.0.0.1", False), ("127.0.0.1", False)],
)
def test_is_public_ip(ip, public):
    assert is_public_ip(ip) is public


def test_decode_email_reads_base64_html():
    body = base64.b64encode(b'<a href="http://evil.com/?a=1&amp;b=2">x</a>')
    raw = (
        b"From: a@sender.com\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + body
    )
    text = decode_email(raw)
    assert values(text, IOCType.URL) == ["http://evil.com/?a=1&b=2"]
    assert "sender.com" in values(text, IOCType.DOMAIN)
