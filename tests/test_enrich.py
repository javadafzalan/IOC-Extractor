import base64

import pytest
import requests
import responses

from ioc_triage.enrich import build_sources, enrich
from ioc_triage.enrich import virustotal as vt_module
from ioc_triage.enrich.abuseipdb import AbuseIPDB
from ioc_triage.enrich.urlhaus import URLhaus
from ioc_triage.enrich.virustotal import VirusTotal
from ioc_triage.models import IOC, IOCType, Signal, Status

IP = IOC(IOCType.IPV4, "203.0.113.7")
DOMAIN = IOC(IOCType.DOMAIN, "evil.example")
URL = IOC(IOCType.URL, "http://evil.example/a?b=1")
SHA1 = IOC(IOCType.SHA1, "a" * 40)
SHA256 = IOC(IOCType.SHA256, "b" * 64)
VT = "https://www.virustotal.com/api/v3"
ABUSE = "https://api.abuseipdb.com/api/v2/check"
HAUS = "https://urlhaus-api.abuse.ch/v1"


@pytest.fixture(autouse=True)
def api():
    """Any request without a registered mock raises ConnectionError."""
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        yield mock


def vt_body(malicious=0, suspicious=0, harmless=0, undetected=0):
    stats = {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
    }
    return {"data": {"attributes": {"last_analysis_stats": stats}}}


@pytest.mark.parametrize(
    ("stats", "signal"),
    [
        ({"malicious": 3, "harmless": 60}, Signal.MALICIOUS),
        ({"malicious": 1, "harmless": 60}, Signal.SUSPICIOUS),
        ({"suspicious": 1, "harmless": 60}, Signal.SUSPICIOUS),
        ({"harmless": 60}, Signal.NO_DETECTIONS),
        ({}, Signal.UNKNOWN),
    ],
)
def test_virustotal_signal(api, stats, signal):
    api.get(f"{VT}/ip_addresses/{IP.value}", json=vt_body(**stats))
    result = VirusTotal("key").lookup(IP)
    assert (result.status, result.signal) == (Status.OK, signal)
    assert api.calls[0].request.headers["x-apikey"] == "key"


def test_virustotal_paths(api):
    url_id = base64.urlsafe_b64encode(URL.value.encode()).decode().rstrip("=")
    for path in (f"domains/{DOMAIN.value}", f"urls/{url_id}", f"files/{SHA256.value}"):
        api.get(f"{VT}/{path}", json=vt_body(harmless=1))
    source = VirusTotal("key")
    assert all(source.lookup(i).status is Status.OK for i in (DOMAIN, URL, SHA256))


def test_virustotal_waits_when_the_minute_is_used_up(api, monkeypatch):
    api.get(f"{VT}/ip_addresses/{IP.value}", json=vt_body(harmless=1))
    now, sleeps = [100.0], []

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    monkeypatch.setattr(vt_module.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(vt_module.time, "sleep", sleep)
    source = VirusTotal("key", requests_per_minute=2)
    for _ in range(3):
        source.lookup(IP)
    assert sleeps == [60]


@pytest.mark.parametrize(
    ("score", "reports", "signal"),
    [
        (100, 50, Signal.MALICIOUS),
        (30, 4, Signal.SUSPICIOUS),
        (5, 1, Signal.NO_DETECTIONS),
        (0, 0, Signal.NO_DETECTIONS),
    ],
)
def test_abuseipdb_signal(api, score, reports, signal):
    api.get(ABUSE, json={"data": {"abuseConfidenceScore": score, "totalReports": reports}})
    assert AbuseIPDB("key").lookup(IP).signal is signal


@pytest.mark.parametrize(
    ("ioc", "endpoint", "sent", "body", "signal"),
    [
        (URL, "url", "url=", {"threat": "malware_download"}, Signal.MALICIOUS),
        (DOMAIN, "host", "host=", {"url_count": "4"}, Signal.SUSPICIOUS),
        (SHA256, "payload", "sha256_hash=", {"signature": "Emotet"}, Signal.MALICIOUS),
    ],
)
def test_urlhaus_signal(api, ioc, endpoint, sent, body, signal):
    api.post(f"{HAUS}/{endpoint}/", json={"query_status": "ok", **body})
    assert URLhaus("key").lookup(ioc).signal is signal
    request = api.calls[0].request
    assert request.body.startswith(sent)
    assert request.headers["Auth-Key"] == "key"


def test_urlhaus_no_results(api):
    api.post(f"{HAUS}/host/", json={"query_status": "no_results"})
    assert URLhaus("key").lookup(DOMAIN).status is Status.NOT_FOUND


@pytest.mark.parametrize(("source", "ioc"), [(AbuseIPDB, DOMAIN), (URLhaus, SHA1)])
def test_unsupported_types_send_nothing(api, source, ioc):
    assert source("key").lookup(ioc).status is Status.SKIPPED
    assert len(api.calls) == 0


@pytest.mark.parametrize(
    ("reply", "status"),
    [
        ({"status": 404}, Status.NOT_FOUND),
        ({"status": 401}, Status.UNAVAILABLE),
        ({"status": 429}, Status.UNAVAILABLE),
        ({"status": 500}, Status.UNAVAILABLE),
        ({"body": "<html>"}, Status.UNAVAILABLE),
        ({"json": {"unexpected": 1}}, Status.UNAVAILABLE),
        ({"json": []}, Status.UNAVAILABLE),
        ({"body": requests.Timeout("secret-url")}, Status.UNAVAILABLE),
    ],
)
def test_failures_never_look_clean(api, reply, status):
    api.get(f"{VT}/ip_addresses/{IP.value}", **reply)
    result = VirusTotal("key").lookup(IP)
    assert (result.status, result.signal) == (status, Signal.UNKNOWN)
    assert "secret-url" not in result.summary


def test_missing_keys_send_nothing(api):
    [item] = enrich([IP], build_sources({}))
    assert {r.status for r in item.results} == {Status.UNAVAILABLE}
    assert len(api.calls) == 0


def test_private_ips_are_never_sent(api):
    keys = {"VIRUSTOTAL_API_KEY": "a", "ABUSEIPDB_API_KEY": "b", "URLHAUS_AUTH_KEY": "c"}
    [item] = enrich([IOC(IOCType.IPV4, "10.0.0.5")], build_sources(keys))
    assert {r.status for r in item.results} == {Status.SKIPPED}
    assert len(api.calls) == 0
