import json
import re
from datetime import datetime, timezone

import pytest

from ioc_triage.kql import build_query, huntable
from ioc_triage.models import (
    IOC,
    EnrichedIOC,
    IOCType,
    SourceResult,
    Status,
    Technique,
    TriagedIOC,
    Verdict,
)
from ioc_triage.report import build_report, defang


def triaged(kind, value, verdict="malicious", rationale="Because.", techniques=(), results=()):
    return TriagedIOC(
        EnrichedIOC(IOC(kind, value), tuple(results)),
        Verdict(verdict, "high", rationale, "Block it.", tuple(techniques), "rules"),
    )


def report(items, **kwargs):
    when = datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc)
    return build_report(items, "mail.eml", generated_at=when, **kwargs)


def test_query_uses_only_relevant_lists_and_tables():
    query = build_query([IOC(IOCType.SHA256, "a" * 64)], lookback_days=7)
    assert "let lookback = 7d;" in query
    assert "DeviceFileEvents" in query
    assert "SigninLogs" not in query
    assert "ip_iocs" not in query


@pytest.mark.parametrize("kind", list(IOCType))
def test_every_list_used_is_defined(kind):
    query = build_query([IOC(kind, "x")])
    used = set(re.findall(r"\b\w+_iocs\b", query))
    assert used == set(re.findall(r"let (\w+_iocs)", query))
    assert "\n\n" not in query
    assert query.count("(") == query.count(")")


def test_query_values_cannot_break_out_of_the_string():
    value = 'http://evil.example/"]); drop \\'
    query = build_query([IOC(IOCType.URL, value)])
    literal = re.search(r"let url_iocs = dynamic\((.*)\);", query).group(1)
    assert json.loads(literal) == [value]


def test_query_skips_benign_and_internal():
    items = [
        triaged(IOCType.IPV4, "10.0.0.1"),
        triaged(IOCType.DOMAIN, "good.example", "benign"),
        triaged(IOCType.IPV4, "203.0.113.9", "unknown"),
    ]
    assert [i.value for i in huntable(items)] == ["203.0.113.9"]
    assert build_query([]) is None


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        (IOCType.IPV4, "1.2.3.4", "1[.]2[.]3[.]4"),
        (IOCType.URL, "https://a.example/b.php", "hxxps://a[.]example/b.php"),
        (IOCType.MD5, "ab", "ab"),
    ],
)
def test_defang(kind, value, expected):
    assert defang(value, kind) == expected


def test_report_lists_worst_first_with_techniques():
    text = report(
        [
            triaged(IOCType.DOMAIN, "ok.example", "benign"),
            triaged(
                IOCType.DOMAIN, "bad.example", techniques=[Technique("T1566.002", "Spear Link")]
            ),
        ]
    )
    assert text.index("bad[.]example") < text.index("ok[.]example")
    assert "https://attack.mitre.org/techniques/T1566/002/" in text
    assert "2 IOCs: 1 malicious, 0 suspicious, 0 unknown, 1 benign" in text


def test_report_neutralises_model_text():
    rationale = "See [x](http://bad.example/p)\n# Heading <img src=x> | cell"
    text = report([triaged(IOCType.DOMAIN, "bad.example", rationale=rationale)])
    prose = text.split("## Microsoft Sentinel")[0]
    assert "http://bad.example" not in prose
    assert "\n# Heading" not in prose
    assert r"\<img" in prose


def test_report_shows_coverage_gaps():
    gap = SourceResult("VirusTotal", Status.UNAVAILABLE, "No API key configured")
    text = report([triaged(IOCType.DOMAIN, "bad.example", results=[gap])], warnings=["W1"])
    assert "VirusTotal unavailable for 1 IOC(s): No API key configured" in text
    assert "- W1" in text


def test_report_without_huntable_iocs():
    assert "Nothing to hunt for" in report([triaged(IOCType.IPV4, "10.0.0.1")])
