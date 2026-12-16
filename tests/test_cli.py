import json
from pathlib import Path

import pytest
import responses
from typer.testing import CliRunner

from ioc_triage.cli import app

ROOT = Path(__file__).resolve().parent.parent
EML = str(ROOT / "samples" / "phishing.eml")
LOG = str(ROOT / "samples" / "proxy.txt")
runner = CliRunner()


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    """No keys, no .env, and no network."""
    for name in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "URLHAUS_AUTH_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        yield mock


def test_extract_reads_encoded_email():
    result = runner.invoke(app, ["extract", EML, "--json", "--ignore", "corp.example"])
    assert result.exit_code == 0
    found = {(i["type"], i["value"]) for i in json.loads(result.stdout)}
    assert ("url", "https://login.payroll-update.example/verify?id=8841&src=mail") in found
    assert ("ipv4", "203.0.113.45") in found
    assert not any("corp.example" in value for _, value in found)


def test_extract_from_stdin():
    result = runner.invoke(app, ["extract", "-"], input="see evil[.]com")
    assert result.stdout == "domain\tevil.com\n"


def test_analyze_without_keys_writes_report_and_query(tmp_path):
    result = runner.invoke(
        app, ["analyze", LOG, "--no-ai", "-o", "r.md", "--kql-out", "q.kql", "--lookback", "3"]
    )
    assert result.exit_code == 0, result.output
    report = (tmp_path / "r.md").read_text()
    query = (tmp_path / "q.kql").read_text()
    assert "No API key configured" in report
    assert "let lookback = 3d;" in query
    assert "10.20.4.17" not in query


def test_dotenv_key_is_used(isolated, tmp_path):
    (tmp_path / ".env").write_text("ABUSEIPDB_API_KEY=from-file\nVIRUSTOTAL_API_KEY=\n")
    isolated.get(
        "https://api.abuseipdb.com/api/v2/check",
        json={"data": {"abuseConfidenceScore": 99, "totalReports": 9}},
    )
    result = runner.invoke(app, ["analyze", "-", "--no-ai"], input="203.0.113.45")
    assert "| malicious | medium | ipv4 |" in result.stdout
    assert isolated.calls[0].request.headers["Key"] == "from-file"


def test_no_iocs():
    result = runner.invoke(app, ["analyze", "-", "--no-ai"], input="hello")
    assert result.exit_code == 0
    assert "No IOCs found" in result.stderr


def test_missing_file():
    result = runner.invoke(app, ["extract", "nope.txt"])
    assert result.exit_code == 2
    assert "Cannot read" in result.stderr


def test_sample_report_query_is_current(tmp_path):
    kql = tmp_path / "hunt.kql"
    args = ["analyze", EML, "--no-ai", "--ignore", "corp.example", "--kql-out", str(kql)]
    assert runner.invoke(app, args).exit_code == 0
    report = (ROOT / "samples" / "sample_report.md").read_text(encoding="utf-8")
    assert kql.read_text(encoding="utf-8").strip() in report
