# ioc-triage-ai

[![CI](https://github.com/javadafzalan/ioc-triage-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/javadafzalan/ioc-triage-ai/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Paste in a phishing email or a log excerpt and get back a SOC report: every IOC extracted,
checked against threat intelligence, and triaged by Claude, with a Microsoft Sentinel query
to hunt for the same indicators in your environment.

**[See a sample report](samples/sample_report.md)**, real output for a fictional phishing email

## What it does

```mermaid
flowchart LR
    A[Email, log or text] --> B[Extract and refang]
    B --> C[VirusTotal<br/>AbuseIPDB<br/>URLhaus]
    C --> D[Claude verdicts<br/>or fixed rules]
    D --> E[Markdown SOC report]
    D --> F[Sentinel KQL query]
```

| Step | Details |
|---|---|
| Extract | IPv4, domains, URLs, MD5, SHA1 and SHA256. Handles `hxxp` and `[.]` defanging, and decodes `.eml` bodies. |
| Enrich | Looks up each IOC in the sources that cover it. |
| Triage | Gives a verdict, confidence, MITRE ATT&CK techniques and a recommended action per IOC. |
| Report | Puts the worst findings first, defangs indicators and lists any gaps in coverage. |
| Hunt | Builds one KQL query across firewall, DNS, sign-in, email and endpoint tables. |

## Quick start

```bash
git clone https://github.com/javadafzalan/ioc-triage-ai.git
cd ioc-triage-ai
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -e .
```

Try it offline, with no keys:

```bash
ioc-triage extract samples/phishing.eml
```

For the full pipeline, copy the settings file and add your keys:

```bash
cp .env.example .env
ioc-triage analyze samples/phishing.eml -o report.md --ignore corp.example
```

Every key is optional. A source without one is listed as a coverage gap in the report.

| Variable | Where to get it |
|---|---|
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://www.virustotal.com/gui/my-apikey) |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com/account/api) |
| `URLHAUS_AUTH_KEY` | [abuse.ch](https://auth.abuse.ch/) |
| `ANTHROPIC_API_KEY` | [Claude Console](https://platform.claude.com/), or sign in with `ant auth login` instead |

### Useful options

| Option | Effect |
|---|---|
| `--no-ai` | Rule-based verdicts, no call to Claude |
| `--no-context` | Sends Claude the IOCs and lookup results without text snippets |
| `--ignore corp.com` | Leaves out your own domains or IPs (repeatable) |
| `--kql-out hunt.kql` | Also saves the query to its own file |
| `--lookback 30` | Days the query covers (default 14) |

Use `-` as the file name to read from stdin.

## Design decisions

- **A failed lookup is never "clean".** Missing keys, rate limits and outages are reported as
  unavailable. A source with nothing to report says "no detections", not "safe".
- **Input is treated as hostile.** Attackers write phishing emails, so a snippet may try to
  instruct the model. Snippets are marked untrusted, Claude's answer must fit a fixed schema, and
  it cannot add indicators that were not extracted.
- **The model does not write the query.** KQL comes from templates with escaped values, so the
  same IOCs always produce the same query.
- **It works without AI.** If Claude is unavailable or declines, rule-based verdicts take over
  and are labelled as such in the report.
- **Lookalike domains are exposed.** Names with non-Latin characters are converted to punycode.

## Privacy

IOCs are sent to the services you configure, and nothing is uploaded for scanning. Claude also
gets about 80 characters of text on each side of an IOC, unless you pass `--no-context`. Private
IPs are never sent to the intelligence services, but Claude does see them. URLs can contain
personal data such as email addresses, so check your organisation's rules before using real
incident data.

## Limitations

- Verdicts are decision support. An analyst should confirm them before blocking anything.
- IPv6, email addresses and file attachments are not extracted.
- VirusTotal's free tier allows 4 lookups a minute, so large inputs take a while.
- The KQL column names were checked against Microsoft's table reference, but the query has not
  been run in a live Sentinel workspace.
- ATT&CK technique IDs are checked for format, not against the ATT&CK catalogue.

## Development

```bash
pip install -r requirements-dev.txt -e .
pytest
ruff check .
```

The tests mock every API, so they need no keys and make no network calls.

```
src/ioc_triage/
  extract.py    find, refang and validate IOCs
  enrich/       one module per intelligence source
  analyze.py    Claude verdicts and the rule-based fallback
  kql.py        Sentinel query builder
  report.py     Markdown report
  cli.py        command line interface
```

## License

[MIT](LICENSE)
