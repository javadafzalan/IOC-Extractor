> **Real output, fictional email.** Generated on 16 December 2026 by `ioc-triage analyze samples/phishing.eml --ignore corp.example`
> with live VirusTotal, URLhaus and Claude lookups, and not edited. The domains and IP are reserved for documentation,
> so the services have no real history for them. VirusTotal rejects `.example` domains, which explains the HTTP 400 gaps.
> The hash is the harmless EICAR antivirus test file.

# IOC Triage Report

- **Generated:** 2026-12-16 21:13 UTC
- **Input:** phishing.eml
- **Verdicts by:** claude-opus-5-5
- **Result:** 6 IOCs: 1 malicious, 5 suspicious, 0 unknown, 0 benign

> Verdicts are decision support. Confirm them before blocking anything.

## Coverage gaps

- AbuseIPDB unavailable for 1 IOC(s): No API key configured
- VirusTotal unavailable for 3 IOC(s): HTTP 400

## Summary

| Verdict | Confidence | Type | Indicator |
|---|---|---|---|
| malicious | high | sha256 | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` |
| suspicious | medium | ipv4 | `203[.]0[.]113[.]45` |
| suspicious | medium | domain | `mail[.]payroll-update[.]example` |
| suspicious | medium | domain | `payroll-update[.]example` |
| suspicious | medium | domain | `login[.]payroll-update[.]example` |
| suspicious | medium | url | `hxxps://login[.]payroll-update[.]example/verify?id=8841&src=mail` |

## MITRE ATT&CK

| Technique | Name | IOCs |
|---|---|---|
| [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | Malicious Link | 1 |
| [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Malicious File | 1 |
| [T1566](https://attack.mitre.org/techniques/T1566/) | Phishing | 3 |
| [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Spearphishing Attachment | 1 |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Spearphishing Link | 2 |
| [T1598.003](https://attack.mitre.org/techniques/T1598/003/) | Spearphishing Link | 1 |
| [T1656](https://attack.mitre.org/techniques/T1656/) | Impersonation | 1 |

## Findings

### 1. `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`

- **Verdict:** malicious (high confidence, by claude-opus-5-5)
- **Why:** VirusTotal reports 65 of 67 engines flag this hash as malicious, and the email presents it as an attached 'statement'. Analyst note: this hash appears to match the well-known EICAR antivirus test file, which may indicate a phishing simulation, but the detections stand.
- **Recommended action:** Quarantine the attachment and hunt for the hash on endpoints. Confirm with the security awareness team whether this is an authorised phishing simulation before escalating.
- **ATT&CK:** [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/)
- **VirusTotal:** 65 malicious, 0 suspicious of 67 engines
- **URLhaus:** No record

### 2. `203[.]0[.]113[.]45`

- **Verdict:** suspicious (medium confidence, by claude-opus-5-5)
- **Why:** The Received header shows this IP relayed the payroll-themed phishing email from mail\[.\]payroll-update\[.\]example. VirusTotal shows 0 of 92 detections and AbuseIPDB and URLhaus returned nothing, so the verdict rests on the email context rather than reputation.
- **Recommended action:** Search mail gateway and firewall logs for other messages or connections involving 203\[.\]0\[.\]113\[.\]45, and block it at the mail gateway.
- **ATT&CK:** [T1566](https://attack.mitre.org/techniques/T1566/)
- **VirusTotal:** 0 malicious, 0 suspicious of 92 engines
- **AbuseIPDB:** No API key configured
- **URLhaus:** No record

### 3. `mail[.]payroll-update[.]example`

- **Verdict:** suspicious (medium confidence, by claude-opus-5-5)
- **Why:** This host sent an email impersonating the payroll team with an urgent salary-hold lure. VirusTotal was unavailable (HTTP 400) and URLhaus had no record, so there is no reputation evidence either way.
- **Recommended action:** Block the sending host at the mail gateway and search for other messages it delivered to corp.example users.
- **ATT&CK:** [T1566](https://attack.mitre.org/techniques/T1566/)
- **VirusTotal:** HTTP 400
- **URLhaus:** No record

### 4. `payroll-update[.]example`

- **Verdict:** suspicious (medium confidence, by claude-opus-5-5)
- **Why:** The sender address payroll@payroll-update\[.\]example impersonates internal payroll on an external domain. The subject 'Action required: salary payment' and the 24-hour deadline are typical phishing pressure tactics. No threat intelligence source returned a record (VirusTotal HTTP 400, URLhaus not found).
- **Recommended action:** Block payroll-update\[.\]example and its subdomains in email and web filtering, and purge matching messages from mailboxes.
- **ATT&CK:** [T1566](https://attack.mitre.org/techniques/T1566/), [T1656](https://attack.mitre.org/techniques/T1656/)
- **VirusTotal:** HTTP 400
- **URLhaus:** No record

### 5. `login[.]payroll-update[.]example`

- **Verdict:** suspicious (medium confidence, by claude-opus-5-5)
- **Why:** This subdomain hosts the 'payroll portal' link in the lure, which asks the recipient to confirm details within 24 hours. That pattern is consistent with credential harvesting. VirusTotal was unavailable and URLhaus had no record.
- **Recommended action:** Block the domain at the web proxy and DNS, and check proxy and DNS logs for any users who resolved or visited it.
- **ATT&CK:** [T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1598.003](https://attack.mitre.org/techniques/T1598/003/)
- **VirusTotal:** HTTP 400
- **URLhaus:** No record

### 6. `hxxps://login[.]payroll-update[.]example/verify?id=8841&src=mail`

- **Verdict:** suspicious (medium confidence, by claude-opus-5-5)
- **Why:** This URL is the call-to-action link in a payroll impersonation email urging the recipient to verify details within 24 hours, consistent with a credential phishing page. VirusTotal and URLhaus had no record, so its behaviour is unconfirmed.
- **Recommended action:** Block the URL and review proxy logs for clicks, especially from alex.doe@corp.example. Reset credentials for any user who submitted data.
- **ATT&CK:** [T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1204.001](https://attack.mitre.org/techniques/T1204/001/)
- **VirusTotal:** No record
- **URLhaus:** No record

## Microsoft Sentinel hunting query

Benign and internal indicators are left out. Values below are live, not defanged.

```kusto
let lookback = 14d;
let ip_iocs = dynamic(["203.0.113.45"]);
let domain_iocs = dynamic(["mail.payroll-update.example", "payroll-update.example", "login.payroll-update.example"]);
let url_iocs = dynamic(["https://login.payroll-update.example/verify?id=8841&src=mail"]);
let sha256_iocs = dynamic(["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]);
union isfuzzy=true
    (CommonSecurityLog
    | where TimeGenerated > ago(lookback)
    | where SourceIP in (ip_iocs) or DestinationIP in (ip_iocs) or DestinationHostName has_any (domain_iocs) or RequestURL has_any (domain_iocs) or RequestURL has_any (url_iocs)
    | project TimeGenerated, SourceTable = "CommonSecurityLog", Entity = tostring(SourceIP), Details = tostring(strcat(DeviceVendor, " ", DeviceAction, " ", DestinationIP, " ", RequestURL))),
    (DeviceNetworkEvents
    | where TimeGenerated > ago(lookback)
    | where RemoteIP in (ip_iocs) or RemoteUrl has_any (domain_iocs) or RemoteUrl has_any (url_iocs)
    | project TimeGenerated, SourceTable = "DeviceNetworkEvents", Entity = tostring(DeviceName), Details = tostring(strcat(InitiatingProcessFileName, " -> ", RemoteIP, " ", RemoteUrl))),
    (DnsEvents
    | where TimeGenerated > ago(lookback)
    | where IPAddresses has_any (ip_iocs) or Name has_any (domain_iocs)
    | project TimeGenerated, SourceTable = "DnsEvents", Entity = tostring(ClientIP), Details = tostring(strcat(Name, " -> ", IPAddresses))),
    (SigninLogs
    | where TimeGenerated > ago(lookback)
    | where IPAddress in (ip_iocs)
    | project TimeGenerated, SourceTable = "SigninLogs", Entity = tostring(UserPrincipalName), Details = tostring(strcat(AppDisplayName, " from ", IPAddress, " result ", ResultType))),
    (EmailEvents
    | where TimeGenerated > ago(lookback)
    | where SenderIPv4 in (ip_iocs) or SenderFromDomain has_any (domain_iocs)
    | project TimeGenerated, SourceTable = "EmailEvents", Entity = tostring(RecipientEmailAddress), Details = tostring(strcat(SenderFromAddress, " | ", Subject, " | ", DeliveryAction))),
    (EmailUrlInfo
    | where TimeGenerated > ago(lookback)
    | where UrlDomain has_any (domain_iocs) or Url has_any (url_iocs)
    | project TimeGenerated, SourceTable = "EmailUrlInfo", Entity = tostring(NetworkMessageId), Details = tostring(Url)),
    (UrlClickEvents
    | where TimeGenerated > ago(lookback)
    | where Url has_any (domain_iocs) or Url has_any (url_iocs)
    | project TimeGenerated, SourceTable = "UrlClickEvents", Entity = tostring(AccountUpn), Details = tostring(strcat(ActionType, " ", Url))),
    (EmailAttachmentInfo
    | where TimeGenerated > ago(lookback)
    | where SHA256 in~ (sha256_iocs)
    | project TimeGenerated, SourceTable = "EmailAttachmentInfo", Entity = tostring(RecipientEmailAddress), Details = tostring(strcat(FileName, " ", SHA256))),
    (DeviceFileEvents
    | where TimeGenerated > ago(lookback)
    | where SHA256 in~ (sha256_iocs)
    | project TimeGenerated, SourceTable = "DeviceFileEvents", Entity = tostring(DeviceName), Details = tostring(strcat(ActionType, " ", FolderPath, " ", SHA256))),
    (DeviceProcessEvents
    | where TimeGenerated > ago(lookback)
    | where SHA256 in~ (sha256_iocs)
    | project TimeGenerated, SourceTable = "DeviceProcessEvents", Entity = tostring(DeviceName), Details = tostring(ProcessCommandLine))
| sort by TimeGenerated desc
```
