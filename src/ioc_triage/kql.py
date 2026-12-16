"""Build a Microsoft Sentinel hunting query.

The query comes from templates, never from the model, so the same IOCs always
give the same query and every value is escaped.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from .extract import is_public_ip
from .models import IOC, IOCType, TriagedIOC

_LIST_NAMES = {
    IOCType.IPV4: "ip_iocs",
    IOCType.DOMAIN: "domain_iocs",
    IOCType.URL: "url_iocs",
    IOCType.MD5: "md5_iocs",
    IOCType.SHA1: "sha1_iocs",
    IOCType.SHA256: "sha256_iocs",
}

# table -> (conditions by IOC type, entity expression, detail expression)
_TABLES: dict[str, tuple[dict[IOCType, str], str, str]] = {
    "CommonSecurityLog": (
        {
            IOCType.IPV4: "SourceIP in (ip_iocs) or DestinationIP in (ip_iocs)",
            IOCType.DOMAIN: "DestinationHostName has_any (domain_iocs)"
            " or RequestURL has_any (domain_iocs)",
            IOCType.URL: "RequestURL has_any (url_iocs)",
        },
        "SourceIP",
        'strcat(DeviceVendor, " ", DeviceAction, " ", DestinationIP, " ", RequestURL)',
    ),
    "DeviceNetworkEvents": (
        {
            IOCType.IPV4: "RemoteIP in (ip_iocs)",
            IOCType.DOMAIN: "RemoteUrl has_any (domain_iocs)",
            IOCType.URL: "RemoteUrl has_any (url_iocs)",
        },
        "DeviceName",
        'strcat(InitiatingProcessFileName, " -> ", RemoteIP, " ", RemoteUrl)',
    ),
    "DnsEvents": (
        {
            IOCType.IPV4: "IPAddresses has_any (ip_iocs)",
            IOCType.DOMAIN: "Name has_any (domain_iocs)",
        },
        "ClientIP",
        'strcat(Name, " -> ", IPAddresses)',
    ),
    "SigninLogs": (
        {IOCType.IPV4: "IPAddress in (ip_iocs)"},
        "UserPrincipalName",
        'strcat(AppDisplayName, " from ", IPAddress, " result ", ResultType)',
    ),
    "EmailEvents": (
        {
            IOCType.IPV4: "SenderIPv4 in (ip_iocs)",
            IOCType.DOMAIN: "SenderFromDomain has_any (domain_iocs)",
        },
        "RecipientEmailAddress",
        'strcat(SenderFromAddress, " | ", Subject, " | ", DeliveryAction)',
    ),
    "EmailUrlInfo": (
        {
            IOCType.DOMAIN: "UrlDomain has_any (domain_iocs)",
            IOCType.URL: "Url has_any (url_iocs)",
        },
        "NetworkMessageId",
        "Url",
    ),
    "UrlClickEvents": (
        {
            IOCType.DOMAIN: "Url has_any (domain_iocs)",
            IOCType.URL: "Url has_any (url_iocs)",
        },
        "AccountUpn",
        'strcat(ActionType, " ", Url)',
    ),
    "EmailAttachmentInfo": (
        {IOCType.SHA256: "SHA256 in~ (sha256_iocs)"},
        "RecipientEmailAddress",
        'strcat(FileName, " ", SHA256)',
    ),
    "DeviceFileEvents": (
        {
            IOCType.MD5: "MD5 in~ (md5_iocs)",
            IOCType.SHA1: "SHA1 in~ (sha1_iocs)",
            IOCType.SHA256: "SHA256 in~ (sha256_iocs)",
        },
        "DeviceName",
        'strcat(ActionType, " ", FolderPath, " ", SHA256)',
    ),
    "DeviceProcessEvents": (
        {
            IOCType.MD5: "MD5 in~ (md5_iocs)",
            IOCType.SHA1: "SHA1 in~ (sha1_iocs)",
            IOCType.SHA256: "SHA256 in~ (sha256_iocs)",
        },
        "DeviceName",
        "ProcessCommandLine",
    ),
}


def huntable(items: Iterable[TriagedIOC]) -> list[IOC]:
    """Leave out indicators that would only add noise: benign ones and internal IPs."""
    return [
        item.ioc
        for item in items
        if item.verdict.verdict != "benign"
        and (item.ioc.type is not IOCType.IPV4 or is_public_ip(item.ioc.value))
    ]


def build_query(iocs: Iterable[IOC], lookback_days: int = 14) -> str | None:
    """Return the KQL, or None when there is nothing to hunt for."""
    grouped: dict[IOCType, list[str]] = {}
    for ioc in iocs:
        grouped.setdefault(ioc.type, []).append(ioc.value)
    if not grouped:
        return None

    # No blank lines: the Logs editor treats them as the end of a query.
    lines = [f"let lookback = {int(lookback_days)}d;"]
    for kind, name in _LIST_NAMES.items():
        if kind in grouped:
            # JSON string escaping is also valid inside a KQL dynamic literal.
            lines.append(f"let {name} = dynamic({json.dumps(grouped[kind])});")

    legs = []
    for table, (conditions, entity, detail) in _TABLES.items():
        active = [condition for kind, condition in conditions.items() if kind in grouped]
        if not active:
            continue
        legs.append(
            f"    ({table}\n"
            f"    | where TimeGenerated > ago(lookback)\n"
            f"    | where {' or '.join(active)}\n"
            f'    | project TimeGenerated, SourceTable = "{table}",'
            f" Entity = tostring({entity}), Details = tostring({detail}))"
        )
    # isfuzzy lets the query run when a workspace lacks some of these tables.
    lines.append("union isfuzzy=true")
    lines.append(",\n".join(legs))
    lines.append("| sort by TimeGenerated desc")
    return "\n".join(lines)
