"""Threat intelligence lookups. Read-only: nothing is submitted for scanning."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence

from ..extract import is_public_ip
from ..models import IOC, EnrichedIOC, IOCType, SourceResult, Status
from .abuseipdb import AbuseIPDB
from .base import Source
from .urlhaus import URLhaus
from .virustotal import VirusTotal

__all__ = ["Source", "build_sources", "enrich"]


def build_sources(env: Mapping[str, str]) -> list[Source]:
    try:
        vt_rate = max(1, int(env.get("VIRUSTOTAL_REQUESTS_PER_MINUTE") or 4))
    except ValueError:
        vt_rate = 4
    return [
        VirusTotal(env.get("VIRUSTOTAL_API_KEY", ""), requests_per_minute=vt_rate),
        AbuseIPDB(env.get("ABUSEIPDB_API_KEY", "")),
        URLhaus(env.get("URLHAUS_AUTH_KEY", "")),
    ]


def enrich(
    iocs: Sequence[IOC],
    sources: Sequence[Source],
    progress: Callable[[IOC], None] = lambda ioc: None,
) -> list[EnrichedIOC]:
    enriched = []
    for ioc in iocs:
        progress(ioc)
        if ioc.type is IOCType.IPV4 and not is_public_ip(ioc.value):
            results = [
                SourceResult(s.name, Status.SKIPPED, "Not a public address") for s in sources
            ]
        else:
            results = [source.lookup(ioc) for source in sources]
        enriched.append(EnrichedIOC(ioc, tuple(results)))
    return enriched
