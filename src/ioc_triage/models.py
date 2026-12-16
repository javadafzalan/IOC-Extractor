"""Data types shared by every stage of the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class IOCType(str, Enum):
    IPV4 = "ipv4"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


HASH_TYPES = frozenset({IOCType.MD5, IOCType.SHA1, IOCType.SHA256})


@dataclass(frozen=True)
class IOC:
    type: IOCType
    value: str
    # Text around the first occurrence. Untrusted: it may be attacker-written.
    context: str = field(default="", compare=False)


class Status(str, Enum):
    OK = "ok"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"  # no key, rate limit, outage
    SKIPPED = "skipped"  # the source does not cover this indicator


class Signal(str, Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    NO_DETECTIONS = "no_detections"  # deliberately not called "clean"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class SourceResult:
    source: str
    status: Status
    summary: str
    signal: Signal = Signal.UNKNOWN


@dataclass(frozen=True)
class EnrichedIOC:
    ioc: IOC
    results: tuple[SourceResult, ...] = ()


@dataclass(frozen=True)
class Technique:
    id: str
    name: str


@dataclass(frozen=True)
class Verdict:
    verdict: str  # malicious | suspicious | benign | unknown
    confidence: str  # low | medium | high
    rationale: str
    recommended_action: str
    techniques: tuple[Technique, ...] = ()
    origin: str = "rules"  # the model that answered, or "rules"


@dataclass(frozen=True)
class TriagedIOC:
    enriched: EnrichedIOC
    verdict: Verdict

    @property
    def ioc(self) -> IOC:
        return self.enriched.ioc
