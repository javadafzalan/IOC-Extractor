from __future__ import annotations

from typing import Any

import requests

from ..models import IOC, IOCType, Signal, SourceResult, Status
from .base import TIMEOUT_SECONDS, Source

API = "https://api.abuseipdb.com/api/v2/check"
MALICIOUS_SCORE = 75
SUSPICIOUS_SCORE = 25


class AbuseIPDB(Source):
    name = "AbuseIPDB"
    supported = frozenset({IOCType.IPV4})

    def _request(self, ioc: IOC) -> requests.Response:
        return self.session.get(
            API,
            params={"ipAddress": ioc.value, "maxAgeInDays": "90"},
            headers={"Key": self.api_key, "Accept": "application/json"},
            timeout=TIMEOUT_SECONDS,
        )

    def _parse(self, ioc: IOC, data: Any) -> SourceResult:
        record = data["data"]
        score = int(record["abuseConfidenceScore"])
        reports = int(record.get("totalReports") or 0)
        if not reports:
            return self._result(Status.OK, "No reports in 90 days", Signal.NO_DETECTIONS)
        if score >= MALICIOUS_SCORE:
            signal = Signal.MALICIOUS
        elif score >= SUSPICIOUS_SCORE:
            signal = Signal.SUSPICIOUS
        else:
            signal = Signal.NO_DETECTIONS
        return self._result(
            Status.OK, f"Abuse score {score}/100 from {reports} reports in 90 days", signal
        )
