from __future__ import annotations

import base64
import time
from collections import deque
from typing import Any

import requests

from ..models import IOC, IOCType, Signal, SourceResult, Status
from .base import TIMEOUT_SECONDS, Source

API = "https://www.virustotal.com/api/v3"
MALICIOUS_ENGINES = 3  # fewer detections than this are often false positives


class VirusTotal(Source):
    name = "VirusTotal"
    supported = frozenset(IOCType)

    def __init__(
        self,
        api_key: str,
        session: requests.Session | None = None,
        requests_per_minute: int = 4,
    ) -> None:
        super().__init__(api_key, session)
        self._limit = requests_per_minute
        self._sent: deque[float] = deque()

    def _wait_for_slot(self) -> None:
        if len(self._sent) >= self._limit:
            delay = 60 - (time.monotonic() - self._sent.popleft())
            if delay > 0:
                time.sleep(delay)
        self._sent.append(time.monotonic())

    def _request(self, ioc: IOC) -> requests.Response:
        if ioc.type is IOCType.IPV4:
            path = f"ip_addresses/{ioc.value}"
        elif ioc.type is IOCType.DOMAIN:
            path = f"domains/{ioc.value}"
        elif ioc.type is IOCType.URL:
            url_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
            path = f"urls/{url_id}"
        else:
            path = f"files/{ioc.value}"
        self._wait_for_slot()
        return self.session.get(
            f"{API}/{path}", headers={"x-apikey": self.api_key}, timeout=TIMEOUT_SECONDS
        )

    def _parse(self, ioc: IOC, data: Any) -> SourceResult:
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        rated = malicious + suspicious + stats.get("harmless", 0) + stats.get("undetected", 0)
        if not rated:
            return self._result(Status.OK, "Known, but no engine has rated it")
        if malicious >= MALICIOUS_ENGINES:
            signal = Signal.MALICIOUS
        elif malicious or suspicious:
            signal = Signal.SUSPICIOUS
        else:
            signal = Signal.NO_DETECTIONS
        summary = f"{malicious} malicious, {suspicious} suspicious of {rated} engines"
        return self._result(Status.OK, summary, signal)
