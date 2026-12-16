from __future__ import annotations

from typing import Any

import requests

from ..models import IOC, IOCType, Signal, SourceResult, Status
from .base import TIMEOUT_SECONDS, Source

API = "https://urlhaus-api.abuse.ch/v1"


class URLhaus(Source):
    name = "URLhaus"
    supported = frozenset(IOCType) - {IOCType.SHA1}  # no SHA1 lookup in the API

    def _request(self, ioc: IOC) -> requests.Response:
        endpoint, field = {
            IOCType.URL: ("url", "url"),
            IOCType.DOMAIN: ("host", "host"),
            IOCType.IPV4: ("host", "host"),
            IOCType.MD5: ("payload", "md5_hash"),
            IOCType.SHA256: ("payload", "sha256_hash"),
        }[ioc.type]
        return self.session.post(
            f"{API}/{endpoint}/",
            data={field: ioc.value},
            headers={"Auth-Key": self.api_key},
            timeout=TIMEOUT_SECONDS,
        )

    def _parse(self, ioc: IOC, data: Any) -> SourceResult:
        status = data["query_status"]
        if status == "no_results":
            return self._result(Status.NOT_FOUND, "No record")
        if status != "ok":
            return self._result(Status.UNAVAILABLE, "Query not accepted")
        if ioc.type is IOCType.URL:
            threat = data.get("threat") or "unspecified threat"
            state = data.get("url_status") or "unknown"
            return self._result(Status.OK, f"Listed: {threat}, {state}", Signal.MALICIOUS)
        if ioc.type in (IOCType.DOMAIN, IOCType.IPV4):
            # Suspicious, not malicious: shared hosting and code sites get listed too.
            count = data.get("url_count") or len(data.get("urls") or [])
            return self._result(
                Status.OK, f"Host of {count} listed malware URLs", Signal.SUSPICIOUS
            )
        family = data.get("signature") or "family unknown"
        return self._result(Status.OK, f"Known malware payload ({family})", Signal.MALICIOUS)
