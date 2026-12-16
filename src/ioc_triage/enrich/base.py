"""Behaviour shared by all lookup sources."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import requests

from ..models import IOC, IOCType, Signal, SourceResult, Status

TIMEOUT_SECONDS = 20


class Source(ABC):
    """One intelligence service.

    ``lookup`` never raises for service problems: a failed lookup is reported
    as UNAVAILABLE so that it cannot be mistaken for a clean result.
    """

    name: str
    supported: frozenset[IOCType]

    def __init__(self, api_key: str, session: requests.Session | None = None) -> None:
        self.api_key = api_key.strip()
        self.session = session or requests.Session()

    def lookup(self, ioc: IOC) -> SourceResult:
        if ioc.type not in self.supported:
            return self._result(Status.SKIPPED, f"Does not cover {ioc.type.value}")
        if not self.api_key:
            return self._result(Status.UNAVAILABLE, "No API key configured")
        try:
            response = self._request(ioc)
            if response.status_code == 404:
                return self._result(Status.NOT_FOUND, "No record")
            if response.status_code in (401, 403):
                return self._result(Status.UNAVAILABLE, "API key rejected")
            if response.status_code == 429:
                return self._result(Status.UNAVAILABLE, "Rate limit reached")
            if not response.ok:
                return self._result(Status.UNAVAILABLE, f"HTTP {response.status_code}")
            return self._parse(ioc, response.json())
        except requests.JSONDecodeError:
            return self._result(Status.UNAVAILABLE, "Unexpected response")
        except requests.RequestException as error:
            # Only the class name: messages can contain the request URL.
            return self._result(Status.UNAVAILABLE, f"Request failed ({type(error).__name__})")
        except (KeyError, TypeError, ValueError, AttributeError):
            return self._result(Status.UNAVAILABLE, "Unexpected response")

    def _result(
        self, status: Status, summary: str, signal: Signal = Signal.UNKNOWN
    ) -> SourceResult:
        return SourceResult(self.name, status, summary, signal)

    @abstractmethod
    def _request(self, ioc: IOC) -> requests.Response: ...

    @abstractmethod
    def _parse(self, ioc: IOC, data: Any) -> SourceResult: ...
