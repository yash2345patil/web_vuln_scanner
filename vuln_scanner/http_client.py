"""Rate-limited HTTP client wrapper built on requests.Session."""

from __future__ import annotations

import time
from typing import Any

import requests


class RateLimitedClient:
    """HTTP client supporting custom headers, cookies, timeouts, and rate-limiting."""

    def __init__(
        self,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
        delay: float = 0.2,
        session: requests.Session | None = None,
    ) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout
        self.delay = max(0.0, delay)
        self._last_request_ts: float = 0.0

        self.session.headers.setdefault(
            "User-Agent",
            "Authorized-WebVulnScanner/1.0 (Educational Security Audit)",
        )
        if headers:
            self.session.headers.update(headers)
        if cookies:
            self.session.cookies.update(cookies)

    def _wait_rate_limit(self) -> None:
        if self.delay <= 0 or self._last_request_ts == 0.0:
            return
        elapsed = time.monotonic() - self._last_request_ts
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        """Send an HTTP request with rate-limiting and default timeout."""
        self._wait_rate_limit()
        kwargs.setdefault("timeout", self.timeout)
        try:
            return self.session.request(method=method.upper(), url=url, **kwargs)
        finally:
            self._last_request_ts = time.monotonic()

    def get(self, url: str, params: dict[str, str] | None = None) -> requests.Response:
        return self.request("GET", url, params=params)

    def post(self, url: str, data: dict[str, str] | None = None) -> requests.Response:
        return self.request("POST", url, data=data)
