"""Vulnerability scanner for Reflected XSS and SQL Injection."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import requests

from .crawler import CrawlResult, ExtractedForm
from .http_client import RateLimitedClient
from .payloads import PayloadSet, find_sql_error

XSS_REMEDIATION = (
    "Apply context-aware output encoding (e.g., HTML entity encoding) on all "
    "user-controlled input before rendering, and enforce a strict Content-Security-Policy (CSP)."
)

SQLI_REMEDIATION = (
    "Use parameterized queries (prepared statements) or an ORM with bound parameters "
    "instead of string concatenation, and disable verbose database error messages in production."
)


@dataclass(frozen=True)
class Finding:
    """Represents a detected vulnerability finding."""

    vuln_type: str
    severity: str
    url: str
    method: str
    parameter: str
    payload: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _send_target_request(
    client: RateLimitedClient,
    url: str,
    method: str,
    params_or_data: dict[str, str],
) -> requests.Response | None:
    try:
        if method == "POST":
            return client.post(url, data=params_or_data)
        return client.get(url, params=params_or_data)
    except requests.RequestException:
        return None


def _build_form_data(form: ExtractedForm, target_field: str, payload: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for field in form.fields:
        if field.name == target_field:
            data[field.name] = payload
        else:
            data[field.name] = field.value or "test"
    return data


def _check_xss(
    client: RateLimitedClient,
    url: str,
    method: str,
    param_name: str,
    build_data_fn: Any,
    payloads: tuple[str, ...],
) -> Finding | None:
    for payload in payloads:
        response = _send_target_request(client, url, method, build_data_fn(payload))
        if response is None:
            continue
        if payload in response.text:
            return Finding(
                vuln_type="Reflected XSS",
                severity="High",
                url=url,
                method=method,
                parameter=param_name,
                payload=payload,
                evidence=f"Unescaped payload reflected in HTTP {response.status_code} response body.",
                remediation=XSS_REMEDIATION,
            )
    return None


def _check_sqli(
    client: RateLimitedClient,
    url: str,
    method: str,
    param_name: str,
    build_data_fn: Any,
    payloads: tuple[str, ...],
) -> Finding | None:
    # 1. Error-based SQL injection checks
    for payload in payloads:
        response = _send_target_request(client, url, method, build_data_fn(payload))
        if response is None:
            continue
        error_snippet = find_sql_error(response.text)
        if error_snippet:
            return Finding(
                vuln_type="SQL Injection (Error-Based)",
                severity="Critical",
                url=url,
                method=method,
                parameter=param_name,
                payload=payload,
                evidence=f"Database error signature detected: '{error_snippet}'",
                remediation=SQLI_REMEDIATION,
            )

    # 2. Basic boolean-based comparison check (true vs false condition)
    true_resp = _send_target_request(client, url, method, build_data_fn("1' OR '1'='1"))
    false_resp = _send_target_request(client, url, method, build_data_fn("1' AND '1'='2"))
    if (
        true_resp is not None
        and false_resp is not None
        and true_resp.status_code == 200
        and false_resp.status_code == 200
    ):
        len_diff = abs(len(true_resp.text) - len(false_resp.text))
        if len_diff > 50 and true_resp.text != false_resp.text:
            return Finding(
                vuln_type="SQL Injection (Boolean-Based Indicator)",
                severity="High",
                url=url,
                method=method,
                parameter=param_name,
                payload="1' OR '1'='1 vs 1' AND '1'='2",
                evidence=(
                    f"Significant response length difference ({len(true_resp.text)} vs "
                    f"{len(false_resp.text)} chars) between true and false SQL conditions."
                ),
                remediation=SQLI_REMEDIATION,
            )

    return None


def scan_crawl_results(
    crawl_result: CrawlResult,
    client: RateLimitedClient,
    payloads: PayloadSet | None = None,
) -> list[Finding]:
    """Scan all discovered URL query parameters and HTML forms for XSS and SQLi."""
    active_payloads = payloads or PayloadSet()
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    def _record(finding: Finding | None) -> None:
        if finding is None:
            return
        key = (finding.vuln_type, finding.url, finding.method, finding.parameter)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(finding)

    # Scan URL query parameters
    for url, param_names in sorted(crawl_result.url_params.items()):
        for param_name in sorted(param_names):
            build_query = lambda payload, p=param_name, all_p=param_names: {
                k: (payload if k == p else "test") for k in all_p
            }
            _record(_check_xss(client, url, "GET", param_name, build_query, active_payloads.xss))
            _record(_check_sqli(client, url, "GET", param_name, build_query, active_payloads.sqli))

    # Scan HTML forms
    for form in crawl_result.forms:
        for field in form.fields:
            if field.field_type in ("submit", "button", "reset", "image"):
                continue
            build_form = lambda payload, f=form, name=field.name: _build_form_data(f, name, payload)
            _record(
                _check_xss(
                    client, form.action_url, form.method, field.name, build_form, active_payloads.xss
                )
            )
            _record(
                _check_sqli(
                    client, form.action_url, form.method, field.name, build_form, active_payloads.sqli
                )
            )

    return findings
