"""Command-line interface for the Web Application Vulnerability Scanner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence
from urllib.parse import urlparse

from .crawler import crawl_target
from .http_client import RateLimitedClient
from .payloads import load_payloads
from .reporter import (
    build_report_data,
    export_html_report,
    export_json_report,
    print_terminal_summary,
)
from .scanner import scan_crawl_results

DISCLAIMER = """\
========================================================================
[!] AUTHORIZED TESTING ONLY - LEGAL DISCLAIMER
This tool is intended strictly for educational purposes and authorized
security assessments on systems you own or have explicit permission
to test. Unauthorized scanning is illegal and unethical.
========================================================================"""


def _parse_key_value_pairs(items: list[str], separator: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in items:
        if separator not in item:
            raise ValueError(f"Invalid format '{item}'. Expected 'Key{separator}Value'.")
        key, value = item.split(separator, 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Empty key in '{item}'.")
        parsed[key] = value.strip()
    return parsed


def _validate_target_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Invalid target URL '{url}'. Provide a full http:// or https:// URL."
        )
    return url


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln-scanner",
        description="Authorized Web Application Vulnerability Scanner (Reflected XSS & SQLi).",
    )
    parser.add_argument("url", help="Target URL to crawl and scan (e.g., http://localhost:5000).")
    parser.add_argument(
        "--depth",
        type=int,
        default=2,
        help="Maximum crawl depth within the target domain (default: 2).",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=50,
        help="Maximum number of pages to crawl (default: 50).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP request timeout in seconds (default: 10.0).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.2,
        help="Delay in seconds between HTTP requests for rate-limiting (default: 0.2).",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Custom HTTP header as 'Key: Value' (repeatable).",
    )
    parser.add_argument(
        "--cookie",
        action="append",
        default=[],
        help="Custom cookie as 'Name=Value' (repeatable).",
    )
    parser.add_argument(
        "--payloads",
        type=Path,
        default=None,
        help="Path to a custom JSON payloads file with 'xss' and 'sqli' arrays.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Export vulnerability report to a JSON file.",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=None,
        help="Export vulnerability report to an HTML file.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    print(DISCLAIMER)
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        target_url = _validate_target_url(args.url)
        headers = _parse_key_value_pairs(args.header, ":")
        cookies = _parse_key_value_pairs(args.cookie, "=")
        payloads = load_payloads(args.payloads)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    client = RateLimitedClient(
        headers=headers,
        cookies=cookies,
        timeout=args.timeout,
        delay=args.delay,
    )

    print(f"\n[*] Crawling {target_url} (depth={args.depth}, max_pages={args.max_pages})...")
    crawl_result = crawl_target(
        start_url=target_url,
        client=client,
        max_depth=args.depth,
        max_pages=args.max_pages,
    )

    print("[*] Testing discovered forms and query parameters...")
    findings = scan_crawl_results(crawl_result, client, payloads=payloads)

    print_terminal_summary(target_url, crawl_result, findings)
    report_data = build_report_data(target_url, crawl_result, findings)

    if args.json_out is not None:
        saved_json = export_json_report(report_data, args.json_out)
        print(f"\n[+] JSON report saved to: {saved_json}")

    if args.html_out is not None:
        saved_html = export_html_report(report_data, args.html_out)
        print(f"[+] HTML report saved to: {saved_html}")

    return 1 if findings else 0
