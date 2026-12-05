"""Unit tests for vuln_scanner.reporter."""

import json
from pathlib import Path

from vuln_scanner.crawler import CrawlResult
from vuln_scanner.reporter import (
    build_report_data,
    export_html_report,
    export_json_report,
    print_terminal_summary,
)
from vuln_scanner.scanner import Finding


def _sample_finding() -> Finding:
    return Finding(
        vuln_type="Reflected XSS",
        severity="High",
        url="http://test.local/search",
        method="GET",
        parameter="q",
        payload="<script>alert('XSS')</script>",
        evidence="Unescaped payload reflected in HTTP 200 response body.",
        remediation="Encode output.",
    )


def test_export_json_and_html_reports(tmp_path: Path, capsys) -> None:
    crawl = CrawlResult(
        visited_urls=["http://test.local/"],
        url_params={"http://test.local/search": {"q"}},
    )
    findings = [_sample_finding()]
    report_data = build_report_data("http://test.local/", crawl, findings)

    json_path = export_json_report(report_data, tmp_path / "report.json")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["summary"]["vulnerabilities_found"] == 1
    assert loaded["findings"][0]["parameter"] == "q"

    html_path = export_html_report(report_data, tmp_path / "report.html")
    html_text = html_path.read_text(encoding="utf-8")
    assert "&lt;script&gt;alert(&#x27;XSS&#x27;)&lt;/script&gt;" in html_text
    assert "<script>alert('XSS')</script>" not in html_text

    print_terminal_summary("http://test.local/", crawl, findings)
    out = capsys.readouterr().out
    assert "Reflected XSS" in out
    assert "Remediation" in out
