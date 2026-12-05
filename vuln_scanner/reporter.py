"""Terminal, JSON, and HTML vulnerability report generation."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crawler import CrawlResult
from .scanner import Finding


def build_report_data(
    target_url: str,
    crawl_result: CrawlResult,
    findings: list[Finding],
) -> dict[str, Any]:
    """Build a structured dictionary representing the scan results."""
    return {
        "scanner": "Web Application Vulnerability Scanner",
        "target_url": target_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "pages_crawled": len(crawl_result.visited_urls),
            "forms_discovered": len(crawl_result.forms),
            "query_endpoints_discovered": len(crawl_result.url_params),
            "vulnerabilities_found": len(findings),
        },
        "findings": [f.to_dict() for f in findings],
    }


def print_terminal_summary(
    target_url: str,
    crawl_result: CrawlResult,
    findings: list[Finding],
) -> None:
    """Print a clean, human-readable scan summary to stdout."""
    print("\n" + "=" * 70)
    print("SCAN SUMMARY")
    print("=" * 70)
    print(f"Target URL        : {target_url}")
    print(f"Pages Crawled     : {len(crawl_result.visited_urls)}")
    print(f"Forms Discovered  : {len(crawl_result.forms)}")
    print(f"Query Endpoints   : {len(crawl_result.url_params)}")
    print(f"Findings Detected : {len(findings)}")
    print("=" * 70)

    if not findings:
        print("No Reflected XSS or SQL Injection vulnerabilities detected.")
        return

    for idx, finding in enumerate(findings, start=1):
        print(f"\n[{idx}] {finding.vuln_type} ({finding.severity})")
        print(f"    URL         : {finding.method} {finding.url}")
        print(f"    Parameter   : {finding.parameter}")
        print(f"    Payload     : {finding.payload}")
        print(f"    Evidence    : {finding.evidence}")
        print(f"    Remediation : {finding.remediation}")


def export_json_report(
    report_data: dict[str, Any],
    output_path: Path,
) -> Path:
    """Write the vulnerability report to a JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")
    return output_path


def export_html_report(
    report_data: dict[str, Any],
    output_path: Path,
) -> Path:
    """Write a self-contained, XSS-safe HTML vulnerability report."""
    summary = report_data["summary"]
    findings = report_data["findings"]

    if findings:
        rows_html = "\n".join(
            f"""
            <tr>
              <td><span class="badge {html.escape(f['severity'].lower())}">{html.escape(f['severity'])}</span></td>
              <td>{html.escape(f['vuln_type'])}</td>
              <td><code>{html.escape(f['method'])} {html.escape(f['url'])}</code></td>
              <td><code>{html.escape(f['parameter'])}</code></td>
              <td><code>{html.escape(f['payload'])}</code></td>
              <td>{html.escape(f['evidence'])}</td>
              <td>{html.escape(f['remediation'])}</td>
            </tr>"""
            for f in findings
        )
    else:
        rows_html = (
            '<tr><td colspan="7" class="empty">'
            "No Reflected XSS or SQL Injection vulnerabilities detected."
            "</td></tr>"
        )

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Vulnerability Scan Report - {html.escape(report_data['target_url'])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
    h1 {{ color: #38bdf8; margin-bottom: 0.25rem; }}
    .meta {{ color: #94a3b8; margin-bottom: 1.5rem; font-size: 0.9rem; }}
    .cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 2rem; }}
    .card {{ background: #1e293b; padding: 1rem 1.25rem; border-radius: 8px; min-width: 160px; border: 1px solid #334155; }}
    .card .num {{ font-size: 1.75rem; font-weight: 700; color: #f8fafc; }}
    .card .label {{ font-size: 0.8rem; color: #94a3b8; text-transform: uppercase; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 0.75rem; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; font-size: 0.9rem; }}
    th {{ background: #0b1120; color: #38bdf8; }}
    code {{ background: #0f172a; padding: 0.15rem 0.35rem; border-radius: 4px; color: #fbbf24; word-break: break-all; }}
    .badge {{ padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: 600; font-size: 0.75rem; }}
    .badge.critical {{ background: #991b1b; color: #fecaca; }}
    .badge.high {{ background: #9a3412; color: #fed7aa; }}
    .empty {{ text-align: center; color: #4ade80; padding: 1.5rem; }}
  </style>
</head>
<body>
  <h1>Web Application Vulnerability Report</h1>
  <div class="meta">
    Target: <strong>{html.escape(report_data['target_url'])}</strong> |
    Generated: {html.escape(report_data['generated_at'])}
  </div>
  <div class="cards">
    <div class="card"><div class="num">{summary['pages_crawled']}</div><div class="label">Pages Crawled</div></div>
    <div class="card"><div class="num">{summary['forms_discovered']}</div><div class="label">Forms Found</div></div>
    <div class="card"><div class="num">{summary['query_endpoints_discovered']}</div><div class="label">Query Endpoints</div></div>
    <div class="card"><div class="num">{summary['vulnerabilities_found']}</div><div class="label">Vulnerabilities</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Type</th>
        <th>Endpoint</th>
        <th>Parameter</th>
        <th>Payload</th>
        <th>Evidence</th>
        <th>Remediation</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path
