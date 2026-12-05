# Web Application Vulnerability Scanner

A modular Python security assessment tool built with `requests` and `BeautifulSoup` to crawl authorized web applications, discover attack surfaces (forms & query parameters), and detect **Reflected XSS** and **SQL Injection** vulnerabilities.

> **Legal & Ethical Disclaimer:** This tool is strictly for **educational purposes and authorized security testing** on applications you own or have explicit written permission to assess. Unauthorized scanning is illegal.

---

## Key Features

- **Same-Domain BFS Crawler (`--depth`)**: Crawls target URLs up to a configurable depth while staying strictly within the target domain.
- **Attack Surface Discovery**: Automatically extracts HTML `<form>` elements (`input`, `textarea`, `select`) and URL query parameters.
- **Vulnerability Detection**:
  - **Reflected XSS**: Tests for unescaped payload reflection in HTTP responses.
  - **SQL Injection**: Performs error-based signature matching (MySQL, PostgreSQL, SQLite, MSSQL, Oracle) and boolean-based response comparison checks.
- **Configurable Scanning**: Supports custom payload files (`--payloads`), custom HTTP headers (`--header`), session cookies (`--cookie`), request timeouts (`--timeout`), and rate-limiting (`--delay`).
- **Actionable Reporting**: Generates a clean terminal summary plus exportable **JSON** and **HTML** reports with severity, endpoint, parameter, payload, evidence, and remediation guidance.
- **Mocked Unit Test Suite**: Full `pytest` coverage using mocked HTTP responses (no live target required to run tests).

---

## Architecture

```text
task2_web_vuln_scanner/
├── vuln_scanner/
│   ├── __init__.py
│   ├── __main__.py       # `python -m vuln_scanner` entry point
│   ├── http_client.py    # Rate-limited requests.Session wrapper
│   ├── crawler.py        # Same-domain BFS crawler & form/param extractor
│   ├── payloads.py       # Configurable XSS/SQLi payloads & DB error signatures
│   ├── scanner.py        # Reflected XSS & SQLi detection engine
│   ├── reporter.py       # Terminal, JSON, and XSS-safe HTML reporting
│   └── cli.py            # CLI parser & startup legal disclaimer
└── tests/                # Mocked pytest unit tests
```

---

## Installation

```bash
pip install -r requirements.txt
```

---

## Usage

Run from inside `task2_web_vuln_scanner/`:

### Basic Scan
```bash
python -m vuln_scanner http://localhost:5000 --depth 2
```

### Authenticated Scan with Rate-Limiting & Reports
```bash
python -m vuln_scanner http://localhost:5000 \
  --depth 2 \
  --delay 0.5 \
  --timeout 10 \
  --header "Authorization: Bearer <token>" \
  --cookie "session=abc123" \
  --json-out reports/scan.json \
  --html-out reports/scan.html
```

### Using Custom Payloads (`--payloads`)
Create a `payloads.json` file:
```json
{
  "xss": ["<script>alert('XSS')</script>"],
  "sqli": ["'", "\"", "' OR '1'='1"]
}
```
Then pass `--payloads payloads.json`.

---

## Running Tests

```bash
pytest -v
```
