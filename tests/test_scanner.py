"""Unit tests for vuln_scanner.scanner using mocked HTTP responses."""

from unittest.mock import MagicMock

from vuln_scanner.crawler import CrawlResult, ExtractedForm, FormField
from vuln_scanner.payloads import PayloadSet
from vuln_scanner.scanner import scan_crawl_results


def _mock_response(text: str, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    return resp


def test_detects_reflected_xss_in_query_param() -> None:
    crawl = CrawlResult(
        visited_urls=["http://test.local/search?q=hello"],
        url_params={"http://test.local/search": {"q"}},
    )

    client = MagicMock()
    client.get.side_effect = lambda _url, params=None: _mock_response(
        f"Results for: {params['q']}"
    )

    findings = scan_crawl_results(
        crawl,
        client,
        payloads=PayloadSet(xss=("<script>alert('XSS')</script>",), sqli=("'",)),
    )
    assert len(findings) == 1
    assert findings[0].vuln_type == "Reflected XSS"
    assert findings[0].parameter == "q"
    assert findings[0].method == "GET"


def test_ignores_html_escaped_xss_payload() -> None:
    crawl = CrawlResult(
        visited_urls=["http://test.local/search?q=hello"],
        url_params={"http://test.local/search": {"q"}},
    )

    client = MagicMock()
    client.get.side_effect = lambda _url, params=None: _mock_response("Safe output")

    findings = scan_crawl_results(
        crawl,
        client,
        payloads=PayloadSet(xss=("<script>alert('XSS')</script>",), sqli=("'",)),
    )
    assert findings == []


def test_detects_error_based_sqli_in_post_form() -> None:
    form = ExtractedForm(
        page_url="http://test.local/login",
        action_url="http://test.local/login",
        method="POST",
        fields=(FormField(name="username", field_type="text"),),
    )
    crawl = CrawlResult(visited_urls=["http://test.local/login"], forms=[form])

    client = MagicMock()
    client.post.side_effect = lambda _url, data=None: _mock_response(
        "You have an error in your SQL syntax; check the manual"
        if "'" in data["username"]
        else "Invalid login"
    )

    findings = scan_crawl_results(
        crawl,
        client,
        payloads=PayloadSet(xss=("<script>alert(1)</script>",), sqli=("'",)),
    )
    assert len(findings) == 1
    assert findings[0].vuln_type == "SQL Injection (Error-Based)"
    assert findings[0].severity == "Critical"
    assert findings[0].method == "POST"
    assert findings[0].parameter == "username"


def test_detects_boolean_based_sqli_indicator() -> None:
    crawl = CrawlResult(
        visited_urls=["http://test.local/item?id=1"],
        url_params={"http://test.local/item": {"id"}},
    )

    def fake_get(_url: str, params: dict[str, str] | None = None) -> MagicMock:
        val = (params or {}).get("id", "")
        if "OR '1'='1" in val:
            return _mock_response("Item details: " + ("A" * 120))
        return _mock_response("Not found")

    client = MagicMock()
    client.get.side_effect = fake_get

    findings = scan_crawl_results(
        crawl,
        client,
        payloads=PayloadSet(xss=("<script>alert(1)</script>",), sqli=("'",)),
    )
    assert len(findings) == 1
    assert "Boolean-Based" in findings[0].vuln_type
