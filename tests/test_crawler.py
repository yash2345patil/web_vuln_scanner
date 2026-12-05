"""Unit tests for vuln_scanner.crawler using mocked HTTP responses."""

from unittest.mock import MagicMock

from vuln_scanner.crawler import crawl_target, extract_forms, is_same_domain


def _mock_response(html: str, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = html
    resp.headers = {"Content-Type": "text/html; charset=utf-8"}
    return resp


def test_is_same_domain() -> None:
    assert is_same_domain("https://example.com", "https://example.com/login")
    assert not is_same_domain("https://example.com", "https://evil.com/phish")
    assert not is_same_domain("https://example.com", "mailto:test@example.com")


def test_extract_forms_parses_inputs_textarea_and_select() -> None:
    html = """
    <html><body>
      <form action="/search" method="POST">
        <input type="text" name="q" value="">
        <textarea name="notes">hi</textarea>
        <select name="category">
          <option value="all" selected>All</option>
        </select>
        <input type="submit" value="Go">
      </form>
    </body></html>
    """
    forms = extract_forms(html, "http://test.local/index.html")
    assert len(forms) == 1
    form = forms[0]
    assert form.action_url == "http://test.local/search"
    assert form.method == "POST"
    assert [f.name for f in form.fields] == ["q", "notes", "category"]


def test_crawl_target_respects_depth_and_domain() -> None:
    pages = {
        "http://test.local/": _mock_response(
            '<a href="/about?id=1">About</a><a href="https://external.org/">External</a>'
        ),
        "http://test.local/about?id=1": _mock_response(
            '<a href="/deep">Deep</a><form action="/submit"><input name="user"></form>'
        ),
        "http://test.local/deep": _mock_response("<p>Level 2</p>"),
    }

    client = MagicMock()
    client.get.side_effect = lambda url, **_kwargs: pages[url]

    result = crawl_target("http://test.local/", client=client, max_depth=1)
    assert "http://test.local/" in result.visited_urls
    assert "http://test.local/about?id=1" in result.visited_urls
    assert "http://test.local/deep" not in result.visited_urls
    assert "https://external.org/" not in result.visited_urls
    assert result.url_params == {"http://test.local/about": {"id"}}
    assert len(result.forms) == 1
