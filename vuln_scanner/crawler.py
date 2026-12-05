"""Same-domain web crawler and HTML form/parameter extractor."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

from .http_client import RateLimitedClient


@dataclass(frozen=True)
class FormField:
    """Represents an HTML form input/textarea/select field."""

    name: str
    field_type: str
    value: str = ""


@dataclass(frozen=True)
class ExtractedForm:
    """Represents an HTML form discovered on a page."""

    page_url: str
    action_url: str
    method: str
    fields: tuple[FormField, ...] = ()


@dataclass
class CrawlResult:
    """Aggregated crawl output: visited URLs, discovered query params, and forms."""

    visited_urls: list[str] = field(default_factory=list)
    url_params: dict[str, set[str]] = field(default_factory=dict)
    forms: list[ExtractedForm] = field(default_factory=list)


def normalize_url(url: str) -> str:
    """Strip URL fragment while preserving scheme, netloc, path, and query."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    return urlunparse((parsed.scheme, parsed.netloc, path, parsed.params, parsed.query, ""))


def is_same_domain(base_url: str, candidate_url: str) -> bool:
    """Check whether candidate_url shares the same scheme and host as base_url."""
    base = urlparse(base_url)
    cand = urlparse(candidate_url)
    if cand.scheme not in ("http", "https"):
        return False
    return base.netloc.lower() == cand.netloc.lower()


def extract_forms(html: str, page_url: str) -> list[ExtractedForm]:
    """Extract all HTML forms and their input fields from an HTML document."""
    soup = BeautifulSoup(html, "html.parser")
    forms: list[ExtractedForm] = []

    for form_tag in soup.find_all("form"):
        raw_action = form_tag.get("action") or page_url
        action_url = normalize_url(urljoin(page_url, str(raw_action)))
        method = str(form_tag.get("method") or "GET").strip().upper()
        if method not in ("GET", "POST"):
            method = "GET"

        fields: list[FormField] = []
        for inp in form_tag.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            if inp.name == "textarea":
                field_type = "textarea"
                value = inp.get_text() or ""
            elif inp.name == "select":
                field_type = "select"
                option = inp.find("option", selected=True) or inp.find("option")
                value = str(option.get("value", option.get_text())) if option else ""
            else:
                field_type = str(inp.get("type") or "text").lower()
                value = str(inp.get("value") or "")
            fields.append(FormField(name=str(name), field_type=field_type, value=value))

        forms.append(
            ExtractedForm(
                page_url=page_url,
                action_url=action_url,
                method=method,
                fields=tuple(fields),
            )
        )

    return forms


def extract_links(html: str, page_url: str, base_url: str) -> list[str]:
    """Extract unique same-domain links from anchor tags."""
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    seen: set[str] = set()

    for anchor in soup.find_all("a", href=True):
        absolute = normalize_url(urljoin(page_url, str(anchor["href"])))
        if is_same_domain(base_url, absolute) and absolute not in seen:
            seen.add(absolute)
            links.append(absolute)

    return links


def crawl_target(
    start_url: str,
    client: RateLimitedClient,
    max_depth: int = 2,
    max_pages: int = 100,
) -> CrawlResult:
    """Crawl start_url using BFS up to max_depth within the same domain."""
    if max_depth < 0:
        raise ValueError("max_depth must be >= 0.")

    root = normalize_url(start_url)
    queue: deque[tuple[str, int]] = deque([(root, 0)])
    visited: set[str] = set()
    result = CrawlResult()

    while queue and len(visited) < max_pages:
        current_url, depth = queue.popleft()
        if current_url in visited:
            continue
        visited.add(current_url)

        parsed = urlparse(current_url)
        query_keys = set(parse_qs(parsed.query, keep_blank_values=True).keys())
        if query_keys:
            base_no_query = urlunparse(
                (parsed.scheme, parsed.netloc, parsed.path or "/", "", "", "")
            )
            result.url_params.setdefault(base_no_query, set()).update(query_keys)

        try:
            response = client.get(current_url)
        except requests.RequestException:
            continue

        result.visited_urls.append(current_url)
        content_type = response.headers.get("Content-Type", "").lower()
        if "html" not in content_type and "<html" not in response.text.lower():
            continue

        result.forms.extend(extract_forms(response.text, current_url))

        if depth < max_depth:
            for link in extract_links(response.text, current_url, root):
                if link not in visited:
                    queue.append((link, depth + 1))

    return result
