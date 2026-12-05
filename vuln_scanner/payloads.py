"""Configurable vulnerability detection payloads and database error signatures."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_XSS_PAYLOADS: tuple[str, ...] = (
    "<script>alert('XSS')</script>",
    '"><img src=x onerror=alert(1)>',
    "'><svg/onload=alert(1)>",
)

DEFAULT_SQLI_PAYLOADS: tuple[str, ...] = (
    "'",
    '"',
    "' OR '1'='1",
    '" OR "1"="1',
)

SQL_ERROR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    re.compile(r"warning:\s*mysql", re.IGNORECASE),
    re.compile(r"unclosed quotation mark after the character string", re.IGNORECASE),
    re.compile(r"quoted string not properly terminated", re.IGNORECASE),
    re.compile(r"sqlite3?\.operationalerror", re.IGNORECASE),
    re.compile(r"near \".*\": syntax error", re.IGNORECASE),
    re.compile(r"pg_query\(\):|postgresql.*error", re.IGNORECASE),
    re.compile(r"ora-\d{5}:", re.IGNORECASE),
    re.compile(r"microsoft ole db provider for sql server", re.IGNORECASE),
    re.compile(r"sqlstate\[\w+\]", re.IGNORECASE),
)


@dataclass(frozen=True)
class PayloadSet:
    """Container for XSS and SQLi test payloads."""

    xss: tuple[str, ...] = DEFAULT_XSS_PAYLOADS
    sqli: tuple[str, ...] = DEFAULT_SQLI_PAYLOADS


def load_payloads(payload_file: Path | None = None) -> PayloadSet:
    """Load custom payloads from a JSON file, falling back to defaults."""
    if payload_file is None:
        return PayloadSet()
    if not payload_file.is_file():
        raise FileNotFoundError(f"Payload file not found: {payload_file}")

    data = json.loads(payload_file.read_text(encoding="utf-8"))
    xss = tuple(data.get("xss", DEFAULT_XSS_PAYLOADS))
    sqli = tuple(data.get("sqli", DEFAULT_SQLI_PAYLOADS))
    return PayloadSet(xss=xss, sqli=sqli)


def find_sql_error(response_text: str) -> str | None:
    """Return the first matching SQL error snippet if present in response_text."""
    for pattern in SQL_ERROR_PATTERNS:
        match = pattern.search(response_text)
        if match:
            return match.group(0)
    return None
