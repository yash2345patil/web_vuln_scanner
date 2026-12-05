"""Unit tests for vuln_scanner.cli."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from vuln_scanner.cli import main


def test_cli_prints_disclaimer_and_exports_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.headers = {"Content-Type": "text/html"}
    fake_resp.text = "<html><body>Hello</body></html>"

    fake_client = MagicMock()
    fake_client.get.return_value = fake_resp
    monkeypatch.setattr("vuln_scanner.cli.RateLimitedClient", lambda **_kw: fake_client)

    json_out = tmp_path / "out.json"
    html_out = tmp_path / "out.html"

    rc = main(
        [
            "http://localhost:5000",
            "--depth",
            "1",
            "--delay",
            "0",
            "--header",
            "X-Test: 1",
            "--cookie",
            "session=abc",
            "--json-out",
            str(json_out),
            "--html-out",
            str(html_out),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "AUTHORIZED TESTING ONLY" in out
    assert json_out.is_file()
    assert html_out.is_file()


def test_cli_invalid_url_returns_2(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["not-a-valid-url"])
    assert rc == 2
    assert "Invalid target URL" in capsys.readouterr().err
