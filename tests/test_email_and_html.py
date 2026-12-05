import json

import pytest
from email.message import EmailMessage

from homoglyph_detector import cli


def _message(tmp_path):
    message = EmailMessage()
    message["From"] = "sender@example.org"
    message["Reply-To"] = "private-reply@example.net"
    message["Return-Path"] = "<bounce@example.com>"
    message.set_content("See https://notes.example.org/?token=PRIVATE_TOKEN.")
    message.add_alternative('<a href="https://docs.example.org/">Docs</a>', subtype="html")
    message.add_attachment("https://attachment.example.org/", subtype="plain", filename="attachment.txt")
    path = tmp_path / "message.eml"
    path.write_bytes(message.as_bytes())
    return path


def test_eml_reads_only_the_sender_headers_by_default(tmp_path, capsys):
    """The message body is content: without --eml-links it is not read at all."""
    assert cli.main(["--eml", str(_message(tmp_path)), "--integration-json"]) == 0
    output = capsys.readouterr().out
    assert "notes.example.org" not in output and "docs.example.org" not in output
    assert [row["host"] for row in json.loads(output)] == ["example.org", "example.net", "example.com"]


def test_eml_links_reports_header_addresses_and_body_links(tmp_path, capsys):
    assert cli.main(["--eml", str(_message(tmp_path)), "--eml-links", "--integration-json"]) == 0
    output = capsys.readouterr().out
    assert "PRIVATE_TOKEN" not in output and "private-reply" not in output
    assert [row["host"] for row in json.loads(output)] == [
        "example.org", "example.net", "example.com", "notes.example.org", "docs.example.org",
    ]


def test_eml_links_needs_eml(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--eml-links", "example.org"])
    assert exit_info.value.code == 3   # invalid arguments


def test_html_batch_renders_redacted_destinations_as_text(capsys):
    assert cli.main(["--html", "https://example.org/?token=PRIVATE_TOKEN", "<script>PRIVATE_NAME</script>"]) in (0, 1, 2)
    output = capsys.readouterr().out
    assert output.startswith("<!doctype html>") and "https://example.org" in output
    assert "<script>" not in output and "PRIVATE_" not in output
    assert output.count("<tr>") == 3
