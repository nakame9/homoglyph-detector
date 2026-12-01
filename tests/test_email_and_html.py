import json
from email.message import EmailMessage

from homoglyph_detector import cli


def test_eml_reports_header_addresses_and_body_links(tmp_path, capsys):
    message = EmailMessage()
    message["From"] = "sender@example.org"
    message["Reply-To"] = "private-reply@example.net"
    message["Return-Path"] = "<bounce@example.com>"
    message.set_content("See https://notes.example.org/?token=PRIVATE_TOKEN.")
    message.add_alternative('<a href="https://docs.example.org/">Docs</a>', subtype="html")
    message.add_attachment("https://attachment.example.org/", subtype="plain", filename="attachment.txt")
    path = tmp_path / "message.eml"
    path.write_bytes(message.as_bytes())

    assert cli.main(["--eml", str(path), "--integration-json"]) == 0
    output = capsys.readouterr().out
    assert "PRIVATE_TOKEN" not in output and "private-reply" not in output
    assert [row["host"] for row in json.loads(output)] == [
        "example.org", "example.net", "example.com", "notes.example.org", "docs.example.org",
    ]


def test_html_batch_renders_redacted_destinations_as_text(capsys):
    assert cli.main(["--html", "https://example.org/?token=PRIVATE_TOKEN", "<script>PRIVATE_NAME</script>"]) in (0, 1, 2)
    output = capsys.readouterr().out
    assert output.startswith("<!doctype html>") and "https://example.org" in output
    assert "<script>" not in output and "PRIVATE_" not in output
    assert output.count("<tr>") == 3
