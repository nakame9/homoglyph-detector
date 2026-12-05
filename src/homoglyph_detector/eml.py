"""Extract sender addresses (and, on request, links) from a local email without opening any URL."""
import re
from collections.abc import Iterator
from email import policy
from email.errors import MessageError
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser

MAX_EML_BYTES = 1_048_576
_LINK = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


class EmailInputError(ValueError):
    """An email could not be read within the supported input format and size."""


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.targets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("a", "area"):
            for name, value in attrs:
                if name == "href" and value:
                    target = value.strip()
                    if target.lower().startswith(("http://", "https://", "//")):
                        self.targets.append(target)


def read_eml(path: str, links: bool = False) -> Iterator[str]:
    """Display names and addresses from From, Reply-To and Return-Path. The body is content: it is read only
    with links=True, and then only for http(s) links in text/plain and text/html parts, never attachments."""
    with open(path, "rb") as stream:
        raw = stream.read(MAX_EML_BYTES + 1)
    if len(raw) > MAX_EML_BYTES:
        raise EmailInputError(f"EML exceeds {MAX_EML_BYTES} bytes")

    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
        for header in ("From", "Reply-To", "Return-Path"):
            values = [str(value) for value in message.get_all(header, [])]
            for name, address in getaddresses(values):
                if name:
                    yield name
                if address:
                    yield address
        if not links:
            return

        parts = [message]
        while parts:
            part = parts.pop()
            if part.get_content_disposition() == "attachment" or part.get_filename() is not None:
                continue
            if part.get_content_maintype() == "multipart":
                parts.extend(reversed(list(part.iter_parts())))
                continue
            content_type = part.get_content_type()
            if content_type not in ("text/plain", "text/html"):
                continue
            payload = part.get_payload(decode=True) or b""
            try:
                body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            except LookupError:
                body = payload.decode("utf-8", errors="replace")
            if content_type == "text/html":
                links = _Links()
                links.feed(body)
                links.close()
                yield from links.targets
            else:
                for match in _LINK.finditer(body):
                    yield match[0].rstrip(".,;:!?)")
    except (MessageError, ValueError, IndexError, RecursionError) as error:
        raise EmailInputError("cannot parse EML message") from error
