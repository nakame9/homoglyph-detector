"""Domain age over RDAP, the semi-online part (KE-HOACH-PHAT-TRIEN.md section 5).

Detection never needs the network. Only with --rdap, and only for a domain that is not on the bundled
popular list (data/popular-domains.list, CrUX top 10,000), the registrable domain alone is sent to the registry's
RDAP server named in the bundled IANA bootstrap (data/rdap-dns.json). Paths, queries, userinfo, email
local parts and anything about the user stay on the machine. A domain registered less than NEW_DAYS ago
gets a separate notice; it does not change the verdict.
"""
from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import cache
from pathlib import Path
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from publicsuffixlist import PublicSuffixList

from . import __version__
from .context import registrable
from .integrity import read_verified

NEW_DAYS = 14          # proposal in the roadmap; to be measured before 1.0
CACHE_DAYS = 7
TIMEOUT = 5
MAX_RESPONSE = 1 << 20
MAX_LOOKUPS = 20       # per process: registry terms forbid high-volume automated queries (docs/data-sources.md)
_lookups = 0
# What each registry's terms allow (docs/data-sources.md, read 2026-12-05); a server not listed is queried and cached.
# ponytail: a hand-kept table by RDAP host; change a line when a registry answers the project's question.
SERVER_RULES = {
    "rdap.centralnic.com": "no-cache",   # notice: do not store or reproduce the data (asked them, waiting)
    "rdap.nominet.uk": "skip",           # notice: no re-use of any part of the data without prior permission
}

Fetch = Callable[[str], dict]   # URL -> parsed RDAP JSON; raises LookupError for 'not found', OSError otherwise


@dataclass(frozen=True)
class DomainAge:
    domain: str | None        # the registrable domain (the only thing ever sent)
    status: str               # popular | hosted | new | established | unknown
    registered: str | None = None   # YYYY-MM-DD from the RDAP 'registration' event
    age_days: int | None = None
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@cache
def popular() -> frozenset[str]:
    return frozenset(line for line in read_verified("popular-domains.list").splitlines() if line and line[0] != "#")


@cache
def _servers() -> dict[str, str]:
    """TLD -> RDAP base URL (https only) from the IANA bootstrap."""
    servers = {}
    for tlds, urls in json.loads(read_verified("rdap-dns.json"))["services"]:
        https = [u for u in urls if u.startswith("https://")]
        for tld in tlds if https else ():
            servers[tld.lower()] = https[0]
    return servers


@cache
def _icann() -> PublicSuffixList:
    return PublicSuffixList(only_icann=True)


def default_cache_file() -> Path:
    base = os.environ.get("HOMOGLYPH_CACHE_DIR") or os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    return Path(base or Path.home() / ".cache") / "homoglyph-detector" / "rdap.json"


def _fetch(url: str) -> dict:
    request = Request(url, headers={"Accept": "application/rdap+json", "User-Agent": f"homoglyph-detector/{__version__}"})
    try:
        with urlopen(request, timeout=TIMEOUT) as response:   # noqa: S310  (https URL from the IANA bootstrap)
            return json.loads(response.read(MAX_RESPONSE))
    except HTTPError as error:
        if error.code == 404:
            raise LookupError("not found at the registry") from error
        raise OSError(f"registry answered HTTP {error.code}") from error


def _registration(document: dict) -> str | None:
    for event in document.get("events", []):
        if event.get("eventAction") == "registration" and isinstance(event.get("eventDate"), str):
            return event["eventDate"][:10]
    return None


def domain_age(host: str | None, *, now: datetime | None = None, fetch: Fetch | None = None,
               cache_file: Path | None = None) -> DomainAge:
    if not host or "." not in host.strip("."):
        return DomainAge(None, "unknown", reason="no domain name")
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return DomainAge(None, "unknown", reason="an IP address has no registration date")
    except ValueError:
        pass
    domain = registrable(host)[0]
    if domain in popular():
        return DomainAge(domain, "popular")
    platform = _icann().privatesuffix(host)
    if platform and platform != domain:
        return DomainAge(domain, "hosted", reason=f"a site hosted on {platform}: the platform's age says nothing about it")
    server = _servers().get(domain.rsplit(".", 1)[-1])
    if server is None:
        return DomainAge(domain, "unknown", reason=f"no RDAP server for .{domain.rsplit('.', 1)[-1]}")
    rule = SERVER_RULES.get(urlsplit(server).hostname or "")
    if rule == "skip":
        return DomainAge(domain, "unknown", reason="not looked up: the registry's terms do not allow re-using its data")

    now = now or datetime.now(timezone.utc)
    cache_file = cache_file or default_cache_file()
    try:
        cached = {} if rule == "no-cache" else json.loads(cache_file.read_text("utf-8"))
    except (OSError, ValueError):
        cached = {}
    cached = cached if isinstance(cached, dict) else {}
    try:   # a damaged or foreign cache entry counts as missing
        entry = cached[domain]
        fresh = (now - datetime.fromisoformat(entry["checked"])).days < CACHE_DAYS
        registered = entry["registered"] if fresh and isinstance(entry["registered"], str) else None
    except (KeyError, TypeError, ValueError):
        registered = None
    if registered is None:
        global _lookups
        if _lookups >= MAX_LOOKUPS:
            return DomainAge(domain, "unknown", reason=f"not looked up: at most {MAX_LOOKUPS} lookups per run")
        _lookups += 1
        try:
            registered = _registration((fetch or _fetch)(f"{server.rstrip('/')}/domain/{domain}"))
        except LookupError as error:
            return DomainAge(domain, "unknown", reason=str(error))
        except (OSError, ValueError) as error:   # offline, timeout, server error, bad JSON
            return DomainAge(domain, "unknown", reason=f"lookup failed: {error}")
        if registered and rule != "no-cache":
            cached[domain] = {"registered": registered, "checked": now.isoformat()}
            try:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                cache_file.write_text(json.dumps(cached), "utf-8")
            except OSError:
                pass   # a read-only cache only costs another lookup
    if not registered:
        return DomainAge(domain, "unknown", reason="the registry gives no registration date")
    try:
        age = (now.date() - datetime.fromisoformat(registered).date()).days
    except ValueError:
        return DomainAge(domain, "unknown", reason="the registry gives an invalid registration date")
    return DomainAge(domain, "new" if age < NEW_DAYS else "established", registered, age)
