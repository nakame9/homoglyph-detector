"""--rdap: offline tests with recorded-shape RDAP answers; CI never calls the network."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from homoglyph_detector import cli
from homoglyph_detector import rdap
from homoglyph_detector.rdap import domain_age

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)


def answer(date: str) -> dict:   # trimmed from a real rdap.verisign.com answer for google.com
    return {"objectClassName": "domain", "ldhName": "EXAMPLE.COM",
            "events": [{"eventAction": "registration", "eventDate": f"{date}T04:00:00Z"},
                       {"eventAction": "expiration", "eventDate": "2028-09-14T04:00:00Z"}]}


def no_network(url):
    raise AssertionError(f"unexpected lookup {url}")


@pytest.fixture(autouse=True)
def fresh_lookup_budget(monkeypatch):
    monkeypatch.setattr(rdap, "_lookups", 0)


@pytest.fixture
def cache(tmp_path):
    return tmp_path / "rdap.json"


@pytest.mark.parametrize("host, status", [
    ("google.com", "popular"), ("mail.google.com", "popular"),
    ("someone.github.io", "hosted"), ("shop.pages.dev", "hosted"),
    ("evil-example.vn", "unknown"), ("192.0.2.1", "unknown"), ("localhost", "unknown"), (None, "unknown"),
])
def test_no_lookup_for_popular_hosted_ip_or_tld_without_rdap(host, status, cache):
    assert domain_age(host, now=NOW, fetch=no_network, cache_file=cache).status == status


def test_only_the_registrable_domain_is_sent_and_new_domains_are_flagged(cache):
    sent = []
    age = domain_age("login.evil-example-shop.com", now=NOW, cache_file=cache,
                     fetch=lambda url: sent.append(url) or answer("2026-12-01"))
    assert sent == ["https://rdap.verisign.com/com/v1/domain/evil-example-shop.com"]
    assert (age.status, age.registered, age.age_days) == ("new", "2026-12-01", 4)


def test_old_domain_is_established_and_cached(cache):
    assert domain_age("example-old.com", now=NOW, fetch=lambda url: answer("1997-09-15"),
                      cache_file=cache).status == "established"
    assert domain_age("example-old.com", now=NOW, fetch=no_network, cache_file=cache).registered == "1997-09-15"


def test_cache_expires_and_damaged_cache_is_ignored(cache):
    cache.write_text(json.dumps({"a-example.com": {"registered": "2000-01-01", "checked": "2026-11-01T00:00:00+00:00"},
                                 "b-example.com": {"checked": "nonsense"}}), "utf-8")
    for host in ("a-example.com", "b-example.com"):
        assert domain_age(host, now=NOW, fetch=lambda url: answer("2026-12-04"), cache_file=cache).status == "new"
    cache.write_text("not json", "utf-8")
    assert domain_age("c-example.com", now=NOW, fetch=lambda url: answer("2001-01-01"),
                      cache_file=cache).status == "established"


@pytest.mark.parametrize("error, reason", [(LookupError("not found at the registry"), "not found"),
                                           (OSError("timed out"), "lookup failed")])
def test_failed_lookup_never_claims_an_age(error, reason, cache):
    def fail(url):
        raise error
    age = domain_age("x-example.com", now=NOW, fetch=fail, cache_file=cache)
    assert age.status == "unknown" and age.registered is None and reason in age.reason
    assert not cache.exists()


def test_answer_without_registration_date_is_unknown(cache):
    age = domain_age("x-example.com", now=NOW, fetch=lambda url: {"events": []}, cache_file=cache)
    assert age.status == "unknown"


def test_cli_rdap_adds_a_notice_and_keeps_the_exit_code(monkeypatch, capsys, cache):
    registered = (datetime.now(timezone.utc) - timedelta(days=2)).date().isoformat()   # the CLI uses the real clock
    monkeypatch.setattr(rdap, "_fetch", lambda url: answer(registered))
    monkeypatch.setenv("HOMOGLYPH_CACHE_DIR", str(cache.parent))
    assert cli.main(["new-example-shop.com"]) == cli.main(["--rdap", "new-example-shop.com"]) == 0
    assert "NEW DOMAIN" in capsys.readouterr().out
    assert cli.main(["--rdap", "--json", "new-example-shop.com"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["domain_age"]["status"] == "new"


def test_cli_without_rdap_never_looks_up(monkeypatch, capsys):
    monkeypatch.setattr(rdap, "_fetch", no_network)
    assert cli.main(["--json", "new-example-shop.com"]) == 0
    assert "domain_age" not in json.loads(capsys.readouterr().out)[0]


def test_bundled_popular_list_and_bootstrap_are_sealed():
    assert "google.com" in rdap.popular() and len(rdap.popular()) > 5000
    assert rdap._servers()["com"].startswith("https://")


def test_lookups_per_run_are_capped(cache):
    for i in range(rdap.MAX_LOOKUPS):
        assert domain_age(f"site{i}-example.com", now=NOW, fetch=lambda url: answer("2001-01-01"),
                          cache_file=cache).status == "established"
    age = domain_age("one-more-example.com", now=NOW, fetch=no_network, cache_file=cache)
    assert age.status == "unknown" and "lookups per run" in age.reason
    assert domain_age("site0-example.com", now=NOW, fetch=no_network, cache_file=cache).status == "established"


def test_registry_rules_skip_nominet_and_never_cache_centralnic(cache):
    assert rdap._servers()["jobs"].startswith("https://rdap.nominet.uk/")
    age = domain_age("hiring-example.jobs", now=NOW, fetch=no_network, cache_file=cache)
    assert age.status == "unknown" and "terms" in age.reason
    sent = []
    assert domain_age("shop-example.xyz", now=NOW, cache_file=cache,
                      fetch=lambda url: sent.append(url) or answer("2026-12-02")).status == "new"
    assert sent == ["https://rdap.centralnic.com/xyz/domain/shop-example.xyz"] and not cache.exists()
    cache.write_text(json.dumps({"shop-example.xyz": {"registered": "1999-01-01", "checked": NOW.isoformat()}}), "utf-8")
    assert domain_age("shop-example.xyz", now=NOW, cache_file=cache,
                      fetch=lambda url: answer("2026-12-02")).status == "new"   # an old cache entry is not used either
