import hashlib
import json
from pathlib import Path

import pytest

from homoglyph_detector import analyze
from homoglyph_detector.analyzer import run_engines
from homoglyph_detector.context import prepare
from homoglyph_detector.brands import load_brands
from homoglyph_detector.engines import ENGINES, EngineResult
from homoglyph_detector.scoring import calibration, probability, verdict

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ["p\u0430ypal.com", "5hopee.vn", "paypal-login.com", "xn--a.com", "paypal.com", "G\u043e\u043egle support"]


@pytest.mark.parametrize("raw", SAMPLES)
def test_engines_are_independent(raw):
    """Each engine alone gives the same result as inside the pipeline, and only tags its own findings."""
    ctx, brands = prepare(raw), load_brands()
    _, together = run_engines(raw)
    for name, engine in ENGINES.items():
        alone = engine(ctx, brands)
        assert isinstance(alone, EngineResult) and 0 <= alone.score <= 1
        assert alone.score == together[name].score
        assert {f.engine for f in alone.findings} <= {name}


def test_report_is_more_than_true_false():
    report = analyze("p\u0430ypal.com")
    assert set(report.engine_scores) == set(ENGINES)
    assert 0 <= report.probability <= 1 and report.risk_score == round(100 * report.probability)
    assert report.verdict == verdict(report.probability) == "MALICIOUS"
    assert {f.engine for f in report.findings} >= {"unicode", "brand"}


def test_repeated_evidence_counts_once():
    result = EngineResult("x")
    for _ in range(3):
        result.add("same_kind", "medium", "")
    assert result.noisy_or().score == 0.5


def test_more_evidence_never_lowers_the_risk():
    weights = calibration()["weights"]
    assert set(weights) == set(ENGINES) and all(w >= 0 for w in weights.values())
    nothing = {name: 0.0 for name in ENGINES}
    for name in ENGINES:
        assert probability({**nothing, name: 1.0}) >= probability(nothing)


def test_calibration_was_fitted_on_the_committed_benchmark():
    model = calibration()
    dataset = ROOT / model["dataset"]["file"]
    assert hashlib.sha256(dataset.read_bytes()).hexdigest() == model["dataset"]["sha256"], (
        "benchmark/dataset.jsonl changed: run python benchmark/calibrate.py")
    rows = dataset.read_text("ascii").splitlines()
    assert len(rows) == model["dataset"]["rows"] and all(json.loads(row)["label"] in (0, 1) for row in rows[:50])


def test_benchmark_was_built_from_the_bundled_brand_db():
    # The attacks are generated from the brand DB: changing brands.json and only refitting is not enough.
    meta = json.loads((ROOT / "benchmark" / "dataset.meta.json").read_text("ascii"))
    brands = ROOT / "src" / "homoglyph_detector" / "data" / "brands.json"
    assert meta["brands_sha256"] == hashlib.sha256(brands.read_bytes()).hexdigest(), (
        "brands.json changed since benchmark/dataset.jsonl was built: run python benchmark/build_dataset.py, "
        "then python benchmark/calibrate.py")
    dataset = ROOT / "benchmark" / "dataset.jsonl"
    assert meta["dataset_sha256"] == hashlib.sha256(dataset.read_bytes()).hexdigest(), (
        "benchmark/dataset.jsonl was edited by hand: rebuild it with python benchmark/build_dataset.py")


def test_calibrated_quality_does_not_regress():
    metrics = calibration()["test_metrics"]
    # Brand DB 1.4: whole-token and short-keyword brands add dnstwist rows no typo rule targets, so the overall AUC
    # (0.86) and F1 track the brand mix; the guards are on the brands with typo matching (KE-HOACH-PHAT-TRIEN.md section 3)
    assert metrics["roc_auc_typo_matched"] >= 0.9
    assert metrics["at_malicious"]["precision"] >= 0.98
    assert metrics["at_suspicious_typo_matched"]["f1"] >= 0.85
    assert metrics["ece"] <= 0.1


def test_real_world_cache_uses_the_active_brand_databases(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "benchmark"))
    from real_world import engine_digest

    monkeypatch.delenv("HOMOGLYPH_BRANDS", raising=False)
    bundled_key = engine_digest()
    monkeypatch.setenv("HOMOGLYPH_BRANDS", str(ROOT / "examples" / "org_brands.json"))
    assert engine_digest() != bundled_key


@pytest.mark.parametrize("host", ["drop.box-studio.com", "applet.example.org"])
def test_benign_host_is_not_flagged_for_incidental_brand_text(host):
    report = analyze(host, policy="default")
    assert report.verdict == "SAFE"
    assert all(finding.kind != "brand_in_host" for finding in report.findings)


# --- A2: the userinfo of a URL ---------------------------------------------------------

def test_telegram_keyword_matching_preserves_reviewed_benign_domains():
    hosts = ["telegram.org", "avis-deces.letelegramme.fr", "canalitelegramporno.it",
             "putariatelegram.com", "telegraf.com.ua", "telegramvpn.org"]
    official, *benign = [analyze(host, policy="default") for host in hosts]
    assert any(finding.kind == "allowlisted" for finding in official.findings)
    assert all(report.verdict == "SAFE" for report in benign)

def _userinfo_findings(url: str) -> list:
    return [f for f in run_engines(url)[1]["combosquat"].findings if f.kind == "brand_in_userinfo"]


@pytest.mark.parametrize("url", ["https://paypal.com%2Flogin@evil.com/", "https://paypal.com%3Fx@evil.com/",
                                 "https://paypal.com:x@evil.com/", "https://paypal.com%5Clogin@evil.com/"])
def test_userinfo_brand_is_found_before_any_path_in_it(url):
    """'%2F' decodes to '/': a browser shows paypal.com/login before the '@' and still goes to evil.com."""
    [finding] = _userinfo_findings(url)
    assert finding.detail["brand"] == "PayPal" and "evil.com" in finding.message and finding.severity == "high"
    assert analyze(url).verdict == "MALICIOUS"


def test_p2_userinfo_brand_on_another_brands_official_host():
    """P2: the allowlist clears the destination only; a PayPal lure that lands on apple.com still needs review."""
    url = "https://paypal.com@apple.com/"
    [finding] = _userinfo_findings(url)
    assert finding.severity == "medium" and finding.detail["brand"] == "PayPal" and "apple.com" in finding.message
    assert analyze(url).verdict == "SUSPICIOUS"
    assert all(analyze(url, policy=name).verdict != "MALICIOUS" for name in ("default", "browser"))


@pytest.mark.parametrize("url", ["https://john.doe@evil.com/", "https://user:pass@evil.com/", "https://admin@apple.com/",
                                 "https://paypal.com/@evil.com", "https://www.paypal.com@paypal.com/",
                                 "https://apple.com@apple.com/", "https://paypal@apple.com/x",
                                 "https://paypal.com/login@evil.com/", "https://paypal.com?x@evil.com/"])
def test_ordinary_userinfo_is_not_flagged(url):
    assert _userinfo_findings(url) == [] and analyze(url).verdict == "SAFE"


USERINFO_TARGETS = [json.loads(line) for name in ("userinfo", "userinfo-lookalike")
                    for line in (ROOT / "benchmark" / f"targets-v0.16-{name}.jsonl").read_text("ascii").splitlines()]


@pytest.mark.parametrize("row", USERINFO_TARGETS, ids=lambda r: r["input"])
@pytest.mark.parametrize("name", ["default", "banking", "browser"])
def test_brand_domain_in_userinfo_is_malicious_in_every_profile(row, name):
    assert analyze(row["input"], policy=name).verdict == ("MALICIOUS" if row["label"] == "attack" else "SAFE")


@pytest.mark.parametrize("url", ["https://paypal.com@apple.com/", "https://paypal.net@apple.com/"])
def test_userinfo_floor_needs_an_unowned_destination(url):
    """P2: on another protected brand's host the finding is medium and the floor does not apply."""
    assert analyze(url, policy="browser").verdict != "MALICIOUS"


def test_common_word_respelling_skips_plain_words_but_keeps_brand_typos():
    from homoglyph_detector.engines.brand_engine import _common_word_respelling
    for label, kw in (("cloud", "icloud"), ("xcloud", "icloud"), ("email", "gmail"), ("mail", "gmail")):
        assert _common_word_respelling(label, kw), label
    for label, kw in (("cicloud", "icloud"), ("iicloud", "icloud"), ("i-cloud", "icloud"), ("4cloud", "icloud"),
                      ("g-mail", "gmail"), ("hicloud", "icloud")):
        assert not _common_word_respelling(label, kw), label


@pytest.mark.parametrize("host", ["zsk.trezor.gov.rs", "ucoin.net", "gemini.google", "business.gemini.google",
                                  "careers.telstra.com", "developer-assets.spotifycdn.com", "na3.docusign.net"])
def test_brand_db_1_4_crux_false_positives_stay_safe(host):
    # Brand DB 1.4.0 review: a government registrant's own word, a plain-word respelling of 'ku' + 'coin', Google's
    # own .google TLD, official domains sourced in benchmark/brand-candidates.md
    assert analyze(host, policy="browser").verdict == analyze(host).verdict == "SAFE"


@pytest.mark.parametrize("host", ["trezor-wallet.com", "kuc0in.com", "netfl1x.com", "trezor.gov-secure.com"])
def test_brand_db_1_4_lookalikes_are_flagged(host):
    assert analyze(host).verdict != "SAFE"
