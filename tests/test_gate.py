"""benchmark/gate.py compare: the release gate must fail on any lost detection and on mismatched inputs."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmark"))
from gate import compare  # noqa: E402

SETS = {"benign_crux": ["ok.com"], "phish": ["evil.com"]}


def verdicts(evil: list[str], ok: list[str] = ("SAFE",) * 3, sha: str = "x") -> dict:
    return {"hosts_sha256": sha, "verdicts": {"evil.com": list(evil), "ok.com": list(ok)}}


def test_unchanged_passes():
    base = verdicts(["MALICIOUS", "MALICIOUS", "SUSPICIOUS"])
    assert compare(base, base, SETS)[1]


@pytest.mark.parametrize("before, after", [
    ("SUSPICIOUS", "SAFE"),          # below the SUSPICIOUS+ cutoff
    ("MALICIOUS", "SUSPICIOUS"),     # still flagged, but below the MALICIOUS cutoff
])
def test_a_downgrade_in_any_profile_fails(before, after):
    base = verdicts(["MALICIOUS", "MALICIOUS", before])
    new = verdicts(["MALICIOUS", "MALICIOUS", after])   # 'browser' only
    lines, ok = compare(base, new, SETS)
    assert not ok and any("LOST: evil.com" in line for line in lines)


def test_too_many_new_benign_flags_fail():
    sets = {"benign_crux": [f"b{i}.com" for i in range(6)], "phish": []}
    base = {"hosts_sha256": "x", "verdicts": {h: ["SAFE"] * 3 for h in sets["benign_crux"]}}
    new = {"hosts_sha256": "x", "verdicts": {h: ["SUSPICIOUS", "SAFE", "SAFE"] for h in sets["benign_crux"]}}
    assert not compare(base, new, sets)[1]
    sets["benign_crux"] = sets["benign_crux"][:5]
    assert compare(base, new, sets)[1]


def test_different_inputs_are_refused():
    with pytest.raises(ValueError, match="different inputs"):
        compare(verdicts(["SAFE"] * 3), verdicts(["SAFE"] * 3, sha="y"), SETS)
