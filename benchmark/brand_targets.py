#!/usr/bin/env python3
"""Frozen target set for Brand DB 1.4 (new brands from benchmark/brand-candidates.md), made before brands.json changes.

    python benchmark/brand_targets.py freeze   # writes benchmark/.cache/targets-v0.18-brands.json and the .meta.json
    python benchmark/brand_targets.py check    # the cached file still matches the committed digest

The file has the gate.py hosts format, so the gate measures it like the main host set:
    python benchmark/gate.py verdicts benchmark/.cache/targets-v0.18-brands.json base.json --src <main>/src
    python benchmark/gate.py verdicts benchmark/.cache/targets-v0.18-brands.json new.json
    python benchmark/gate.py compare base.json new.json
- brand_targets: OpenPhish hosts (history pinned as in real_world.py) that contain a new keyword and no keyword of
  Brand DB 1.3.1. Recall on this set is the target; the plan's gate needs it to rise by >= 1 percentage point.
- benign_crux: every host of the CrUX top 1M (real_world.py snapshot) that contains a new keyword, not only the
  40,000 sample of the main gate, so a keyword that hits ordinary sites shows up here.
The file stays in benchmark/.cache (OpenPhish terms: no raw feed data in the repository).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmark"))
import real_world as rw  # noqa: E402

NEW_KEYWORDS = ["trezor", "instagram", "meta", "netflix", "ndax", "allegro", "kucoin", "robinhood", "tiktok",
                "itrustcapital", "uphold", "blockfi", "opensea", "dana", "gemini", "verizon", "dhl", "booking",
                "roblox", "xfinity", "moonpay", "ebay", "spotify", "steam", "exodus", "binance", "imtoken", "smbc",
                "vpass", "airbnb", "chase", "kraken", "cryptocom", "docusign", "yahoo", "adobe", "telstra"]
OUT = rw.CACHE / "targets-v0.18-brands.json"
META = ROOT / "benchmark" / "targets-v0.18-brands.meta.json"


def freeze() -> int:
    old = [k for b in rw.load()[0] for k in b["keywords"]]
    phish = rw.phishing_hosts()
    targets = sorted(h for h in phish if rw.in_scope(h, NEW_KEYWORDS) == "brand" and not rw.in_scope(h, old))
    benign = sorted({h for h in rw.crux_hosts() if h not in phish and rw.in_scope(h, NEW_KEYWORDS) == "brand"})
    raw = json.dumps({"benign_crux": benign, "brand_targets": targets}).encode("utf-8")
    OUT.write_bytes(raw)
    meta = {"file": "benchmark/.cache/targets-v0.18-brands.json", "sha256": hashlib.sha256(raw).hexdigest(),
            "brand_targets": len(targets), "benign_crux": len(benign), "new_keywords": NEW_KEYWORDS,
            "brands_json_sha256_before": hashlib.sha256(
                (ROOT / "src" / "homoglyph_detector" / "data" / "brands.json").read_bytes()).hexdigest(),
            "openphish": {"repo": rw.OPENPHISH_REPO, "commit": rw.OPENPHISH_COMMIT},
            "crux": {"commit": rw.CRUX_COMMIT}}
    META.write_text(json.dumps(meta, indent=2) + "\n", "ascii", newline="\n")
    print(f"{len(targets)} phishing targets, {len(benign)} CrUX hosts; sha256 {meta['sha256']}")
    return 0


def check() -> int:
    meta = json.loads(META.read_text("ascii"))
    digest = hashlib.sha256(OUT.read_bytes()).hexdigest() if OUT.exists() else "missing"
    if digest != meta["sha256"]:
        print(f"{OUT}: sha256 {digest}, committed {meta['sha256']}; rerun 'freeze' on the commit before 1.4",
              file=sys.stderr)
        return 1
    print(f"targets intact: sha256 {digest}")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("freeze", "check"))
    sys.exit(freeze() if parser.parse_args().command == "freeze" else check())
