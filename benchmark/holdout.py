#!/usr/bin/env python3
"""Labeled holdout for 1.0 (KE-HOACH-PHAT-TRIEN.md section 5): sampled now, scored once at 0.20.

    python benchmark/holdout.py sample    # writes benchmark/.cache/holdout-v1.jsonl and benchmark/holdout.meta.json
    python benchmark/holdout.py check     # the cached holdout still matches the committed digest

Rules, so the holdout says something the development sets cannot:
- Time-separated. Phishing: OpenPhish hosts first seen after OPENPHISH_FROM, the commit every development set is
  pinned to, up to OPENPHISH_TO. Benign: a newer CrUX snapshot (CRUX_HOLDOUT) than the development one.
- No overlap. A registrable domain in dataset.jsonl, adversarial.jsonl or the gate hosts never enters it.
- Each registrable domain counts once.
- Never scored before the recall thresholds are frozen: this script does not run the detector. The holdout file stays
  in benchmark/.cache (OpenPhish terms: no raw feed data in the repository); only its SHA-256 and counts are committed.
- Labels come from the source (feed = phishing, CrUX = benign) and are marked 'unreviewed' until a person checks them.
"""
from __future__ import annotations

import argparse
import functools
import gzip
import hashlib
import json
import random
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmark"))
import gate  # noqa: E402
import real_world as rw  # noqa: E402
from homoglyph_detector.context import registrable  # noqa: E402

rw.phishing_hosts = functools.cache(rw.phishing_hosts)   # read once: gate.build_hosts() and new_phishing() both need it

OPENPHISH_FROM = rw.OPENPHISH_COMMIT
OPENPHISH_TO = "7e8ec99d1b57ee6eb9189814d3bcad3615744503"   # 2026-12-05
CRUX_HOLDOUT = "a67d0c8f09326df09739560bc43205b4f949f8e6"    # CrUX snapshot of 2026-11-10; development uses 2026-10-13
PER_CLASS = 2_000
SEED = 2027
OUT = rw.CACHE / "holdout-v1.jsonl"
META = ROOT / "benchmark" / "holdout.meta.json"


def new_phishing() -> dict[str, int]:
    """Hosts that first appear in the feed after OPENPHISH_FROM, with that time."""
    repo = rw.CACHE / "openphish.git"
    subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin", "+refs/heads/*:refs/heads/*"], check=True)
    seen = set(rw.phishing_hosts())
    log = subprocess.run(["git", "-C", str(repo), "log", "--reverse", "--format=@@%ct", "-p", "-U0",
                          f"{OPENPHISH_FROM}..{OPENPHISH_TO}", "--", "feed.txt"], check=True, capture_output=True).stdout
    first, ts = {}, 0
    for line in log.decode("utf-8", "replace").splitlines():
        if line.startswith("@@") and line[2:].isdigit():
            ts = int(line[2:])
        elif line.startswith("+") and not line.startswith("+++"):
            try:
                host = (urlsplit(line[1:].strip()).hostname or "").rstrip(".")
            except ValueError:
                continue
            if host and host not in seen and host not in first:
                first[host] = ts
    return first


def crux_holdout() -> list[str]:
    path = rw.CACHE / f"crux-{CRUX_HOLDOUT[:12]}.csv.gz"
    if not path.exists():
        url = f"https://raw.githubusercontent.com/zakird/crux-top-lists/{CRUX_HOLDOUT}/data/global/current.csv.gz"
        with urllib.request.urlopen(url, timeout=120) as response:
            path.write_bytes(response.read())
    return [h for line in gzip.decompress(path.read_bytes()).decode().splitlines()[1:]
            if (h := urlsplit(line.rsplit(",", 1)[0]).hostname)]


def development_domains() -> set[str]:
    hosts = {h for hosts in gate.build_hosts().values() for h in hosts}
    hosts |= {json.loads(line)["domain"] for line in (ROOT / "benchmark" / "dataset.jsonl").read_text("ascii").splitlines()}
    return {registrable(h)[0] for h in hosts}


def pick(hosts: list[str], exclude: set[str], rng: random.Random) -> list[str]:
    """One host per registrable domain outside `exclude`, then a uniform sample of PER_CLASS."""
    by_domain: dict[str, str] = {}
    for host in hosts:
        domain = registrable(host)[0]
        if domain not in exclude:
            by_domain.setdefault(domain, host)
    return rng.sample(sorted(by_domain.values()), min(PER_CLASS, len(by_domain)))


def sample() -> int:
    rng = random.Random(SEED)
    exclude = development_domains()
    phish = new_phishing()
    rows = [{"host": h, "label": "phishing", "source": "openphish", "first_seen":
             datetime.fromtimestamp(phish[h], timezone.utc).isoformat(), "review": "unreviewed"}
            for h in pick(sorted(phish), exclude, rng)]
    picked = {registrable(r["host"])[0] for r in rows}
    rows += [{"host": h, "label": "benign", "source": "crux", "first_seen": None, "review": "unreviewed"}
             for h in pick(crux_holdout(), exclude | picked, rng)]
    raw = "".join(json.dumps(r, ensure_ascii=True) + "\n" for r in rows).encode("ascii")
    OUT.write_bytes(raw)
    meta = {"file": "benchmark/.cache/holdout-v1.jsonl", "sha256": hashlib.sha256(raw).hexdigest(),
            "rows": len(rows), "phishing": sum(r["label"] == "phishing" for r in rows),
            "benign": sum(r["label"] == "benign" for r in rows), "seed": SEED,
            "openphish": {"repo": rw.OPENPHISH_REPO, "after": OPENPHISH_FROM, "until": OPENPHISH_TO,
                          "new_hosts": len(phish)},
            "crux": {"repo": "https://github.com/zakird/crux-top-lists", "commit": CRUX_HOLDOUT},
            "excluded_development_domains": len(exclude), "scored": False}
    META.write_text(json.dumps(meta, indent=2) + "\n", "ascii", newline="\n")
    print(f"wrote {meta['phishing']} phishing + {meta['benign']} benign hosts to {OUT}; sha256 {meta['sha256']}")
    return 0


def check() -> int:
    meta = json.loads(META.read_text("ascii"))
    if not OUT.exists():
        print(f"missing {OUT}: rerun 'sample' (same commits and seed give the same file)", file=sys.stderr)
        return 1
    digest = hashlib.sha256(OUT.read_bytes()).hexdigest()
    if digest != meta["sha256"]:
        print(f"holdout changed: sha256 {digest}, committed {meta['sha256']}", file=sys.stderr)
        return 1
    print(f"holdout intact: {meta['rows']} rows, sha256 {digest}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("sample", "check"))
    return sample() if parser.parse_args().command == "sample" else check()


if __name__ == "__main__":
    sys.exit(main())
