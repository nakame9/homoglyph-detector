#!/usr/bin/env python3
"""Build src/homoglyph_detector/data/popular-domains.list: registrable domains of the CrUX top 10,000 origins.

    python scripts/build_popular.py      # then review the diff and run scripts/seal_data.py

A domain on this list never leaves the machine with --rdap: it is popular, so its age is not looked up.
Source: Chrome UX Report top list (CC BY 4.0, https://developer.chrome.com/docs/crux/methodology#license),
the same pinned snapshot as benchmark/real_world.py.
"""
from __future__ import annotations

import gzip
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmark"))
from homoglyph_detector.context import registrable  # noqa: E402
import real_world  # noqa: E402

OUT = ROOT / "src" / "homoglyph_detector" / "data" / "popular-domains.list"
TOP_RANK = 10_000


def main() -> int:
    real_world.crux_hosts()   # downloads the pinned snapshot into benchmark/.cache if missing
    lines = gzip.decompress((real_world.CACHE / "crux.csv.gz").read_bytes()).decode().splitlines()[1:]
    domains = set()
    for line in lines:
        origin, rank = line.rsplit(",", 1)
        host = urlsplit(origin).hostname
        if host and int(rank) <= TOP_RANK:
            domains.add(registrable(host)[0])
    header = [f"# Registrable domains of the Chrome UX Report top {TOP_RANK:,} origins ({len(domains)} domains).",
              "# Source: github.com/zakird/crux-top-lists, data/global/current.csv.gz at commit "
              f"{real_world.CRUX_COMMIT}.",
              "# CrUX data: Google, CC BY 4.0, https://developer.chrome.com/docs/crux/methodology#license",
              "# Built by scripts/build_popular.py."]
    OUT.write_text("\n".join(header + sorted(domains)) + "\n", "utf-8", newline="\n")
    print(f"wrote {len(domains)} domains to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
