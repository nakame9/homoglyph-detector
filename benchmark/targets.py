"""Frozen target subsets: v0.15.0 (#3 subdomain look-alikes, #4 short-brand combosquat), v0.16.0 (userinfo floor).

Measures analyze() verdicts, per profile. The gate in KE-HOACH-PHAT-TRIEN.md section 3 needs attack recall on each
issue's subset to rise by >= 1 percentage point. benchmark/targets-v*.jsonl are frozen: do not edit it to make a
change pass; label fixes need review and a note in the PR.
"""
from __future__ import annotations

import json
from pathlib import Path

from homoglyph_detector import analyze

ROWS = [json.loads(line) for path in sorted(Path(__file__).parent.glob("targets-v*.jsonl"))
        for line in path.read_text("ascii").splitlines()]


def main() -> None:
    print("| issue | profile | attacks SUSPICIOUS+ | attacks MALICIOUS | benign flagged |")
    print("|---|---|---|---|---|")
    for issue in sorted({r["issue"] for r in ROWS}, key=str):
        for name in ("default", "banking", "browser"):
            verdicts = [(r["label"], analyze(r["input"], policy=name).verdict) for r in ROWS if r["issue"] == issue]
            attacks = [v for label, v in verdicts if label == "attack"]
            benign = [v for label, v in verdicts if label == "benign"]
            print(f"| #{issue} | {name} | {sum(v != 'SAFE' for v in attacks)}/{len(attacks)} "
                  f"| {sum(v == 'MALICIOUS' for v in attacks)}/{len(attacks)} "
                  f"| {sum(v != 'SAFE' for v in benign)}/{len(benign)} |")
    flagged = [r["input"] for r in ROWS if r["label"] == "benign" and analyze(r["input"]).verdict != "SAFE"]
    if flagged:
        print("\nbenign flagged (default):", ", ".join(flagged))


if __name__ == "__main__":
    main()
