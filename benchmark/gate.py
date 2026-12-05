#!/usr/bin/env python3
"""Verdict gate for detection changes (KE-HOACH-PHAT-TRIEN.md, section 3): real analyze() verdicts, fixed inputs.

    python benchmark/gate.py hosts OUT.json                       # freeze the inputs (needs benchmark/.cache)
    python benchmark/gate.py verdicts HOSTS.json OUT.json [--src DIR]   # DIR: another checkout's src/
    python benchmark/gate.py compare BASE.json NEW.json           # exit 1 when the gate fails

`hosts` samples like real_world.py (same seed); pass a frozen file to keep later runs comparable.
`compare` fails on any lost detection (an attack that drops below SUSPICIOUS or below MALICIOUS, in any
profile) and on more than MAX_NEW_BENIGN benign hosts newly flagged; it refuses verdict files made from
different inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ("default", "banking", "browser")
LEVELS = {"SAFE": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
BENIGN = "benign_crux"
MAX_NEW_BENIGN = 5


def build_hosts() -> dict[str, list[str]]:
    sys.path.insert(0, str(ROOT / "benchmark"))
    import real_world as rw
    rng = random.Random(rw.SEED)
    keywords = [k for b in rw.load()[0] for k in b["keywords"]]
    phish_first, crux = rw.phishing_hosts(), rw.crux_hosts()
    phish_set = set(phish_first)   # built once: inside the comprehension it was rebuilt for each of 1M hosts
    benign_pool = [h for h in dict.fromkeys(crux) if h not in phish_set]
    benign = list(dict.fromkeys(rng.sample(benign_pool, rw.BENIGN_SAMPLE) + [h for h in benign_pool if "xn--" in h]))
    uniform = rng.sample(sorted(phish_first), rw.PHISH_SAMPLE)
    phish = list(dict.fromkeys(uniform + [h for h in phish_first if rw.in_scope(h, keywords)]))
    adversarial = [json.loads(line)["input"] for line in rw.ADVERSARIAL.read_text("utf-8").splitlines()]
    synthetic = [r["domain"] for r in map(json.loads, (ROOT / "benchmark" / "dataset.jsonl").read_text("ascii")
                                          .splitlines()) if r["label"]]
    return {BENIGN: benign, "phish": phish, "adversarial": adversarial, "synthetic_attacks": synthetic}


def file_sha256(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


_analyze = None


def _init(src: str) -> None:
    global _analyze
    sys.path.insert(0, src)
    from homoglyph_detector import analyze
    _analyze = analyze


def _verdicts(host: str) -> tuple[str, list[str]]:
    return host, [_analyze(host, policy=name).verdict for name in PROFILES]


def compare(base: dict, new: dict, sets: dict[str, list[str]]) -> tuple[list[str], bool]:
    """Report lines and whether the gate passes."""
    if base["hosts_sha256"] != new["hosts_sha256"]:
        raise ValueError("the two verdict files were made from different inputs")
    lines, ok, newly_flagged = [], True, set()
    for name, hosts in sets.items():
        for i, profile in enumerate(PROFILES):
            for level, cutoff in (("SUSPICIOUS+", 1), ("MALICIOUS", 2)):
                missing = [h for h in hosts if h not in base["verdicts"] or h not in new["verdicts"]]
                if missing:
                    raise ValueError(f"no verdict for {len(missing)} hosts, e.g. {missing[0]!r}")
                was = {h for h in hosts if LEVELS[base["verdicts"][h][i]] >= cutoff}
                now = {h for h in hosts if LEVELS[new["verdicts"][h][i]] >= cutoff}
                gained, lost = sorted(now - was), sorted(was - now)
                lines.append(f"{name:18} {profile:8} {level:11} {len(was):6} -> {len(now):6}  +{len(gained)} -{len(lost)}"
                             + (f"  +{', '.join(gained[:5])}" if gained else "")
                             + (f"  -{', '.join(lost[:5])}" if lost else ""))
                if name == BENIGN:
                    newly_flagged |= set(gained)
                elif lost:
                    ok = False
                    lines.append(f"  LOST: {', '.join(lost)}")
    lines.append(f"benign hosts newly flagged: {len(newly_flagged)} (max {MAX_NEW_BENIGN})"
                 + (f": {', '.join(sorted(newly_flagged))}" if newly_flagged else ""))
    return lines, ok and len(newly_flagged) <= MAX_NEW_BENIGN


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("hosts").add_argument("out")
    verdicts = sub.add_parser("verdicts")
    verdicts.add_argument("hosts")
    verdicts.add_argument("out")
    verdicts.add_argument("--src", default=str(ROOT / "src"))
    cmp = sub.add_parser("compare")
    cmp.add_argument("base")
    cmp.add_argument("new")
    args = parser.parse_args()

    if args.command == "hosts":
        sets = build_hosts()
        Path(args.out).write_text(json.dumps(sets), "utf-8")
        print({k: len(v) for k, v in sets.items()}, "sha256", file_sha256(args.out))
    elif args.command == "verdicts":
        sets = json.loads(Path(args.hosts).read_text("utf-8"))
        hosts = sorted({h for v in sets.values() for h in v})
        with Pool(initializer=_init, initargs=(args.src,)) as pool:
            result = dict(pool.map(_verdicts, hosts, chunksize=500))
        Path(args.out).write_text(json.dumps({"hosts_file": args.hosts, "hosts_sha256": file_sha256(args.hosts),
                                              "src": args.src, "verdicts": result}), "utf-8")
        print(f"{len(result)} hosts scored with {args.src}")
    else:
        base, new = (json.loads(Path(p).read_text("utf-8")) for p in (args.base, args.new))
        sets = json.loads(Path(base["hosts_file"]).read_text("utf-8"))
        if file_sha256(base["hosts_file"]) != base["hosts_sha256"]:
            raise SystemExit("the hosts file changed after the base verdicts were made")
        lines, ok = compare(base, new, sets)
        print("\n".join(lines))
        print("GATE PASSED" if ok else "GATE FAILED")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
