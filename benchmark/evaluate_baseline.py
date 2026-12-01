"""Measure aggregate verdicts on a prepared, independently labeled baseline."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from homoglyph_detector import analyze
from homoglyph_detector.brands import BrandDBError
from homoglyph_detector.context import MAX_RAW_LENGTH
from homoglyph_detector.integrity import DataIntegrityError
from homoglyph_detector.scoring import profile
from labeled_baseline import LABELS, SPLITS


def measure(data: bytes, policy: dict) -> dict:
    by_cohort = defaultdict(Counter)
    by_label = defaultdict(Counter)
    excluded = Counter()
    for line in data.splitlines():
        row = json.loads(line)
        url, label, cohort, length = (row[k] for k in ("url", "label", "cohort", "source_length"))
        if not isinstance(url, str) or label not in LABELS or cohort not in ("benign", "coverage", "stratified") \
                or type(length) is not int or length < 0:
            raise ValueError("invalid baseline row")
        if length > MAX_RAW_LENGTH:
            excluded[label] += 1
            continue
        verdict = analyze(url, policy=policy).verdict
        by_cohort[cohort][verdict] += 1
        by_label[label][verdict] += 1
    return {"by_cohort": dict(by_cohort), "by_label": dict(by_label), "excluded_original_length": dict(excluded)}


def main(argv: list[str], engine_digest) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="directory created by prepare-baseline")
    parser.add_argument("--split", choices=SPLITS, required=True)
    parser.add_argument("--profile", choices=("default", "banking", "browser"), default="default")
    parser.add_argument("--lock", type=Path, help="write a new lock during validation and require it on holdout")
    args = parser.parse_args(argv)
    if args.split == "holdout" and args.lock is None or args.split == "development" and args.lock is not None:
        parser.error("use --lock with validation or holdout, and require it on holdout")

    try:
        raw = (args.bundle / "manifest.json").read_bytes()
        manifest = json.loads(raw)
        if manifest["schema_version"] != 1:
            raise ValueError("unsupported baseline version")
        policy = profile(args.profile)
        lock = {"schema_version": 1, "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                "candidate": engine_digest(), "policy": {k: policy[k] for k in ("name", "suspicious", "malicious")}}
        if args.split == "holdout" and json.loads(args.lock.read_bytes()) != lock:
            print("evaluate-baseline: holdout lock does not match the baseline and candidate", file=sys.stderr)
            return 1
        name = args.split + ".jsonl"
        data = (args.bundle / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != manifest["files"][name]["sha256"]:
            print("evaluate-baseline: split digest does not match the manifest", file=sys.stderr)
            return 1
        metrics = measure(data, policy)
        if args.split == "validation" and args.lock:
            with args.lock.open("x", encoding="utf-8") as stream:
                json.dump(lock, stream, indent=2, sort_keys=True)
                stream.write("\n")
        print(json.dumps({"split": args.split, **lock, **metrics}, indent=2, sort_keys=True))
        return 0
    except (OSError, KeyError, TypeError, ValueError, RecursionError, DataIntegrityError, BrandDBError):
        print("evaluate-baseline: invalid baseline, detector configuration or lock path", file=sys.stderr)
        return 1
