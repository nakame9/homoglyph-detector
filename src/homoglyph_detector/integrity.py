"""Integrity verification for the bundled data files.

data/MANIFEST.json pins the SHA-256 and version of every file in data/. Every read goes through
read_verified(), which refuses (DataIntegrityError) a file that is missing from the manifest or
whose content changed: a security tool must not silently run on tampered brand allow-lists,
Unicode tables or calibration. scripts/seal_data.py regenerates the manifest after a reviewed change.
"""
from __future__ import annotations

import hashlib
import json
import re
from functools import cache
from importlib.resources import files
from pathlib import Path

DATA = files("homoglyph_detector") / "data"
MANIFEST = "MANIFEST.json"


class DataIntegrityError(RuntimeError):
    """Data does not match its pinned SHA-256, or is not pinned at all."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@cache
def manifest() -> dict:
    try:
        document = json.loads((DATA / MANIFEST).read_bytes())
    except (ValueError, RecursionError) as error:
        raise DataIntegrityError("invalid data/MANIFEST.json") from error
    entries = document.get("files") if isinstance(document, dict) else None
    if not entries or not isinstance(entries, dict) or document.get("schema") != 1:
        raise DataIntegrityError("invalid data/MANIFEST.json schema")
    for name, entry in entries.items():
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name) or not isinstance(entry, dict) \
                or not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256"))):
            raise DataIntegrityError("invalid data/MANIFEST.json file entry")
    return document


def verify_manifest_signature(public_key: str, signature: str) -> None:
    """Authenticate the exact manifest bytes using an independently trusted PEM public key."""
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as error:
        raise DataIntegrityError("install homoglyph-detector[signing] to verify an Ed25519 signature") from error

    raw = (DATA / MANIFEST).read_bytes()
    try:
        key = load_pem_public_key(Path(public_key).read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise DataIntegrityError("manifest public key must be Ed25519")
        with Path(signature).open("rb") as stream:
            signed = stream.read(65)
        key.verify(signed, raw)
        if json.loads(raw) != manifest():
            raise DataIntegrityError("loaded manifest differs from the signed manifest")
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, RecursionError) as error:
        raise DataIntegrityError("Ed25519 manifest signature verification failed") from error


def read_verified(name: str) -> str:
    entry = manifest()["files"].get(name)
    if entry is None:
        raise DataIntegrityError(f"data/{name} is not listed in data/{MANIFEST}")
    raw = (DATA / name).read_bytes()
    if sha256(raw) != entry["sha256"]:
        raise DataIntegrityError(f"data/{name} does not match its SHA-256 in data/{MANIFEST}: "
                                 "the file was modified; reinstall, or review it and run scripts/seal_data.py")
    return raw.decode("utf-8")


def verify_all() -> dict[str, str]:
    """Check every bundled data file: {name: 'ok' | error message}."""
    status = {}
    on_disk = {p.name for p in DATA.iterdir() if p.is_file() and p.name != MANIFEST}
    for name in sorted(on_disk | set(manifest()["files"])):
        try:
            read_verified(name)
            status[name] = "ok"
        except (DataIntegrityError, FileNotFoundError) as error:
            status[name] = str(error)
    return status
