#!/usr/bin/env python3
"""Write a detached Ed25519 signature after verifying the bundled data."""
import argparse
import getpass
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from homoglyph_detector.integrity import DATA, MANIFEST, DataIntegrityError, manifest, verify_all  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", type=Path, required=True, help="Ed25519 private key in PEM format")
    parser.add_argument("--encrypted", action="store_true", help="prompt for the key passphrase")
    parser.add_argument("--output", type=Path, required=True, help="new signature file outside the bundled data folder")
    args = parser.parse_args()
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError:
        parser.error("install homoglyph-detector[signing] to sign the manifest")
    try:
        if args.output.resolve().is_relative_to(Path(DATA).resolve()):
            raise DataIntegrityError("write the signature outside the bundled data folder")
        raw = (DATA / MANIFEST).read_bytes()
        if json.loads(raw) != manifest() or any(status != "ok" for status in verify_all().values()):
            raise DataIntegrityError("bundled data must match the manifest before signing")
        password = getpass.getpass("Key passphrase: ").encode("utf-8") if args.encrypted else None
        key = load_pem_private_key(args.key.read_bytes(), password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise DataIntegrityError("manifest signing key must be Ed25519")
        signature = key.sign(raw)
        with args.output.open("xb") as stream:
            stream.write(signature)
    except (OSError, DataIntegrityError, UnsupportedAlgorithm, ValueError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
