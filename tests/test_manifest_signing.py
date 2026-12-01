from pathlib import Path
import subprocess
import sys

import pytest

from homoglyph_detector.cli import DATA_ERROR, main


def test_signed_manifest_verifies_and_refuses_a_changed_signature(tmp_path, capsys):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private = tmp_path / "test-key.pem"
    public = tmp_path / "test-public.pem"
    signature = tmp_path / "manifest.sig"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo))
    script = Path(__file__).resolve().parents[1] / "scripts" / "sign_manifest.py"
    subprocess.run([sys.executable, script, "--key", private, "--output", signature], check=True)

    args = ["--manifest-public-key", str(public), "--manifest-signature", str(signature), "--verify"]
    assert main(args) == 0
    assert "ok   data/brands.json" in capsys.readouterr().out
    signature.write_bytes(b"\0" * 64)
    assert main(args) == DATA_ERROR
    captured = capsys.readouterr()
    assert not captured.out and "signature verification failed" in captured.err
