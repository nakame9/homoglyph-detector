# Homoglyph Detector quickstart

Install Python 3.10 or newer, then install a tagged release from GitHub (see the [README](../README.en.md#install) for the wheel and its attestation).

```sh
pipx install "git+https://github.com/nakame9/homoglyph-detector@v0.17.0"
homoglyph-detector --integration-json https://example.org/
homoglyph-detector --eml message.eml --html > report.html
```

`--eml` reads addresses and display names from From, Reply-To and Return-Path. It does not read the message body unless you add `--eml-links`, which also reads the http(s) links in the plain-text and HTML body. Attachments are always skipped, and everything is analyzed locally. The message limit is 1 MiB and the CLI batch limits still apply. `--html` and `--integration-json` show redacted destinations and finding codes. Use either for reports that will be shared.

```python
from homoglyph_detector import analyze

report = analyze("https://example.org/", policy="default")
print(report.verdict)
print(report.to_integration_dict()["host"])
```

The integration CLI returns an array in input order. The Python method returns one schema v1 record. `parse_status` is `ok`, `rejected` or `unsupported`. Local file links and inputs without a normalized destination have a `null` host. The full JSON and text reports can include the original input. See the [integration schema](integration-en.md).

| Exit code | Meaning |
|---|---|
| `0` | All inputs are SAFE |
| `1` | At least one input is SUSPICIOUS and the batch has no MALICIOUS verdict |
| `2` | At least one input is MALICIOUS |
| `3` | Invalid CLI arguments, data validation failure, or a batch limit |

To authenticate bundled data, install the signing extra and supply the release signer's trusted Ed25519 public key and detached signature.

```sh
pipx install 'homoglyph-detector[signing] @ git+https://github.com/nakame9/homoglyph-detector@v0.17.0'
homoglyph-detector --verify --manifest-public-key release-public.pem --manifest-signature MANIFEST.sig
```

Release maintainers can create a detached signature after sealing the data. Keep the private key in the signing environment and distribute the public key through a trusted channel.

```sh
python scripts/seal_data.py --check
python scripts/sign_manifest.py --key private/release-private.pem --encrypted --output MANIFEST.sig
```
