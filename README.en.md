# homoglyph-detector

[![CI](https://github.com/nakame9/homoglyph-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/nakame9/homoglyph-detector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

[Tiếng Việt](https://github.com/nakame9/homoglyph-detector/blob/main/README.md)

Detects domains, email addresses, URLs and display names that **impersonate a brand with look-alike characters**: Unicode homoglyphs (`pаypal.com` with a Cyrillic `а`), ASCII look-alikes (`5hopee.vn`, `rnicrosoft.com`), typosquats, combosquats, URL userinfo tricks (`https://paypal.com@evil.com/`), invisible and bidirectional characters. Runs offline and depends on two Python libraries. The optional `--rdap` looks up when a little-known domain was registered, sending only the registrable domain ([data sources and privacy](https://github.com/nakame9/homoglyph-detector/blob/main/docs/data-sources.md), in Vietnamese).

## Install

Python 3.10 or newer and [pipx](https://pipx.pypa.io/). Install a tagged release from GitHub (the newest tag is on the [releases page](https://github.com/nakame9/homoglyph-detector/releases)):

```sh
pipx install "git+https://github.com/nakame9/homoglyph-detector@v0.17.1"
homoglyph-detector --verify          # checks the bundled data; exit code 0
homoglyph-detector xn--pypal-4ve.com # an offline detection test; exit code 2 (MALICIOUS)
```

Without git, install the wheel attached to a release (from 0.17.0 on), for example `pipx install https://github.com/nakame9/homoglyph-detector/releases/download/v0.17.1/homoglyph_detector-0.17.1-py3-none-any.whl`. Each attached file carries a signed build provenance attestation: `gh attestation verify <file> --repo nakame9/homoglyph-detector`. The package is not on PyPI.

An AI assistant given only this repository's link can follow [AGENTS.md](https://github.com/nakame9/homoglyph-detector/blob/main/AGENTS.md).

## Use

```sh
homoglyph-detector paypa1.com "user@pаypal.com" "https://аpple.com/login"   # domain, email, URL
homoglyph-detector "5hopee Official"                 # display name
homoglyph-detector -f domains.txt                    # one input per line ('-' = stdin)
homoglyph-detector --integration-json -f domains.txt # redacted JSON, schema v1
homoglyph-detector --eml message.eml                # an email's senders (From, Reply-To, Return-Path)
homoglyph-detector --eml message.eml --eml-links --html > report.html   # plus the links in the body
homoglyph-detector x.com --profile browser           # or default, banking, --max-fpr 0.01,0.001
homoglyph-detector --rdap shop-example.com          # online: flag a domain registered in the last 14 days
homoglyph-detector x.vn --brands "org.json#sha256=<hex>"   # add your organization's brands
```

| Exit code | Meaning |
|---|---|
| 0 | all inputs SAFE |
| 1 | at least one SUSPICIOUS, including inputs that could not be scored |
| 2 | at least one MALICIOUS |
| 3 | invalid arguments, invalid data, a non-UTF-8 file or a batch limit |
| 141 | the reader of the output closed the pipe early (`... \| head -1`); not a verdict |

```python
from homoglyph_detector import analyze

report = analyze("pаypal.com", policy="browser")
report.verdict                  # 'MALICIOUS'
report.findings                 # evidence: engine, kind, severity, message
report.to_integration_dict()    # redacted record for integrations; report.to_dict() is the full report
```

## How it works

- **Five independent engines**: `unicode` (UTS #39, Unicode 18), `idna` (IDNA2008 and UTS #46, URLs read the way browsers do per WHATWG), `brand`, `combosquat`, `visual`. A fusion layer turns their scores into a **probability calibrated** on a benchmark.
- **Visual similarity alone never yields MALICIOUS**, because it depends on the font.
- **Profiles** set the thresholds for each environment: `default`, `banking`, `browser`, or your own false-positive budget.
- **Versioned brand database pinned by SHA-256** (48 brands: global, crypto, US, Vietnamese and others). Organizations can load their own; modified data stops the tool.

**Scope:** this is a defense against impersonation of the **protected brands**, not a general phishing filter. On a random sample of real phishing hosts the default profile flags 11.0%, because most phishing names no protected brand ([real-world report](https://github.com/nakame9/homoglyph-detector/blob/main/benchmark/REAL_WORLD.md), in Vietnamese).

## Documentation

- [Quickstart](https://github.com/nakame9/homoglyph-detector/blob/main/docs/quickstart-en.md): CLI, Python API, signed data
- [Integration JSON v1](https://github.com/nakame9/homoglyph-detector/blob/main/docs/integration-en.md)
- [Changelog](https://github.com/nakame9/homoglyph-detector/blob/main/CHANGELOG.md) and the other guides are in Vietnamese.

## License

Code: [MIT](https://github.com/nakame9/homoglyph-detector/blob/main/LICENSE). The Unicode data files in `src/homoglyph_detector/data/` (every `.txt` file) are © Unicode, Inc., distributed under the [Unicode License v3](https://www.unicode.org/license.txt). `popular-domains.list` is derived from Google's Chrome UX Report under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
