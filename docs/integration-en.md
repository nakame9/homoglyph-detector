# Integration JSON contract v1

English version of [integration.md](integration.md).

Use `homoglyph-detector --integration-json -f domains.txt`, or
`analyze(value).to_integration_dict()` from Python. The CLI returns an array in input order
and keeps the usual exit codes. `--json` and `Report.to_dict()` still produce the full report.

```json
{
  "schema_version": 1,
  "input": "https://apple.com:8443",
  "input_type": "url",
  "scheme": "https",
  "host": "apple.com",
  "port": 8443,
  "has_userinfo": true,
  "has_query": true,
  "parse_status": "ok",
  "parse_reason": "",
  "verdict": "SUSPICIOUS",
  "risk_score": 81,
  "findings": [{"kind": "brand_in_userinfo", "brand_id": "paypal"}]
}
```

- `input` is the reduced destination.
  - For a URL it holds the scheme, the host and any explicit port. For a domain or an email address it holds the host only.
  - The host is an A-label or a normalized IP. An IPv6 address has brackets in `input` and none in `host`.
  - Some URLs are accepted by browsers but have no valid form under strict IDNA2008 (`https://example_.com/`, `https://☃.com/`). For these, `host` is the ASCII host the browser looks up in DNS (`example_.com`, `xn--n3h.com`), and the IDNA diagnostics stay in `findings`.
- `input`, `host` and `port` are `null` when there is no normalized destination. This covers display names and rejected inputs.
  - For a `file:` URL that points to a local file, these three fields are `null` and `scheme` is `file`.
  - `scheme` is `null` for inputs that are not URLs. `port` is also `null` when the URL gives no port.
- `has_userinfo` and `has_query` flag presence, including empty parts. Both are `null` for `unsupported/too_long`, because the original string is not kept to derive them.
- `parse_status` is `ok`, `rejected` or `unsupported`. `parse_reason` is empty when the status is `ok`.
  - `rejected` means a browser rejects the input.
  - `unsupported` means the tool cannot read the destination; it is not a browser rejection. The reasons are:
    - `too_long`;
    - `opaque_host`: a non-special scheme such as `git://` or `ssh://`, with the host kept as is and not decoded;
    - `unicode_newer_than_runtime`: the host has characters newer than the running Python's Unicode database.
  - Neither status scores the destination, and both give at least SUSPICIOUS.
  - The parse status is independent of the verdict. The bidi branch P1-b can be both `rejected` and `MALICIOUS`.
- `findings` lists only `kind` codes. `brand_in_userinfo` adds `brand_id` from the Brand DB. The example above shortens the finding list. No free-text message or detail is included.

Evaluation happens before the reduction, so userinfo and bidi evidence is kept. The schema drops the userinfo, path, query, fragment, display name and email local part. The full report can contain secrets from the input. The 272-code-point limit applies to the part the engines scan, and 8,192 to the whole input. The CLI's normal input reader and batch limits apply.
