# Changelog

## 0.4.0 (2026-12-30)

### Added

- MCP gateway (`run`, `serve`): with a signing key, a call refused before execution returns a signed deny receipt (ActionReceipt 1.1, `_meta.gatezero.receipt`) with `reasonCode` and, for rule denials, `policyRuleId`. The A2A gateway does not emit them yet.
- `examples/resend-guardrail-demo`: blocks a destructive email/domain call and verifies its deny receipt offline.

### Changed

- Clients that treat the presence of a receipt as proof of execution must check `effect`: denied calls now carry one too.

## 0.3.6

### Fixed

- `scan`: placeholders are no longer reported as CRITICAL plaintext secrets: `your_api_token`, `REPLACE_ME_WITH_TOKEN`, AWS documentation keys, `ghp_xxxx...`, masked samples, variable references and file paths. Unclear values are still flagged.
- `scan`: every match in a value is checked, so a dummy cannot hide a real key next to it.
- Browser scanner (`docs/index.html`): same placeholder rules as the CLI.
- Browser scanner: "Copy Redacted JSON" also redacts secrets passed as a separate argument (`"--api-key", "VALUE"`).
- Browser scanner: detects and redacts secrets in any header, server URLs, database URLs and known tokens in `args`, like the CLI.

### Changed

- Top 100 / Top 28 audits: 9 false positives removed after manual review (Top 100: 70% unpinned, 23% show API keys in JSON templates). The keys shown are placeholders; no real credentials were found.

## 0.3.5

### Added

- ActionReceipt 1.1: `effect: "deny"` with `reasonCode` / `policyRuleId` (issuer and verifiers; gateways do not emit them yet).
- Optional `proofRef` (`format`, `digest`, `uri`) on `approval` and `delegation`; signed, never fetched.
- Spec test vectors for 1.1 receipts and surrogate handling.

### Changed

- `ActionReceipt` type: `resultHash`, `isError`, `matchedRuleId` are optional (absent on deny receipts).
- A valid receipt no longer implies execution: check `effect`.

### Security

- RFC 8785: lone UTF-16 surrogates are rejected. Calls containing them are denied and audited.

### Upgrade notes

- Audit logs with lone surrogates written by <= 0.3.4 no longer verify; verify them with 0.3.4 and start a new log.
