# Changelog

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
