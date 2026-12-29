# Email / domain guardrail demo

An agent with an email-platform MCP server can delete your production sending domain. This demo puts GateZero in front of one and blocks that call.

```
npm install
npm run build
node examples/resend-guardrail-demo/run-demo.mjs
```

Works in PowerShell, cmd and POSIX shells. No API keys, no external network calls, no LLM. Add `--fast` to skip the recording pauses. For recording, use a terminal at least 125 columns wide.

| Beat | What happens |
| --- | --- |
| 1 | `list_domains` is allowed and returns through the proxy, with its latency |
| 2 | `delete_domain` on `prod-company.com` is denied by policy; the mock server's call log shows it never arrived |
| 3 | `gatezero verify-receipt` checks the signed deny receipt offline, using only the public key |

## Where the deny receipt comes from

The gateway returns it with the denial, under `_meta.gatezero.receipt`. It is an `ActionReceipt` 1.1 signed with the gateway's Ed25519 key, and it links to the signed, hash-chained audit entry through `auditSeq` and `auditEntryHash`. This needs GateZero 0.4.0 or later.

The receipt, public key and audit log are kept in `demo-out/` (ignored by git, replaced on every run). The private key is deleted when the demo ends.

## Scope

[`mock-resend-mcp.mjs`](mock-resend-mcp.mjs) is modeled on Resend's kind of tools. It is not Resend's server, and this project is not affiliated with Resend. Before adapting [`policy.yaml`](policy.yaml), check the tool names your server reports in `tools/list`: a name that matches no rule is denied.

Allow and deny outcomes are the same on every run. IDs, keys, timestamps and latencies differ.
