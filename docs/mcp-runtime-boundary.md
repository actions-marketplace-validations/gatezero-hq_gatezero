# A secure MCP server still can't tell whether a tool call should happen

*Published 2026-12-30. Disclosure: I maintain GateZero, the open-source gateway used in the second half of this post. The measurements and the argument don't depend on it.*

I checked the READMEs of 100 popular MCP server repositories, then reviewed the source of one of the best-engineered servers, GitHub's own. The READMEs have a dependency-pinning problem and no leaked secrets. In the parts of GitHub's server I reviewed, I found nothing to report.

The second result is the more useful one. That server validates its input carefully, and it still can't know whether a well-formed `delete_file` call came from the user's request or from text in an issue the agent just read. No amount of server hardening supplies that information.

## What 100 READMEs show

The sample is 100 GitHub repositories with MCP client setup snippets, picked by star count on 2026-12-18. A script checked every code block in each README. This measures the setup instructions people copy, not the security of the server code.

| Pattern in the README | Repos (of 100) |
|---|---:|
| At least one package or image with no exact version (`npx`, `uvx`, Docker) | 70 |
| API key or token placed directly in a JSON config | 23 |
| Installer script piped straight into a shell | 10 |
| Secret passed as a command-line flag | 6 |
| At least one of the above | 77 |
| At least one, ignoring both secret patterns | 73 |

**Real credentials found: 0.** I looked at the value behind every secret hit. They were all placeholders such as `YOUR-KEY`, `<your token>` and `ntn_****`. A separate search for 16 known key formats matched four strings, all of them dummy values. The 23 describes a habit the documentation teaches, which is to paste a long-lived token into a JSON file. It is not a count of leaks.

The script's first output was worse than the table: 80 repositories with at least one pattern, and 73 unpinned. Manual review removed eight false positives, including a server pinned to an exact version and a `--tokens` flag that referred to design tokens. The table uses the corrected counts.

Some limits on these numbers:

- I reviewed every secret and flag hit, but only the pinning hits that looked suspicious. I did not search systematically for misses.
- Three of the 70 use an unpinned helper tool, not an unpinned server. Counting server launches only, the figure is 67.
- "Top 100" is approximate. Name filters excluded some popular repositories, and a few general-purpose projects got in.
- The scan read live READMEs without recording commits. The [commit list](top-100-readme-commits.json) was rebuilt afterwards from public history. Rerunning the script on those commits gives the same per-repository results, apart from the eight corrections.

Pinning matters because `npx some-server@latest` runs whatever the registry serves that day, with your credentials in its environment. The fix is easy: write the version down. The next problem doesn't have a fix like that.

## A well-built server, and what it can't know

I reviewed [`github/github-mcp-server`](https://github.com/github/github-mcp-server) at commit [`abadc771`](https://github.com/github/github-mcp-server/tree/abadc771cdadacb4de16dc59dd8faf748ee82ab6). This was a focused, AI-assisted static review. I didn't run the server, and I didn't cover the OAuth flow in depth or GitHub's hosted service at all. Within that scope I found no reportable vulnerability. That doesn't prove there are none. The review is submitted to the Model Context Protocol Security audit database as [pull request #6](https://github.com/ModelContextProtocol-Security/audit-db/pull/6).

Several of its controls are worth copying:

- **Central identifier validation.** `owner` and `repo` are checked in middleware attached by both shared tool constructors, so no handler has to remember to do it. The check covers duplicate and differently-cased JSON keys ([`repository_identifiers.go`](https://github.com/github/github-mcp-server/blob/abadc771cdadacb4de16dc59dd8faf748ee82ab6/pkg/github/repository_identifiers.go#L20-L76)).
- **Traversal checks that decode repeatedly.** The raw-content client rejects `..` even when it is double-encoded ([`raw.go`](https://github.com/github/github-mcp-server/blob/abadc771cdadacb4de16dc59dd8faf748ee82ab6/pkg/raw/raw.go#L44-L61)).
- **Host-scoped tokens.** The API transport removes the `Authorization` header when a request goes to a host that isn't on its allowlist ([`bearer.go`](https://github.com/github/github-mcp-server/blob/abadc771cdadacb4de16dc59dd8faf748ee82ab6/pkg/http/transport/bearer.go#L36-L46)).
- **Operator settings as upper bounds.** In HTTP mode, a request can turn read-only or lockdown mode on, but can't turn off what the operator set.

The project has two published advisories, [CVE-2026-48529](https://github.com/github/github-mcp-server/security/advisories/GHSA-pjp5-fpmr-3349) and [CVE-2026-47427](https://github.com/github/github-mcp-server/security/advisories/GHSA-w4q6-qw23-4rg7). The source at this commit contains fixes for both.

Its README does appear in the table above, for an unpinned Docker image and a placeholder token in JSON. README hygiene and code quality are separate measurements.

Now take an agent that is allowed to maintain a repository. It reads an issue containing hidden instructions, then calls `delete_file` with a valid owner, a valid repo and a real path. The identifiers pass validation. The token has permission. The server does what it was built to do.

From the server's position, that call looks the same as one the user wanted. It sees a request and a credential. It doesn't see the conversation, the other servers the agent is connected to, or which text led to the call.

GitHub's documentation is direct about this. Lockdown mode hides public-repository content from authors without push access, and the README says:

> Lockdown mode is a best-effort content filter intended to reduce the risk of prompt injection from untrusted repository content [...]. It is **not** an authorization boundary: it does not change what the underlying GitHub credential can read or write [...]

I think that is the right thing to say. Filtering makes an injection less likely to reach the model. It doesn't limit what happens after one does.

Two controls do set limits, and you should use them first: a fine-grained token restricted to the repositories the agent needs, and `--read-only` when it doesn't need to write. If that covers your case, you may not need anything else. The gap appears when an agent needs some writes but not others, or needs a write only for certain arguments, only with a person's approval, or only until it has read untrusted content.

## Putting the decision outside the model and the server

The pattern is an old one: a reference monitor. Put a process between the agent and the server, and have it decide on every call using rules the model can't influence. Four properties matter:

1. **Deterministic.** The same policy, call and context always give the same decision. There is no LLM in the path, because a model that judges calls can be injected too.
2. **Fail-closed.** An unknown tool, an invalid policy or an unwritable audit log results in a denial.
3. **Not bypassable by the agent.** The gateway holds the downstream credential and the agent doesn't. If the agent also has a shell and a copy of the token, the gateway enforces nothing.
4. **Verifiable afterwards.** Each decision leaves evidence that can be checked without access to the running system.

This doesn't detect prompt injection. It assumes the injection worked and limits what the hijacked agent can do.

`gatezero-core` 0.4.0 is one implementation. This is the policy from its email and domain demo ([`policy.yaml`](https://github.com/gatezero-hq/gatezero/blob/v0.4.0/examples/resend-guardrail-demo/policy.yaml)):

```yaml
version: 1
name: resend-guardrail
description: Read-only access to an email platform; no deletions, no outbound email.

default: deny

servers:
  resend:
    command: node
    # Relative to the gateway's working directory (run-demo.mjs starts it in
    # this folder). Use an absolute path in production.
    args: ["mock-resend-mcp.mjs", "demo-out/downstream-calls.log"]

rules:
  - id: allow-list-domains
    effect: allow
    server: resend
    tools: [list_domains]
    read_only: true
    reason: Read-only domain listing

  - id: deny-delete-domain
    effect: deny
    server: resend
    tools: [delete_domain]
    reason: Deleting a sending domain is destructive and irreversible

  - id: deny-send-email
    effect: deny
    server: resend
    tools: [send_email]
    reason: This agent is not authorized to send email

audit:
  sink: file
  path: ./demo-out/audit.jsonl
  hash_chain: true
```

In the demo, a scripted agent calls `list_domains`, which is allowed, and then `delete_domain` on the production domain, which is not. The downstream server is a mock that enforces nothing and logs every call it receives. `delete_domain` never appears in that log.

<video src="assets/resend-guardrail-demo.mp4" controls muted playsinline preload="metadata" width="100%"></video>

*Real gateway, mock email server. No API keys, no LLM. [Direct link to the video](assets/resend-guardrail-demo.mp4)*

A reasonable objection is that a static deny rule is just `--exclude-tools` in another process. For this one rule, that's true. A separate process becomes useful when rules depend on arguments, when a person has to approve one exact call, when reading untrusted content should disable later outbound tools, or when you want one policy format and one evidence format across servers you didn't write.

### What it costs

I measured this on a 2014 laptop CPU (Core i3-4030U) with Windows 10 and Node 24:

| Measurement | p50 | p99 |
|---|---:|---:|
| Policy evaluation alone (n = 20,000) | 0.005 ms | 0.015 ms |
| Full gated round trip, including signed audit entry and receipt (n = 300) | 6.4 ms | 13.3 ms |
| Same call with no gateway (n = 300) | 0.12 ms | 0.27 ms |

The decision is cheap. The surrounding work, including signing and logging, is not free, and the round-trip figure is the one to plan around. These round trips use an in-memory transport, so stdio or HTTP adds more. The first decision after startup is also slower: 0.9 to 1.6 ms across five demo runs, against 0.08 to 0.13 ms for the denial that followed. The video above is a separate run over stdio, unlike the in-memory table: 109.5 ms round trip for the first allowed call and 22.0 ms for the denied call, whose policy decision took 0.17 ms, slightly outside that range.

### A denial you can check later

The gateway returns a signed receipt with the refusal. Shortened, it looks like this:

```json
{
  "receiptVersion": "1.1",
  "server": "resend",
  "tool": "delete_domain",
  "argsHash": "e8664e96f74e1ab6…",
  "policyHash": "1be4b2f6d19ff8da…",
  "effect": "deny",
  "reasonCode": "POLICY_DENY",
  "policyRuleId": "deny-delete-domain",
  "auditSeq": 3,
  "auditEntryHash": "…",
  "signature": "…"
}
```

It is signed with Ed25519 over canonical JSON (RFC 8785), so anyone with the public key can verify it offline. It holds a hash of the arguments, not the arguments themselves. Change the tool name and verification fails with `BAD_SIGNATURE`.

A receipt has limits too:

- It proves that the holder of the key signed the statement. An operator who controls the key can sign something false.
- It says nothing about whether the policy was sensible.
- A missing receipt proves nothing. If the audit log can't be written, for example, the call is denied without one.
- The argument hash is not encryption. Anyone who can guess simple arguments can confirm the guess.

## Reproduce it

You need Git, Node.js 20 or later and a POSIX shell. Installing needs network access. The demo itself uses no API keys, no external network calls and no LLM.

```bash
git clone --depth 1 --branch v0.4.0 https://github.com/gatezero-hq/gatezero.git
cd gatezero
npm ci && npm run build

# Allowed call, denied call, offline receipt verification
node examples/resend-guardrail-demo/run-demo.mjs --fast

# Latency figures (yours will differ)
npm run benchmark
```

Tamper with the receipt and verify it again. This should exit with code 1 and `BAD_SIGNATURE`:

```bash
D=examples/resend-guardrail-demo/demo-out
sed 's/"tool": "delete_domain"/"tool": "list_domains"/' $D/deny-receipt.json > $D/tampered.json
node dist/cli.js verify-receipt --file $D/tampered.json --public-key $D/gatezero-signing.pub
```

Recount the README table from the per-repository data:

```bash
node -e '
const r = require("./docs/top-100-data.json").repos;
const n = (f) => r.filter(f).length;
console.log({
  repos: r.length,
  unpinned: n(x => x.unpinned),
  secretInJson: n(x => x.plaintext_secret),
  secretInFlag: n(x => x.cli_flag_secret),
  insecureInstall: n(x => x.insecure_pattern),
  any: n(x => x.unpinned || x.plaintext_secret || x.cli_flag_secret || x.insecure_pattern),
  anyIgnoringSecrets: n(x => x.unpinned || x.insecure_pattern),
});'
```

To re-derive the classifications, use the [list of README commits](top-100-readme-commits.json), one per repository. This Python 3 script downloads each README at its commit and runs the original detector on it. It needs no API key:

```bash
curl -fsSLO https://gatezero-hq.github.io/gatezero/top-100-readme-commits.json

python3 - <<'EOF'
import json, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, "scripts")
from audit_top100_mcp import audit_repo

KEYS = ("unpinned", "plaintext_secret", "cli_flag_secret", "insecure_pattern")

def check(c):
    url = f"https://raw.githubusercontent.com/{c['repo']}/{c['commit']}/{c['path']}"
    text = urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "replace")
    meta = {"full_name": c["repo"], "url": "", "stars": 0, "description": ""}
    result = audit_repo(meta, text)
    return [bool(result[k]) for k in KEYS]

commits = json.load(open("top-100-readme-commits.json", encoding="utf-8"))["repos"]
with ThreadPoolExecutor(8) as pool:
    rows = list(pool.map(check, commits))
print(dict(zip(KEYS, map(sum, zip(*rows)))), "any:", sum(map(any, rows)))
EOF
```

Expect the uncorrected counts: 73, 24, 9, 11 and 80. The eight false positives removed by hand are listed below.

| Repository | Flag removed | Why |
|---|---|---|
| `hangwin/mcp-chrome` | Unpinned | Runs a local file |
| `helloHub1212/dsh-windows-mcp` | Unpinned | Pinned to an exact version |
| `coleam00/mcp-crawl4ai-rag` | Unpinned | Image is built locally |
| `anysearch-ai/anysearch-mcp-server` | Secret in JSON | Environment references only |
| `Manavarya09/design-extract` | Secret in flag | `--tokens` means design tokens |
| `googleanalytics/google-analytics-mcp` | Secret in flag | Refers to a stored secret by name |
| `punkpeye/mcp-remote` | Secret in flag | `--token-endpoint` is a URL |
| `open-webui/mcpo` | Insecure install or transport | Example hostname |

To check the GitHub review, read the linked lines at `abadc771`.

## What this doesn't solve

- **Bad actions the policy allows.** If a rule permits a harmful call, the gateway forwards it.
- **Injection that never calls a tool.** An agent can still be talked into telling the user something false.
- **Paths around the gateway.** Taint tracking works per session in one gateway. An agent that reads a malicious page through one process and sends mail through another isn't covered.
- **Operator identity.** In 0.4.0, anyone who holds the approval token can approve a call. There is no per-approver identity yet.

If you maintain an MCP server, pin the versions in your README and say plainly which of your modes are security boundaries and which are filters. GitHub's documentation is a good model for the second part. If you run agents, start with the narrowest token that works, then decide which of the remaining calls you'd want to be able to refuse.

Corrections are welcome, especially misclassified repositories in the dataset.
