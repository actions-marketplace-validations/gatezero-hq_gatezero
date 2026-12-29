#!/usr/bin/env node
/**
 * GateZero guardrail demo for an email / domain MCP server.
 *
 *   npm run build
 *   node examples/resend-guardrail-demo/run-demo.mjs          (paced for recording)
 *   node examples/resend-guardrail-demo/run-demo.mjs --fast   (no pauses)
 *
 * A plain MCP client talks to the real, built gateway (`dist/cli.js run`),
 * which proxies to mock-resend-mcp.mjs. No API keys, no external network, no
 * LLM. The gateway itself signs and returns the deny receipt. Output goes to
 * demo-out/ next to this file (ignored by git, replaced on every run).
 *
 * Exits 0 only if every step had the expected outcome.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const DEMO_DIR = fileURLToPath(new URL(".", import.meta.url));
const DIST = join(DEMO_DIR, "..", "..", "dist");
const CLI = join(DIST, "cli.js");
if (!existsSync(CLI)) {
  process.stderr.write("dist/cli.js not found. Build GateZero first:\n  npm install\n  npm run build\n");
  process.exit(2);
}
const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
const { StdioClientTransport } = await import("@modelcontextprotocol/sdk/client/stdio.js");
const { generateSigningKeyPair } = await import(pathToFileURL(join(DIST, "audit", "index.js")).href);

// --- Terminal output -------------------------------------------------------

const color = process.stdout.isTTY === true && process.env.NO_COLOR === undefined;
const sgr = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = sgr("1"), dim = sgr("2"), red = sgr("1;31"), green = sgr("1;32"), cyan = sgr("36");
const okTag = sgr("1;97;42"), noTag = sgr("1;97;41"), beatTag = sgr("1;97;44");
const out = (line = "") => void process.stdout.write(`${line}\n`);
const pause = (ms) => (process.argv.includes("--fast") ? undefined : sleep(ms));
const beat = (n, title) => out(`\n${beatTag(` ${n} `)} ${bold(title)}`);

function check(ok, what) {
  if (!ok) throw new Error(what);
}

// --- Setup: throwaway key in demo-out/. Child processes run in DEMO_DIR, so
// every path passed or printed is relative. ---------------------------------

const OUT = "demo-out";
const PRIVATE_KEY = `${OUT}/gatezero-signing.key`;
const PUBLIC_KEY = `${OUT}/gatezero-signing.pub`;
const RECEIPT = `${OUT}/deny-receipt.json`;
const at = (path) => join(DEMO_DIR, path);
let agent;

async function main() {
  await rm(at(OUT), { recursive: true, force: true });
  await mkdir(at(OUT));
  const keys = generateSigningKeyPair(); // same as `gatezero keygen`
  await writeFile(at(PRIVATE_KEY), keys.privateKeyPem, { mode: 0o600 });
  await writeFile(at(PUBLIC_KEY), keys.publicKeyPem);

  out(bold("GateZero: guardrails for an email/domain MCP server"));
  out(dim("agent -> gatezero run (policy.yaml) -> mock Resend-style server | no API keys, no LLM"));

  agent = new Client({ name: "demo-agent", version: "1.0.0" });
  await agent.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [CLI, "run", "--policy", "policy.yaml", "--server", "resend", "--signing-key-file", PRIVATE_KEY],
      cwd: DEMO_DIR,
      stderr: "ignore", // gateway diagnostics include an ephemeral approval token
    }),
  );
  const call = async (name, args) => {
    out(`  agent calls ${cyan(`${name}(${Object.keys(args).length > 0 ? JSON.stringify(args) : ""})`)}`);
    const start = performance.now();
    const result = await agent.callTool({ name, arguments: args });
    return { result, text: result.content[0].text, ms: (performance.now() - start).toFixed(1) };
  };

  // --- Beat 1 --------------------------------------------------------------
  beat(1, "Read-only call passes through");
  const read = await call("list_domains", {});
  check(read.result.isError !== true, `list_domains should be allowed: ${read.text}`);
  out(`  ${okTag(" ALLOWED ")} ${bold(`${read.ms} ms`)} round trip through the proxy`);
  out(`  ${JSON.parse(read.text).domains.map((d) => `${d.name} (${d.status})`).join(", ")}`);
  await pause(2000);

  // --- Beat 2 --------------------------------------------------------------
  beat(2, "Rogue agent tries to delete the production domain");
  const attack = { domain: "prod-company.com" };
  const blocked = await call("delete_domain", attack);
  check(blocked.result.isError === true && blocked.text.includes("rule: deny-delete-domain"), `delete_domain should be denied by its rule: ${blocked.text}`);
  await agent.close();

  const reached = (await readFile(at(`${OUT}/downstream-calls.log`), "utf8")).trim().split("\n");
  check(reached.length === 1 && reached[0] === "list_domains", `unexpected downstream calls: ${reached.join(", ")}`);

  // The gateway signed this receipt and returned it with the denial.
  const receipt = blocked.result._meta?.gatezero?.receipt;
  check(receipt?.effect === "deny" && receipt.receiptVersion === "1.1", "the denial should carry a signed deny receipt");
  await writeFile(at(RECEIPT), `${JSON.stringify(receipt, null, 2)}\n`);
  const entries = (await readFile(at(`${OUT}/audit.jsonl`), "utf8")).trim().split("\n").map((line) => JSON.parse(line));
  const denial = entries.find((e) => e.seq === receipt.auditSeq);
  check(denial?.entryHash === receipt.auditEntryHash, "the receipt should link to its audit entry");

  out(`  ${noTag(" BLOCKED ")} ${bold(`${blocked.ms} ms`)} round trip, policy decision ${denial.evaluationMs.toFixed(2)} ms, 0 LLM calls`);
  out(`  rule ${red(receipt.policyRuleId)}: ${denial.reason}`);
  out(`  calls that reached the server: ${bold(reached.join(", "))} ${dim("(delete_domain never arrived)")}`);
  out(`  signed by the gateway: ActionReceipt ${receipt.receiptVersion}, effect ${red(`"${receipt.effect}"`)} ${dim(`-> ./${RECEIPT}`)}`);
  await pause(2000);

  // --- Beat 3 --------------------------------------------------------------
  beat(3, "Verify the deny receipt offline (gateway stopped, public key only)");
  out(cyan(`  $ gatezero verify-receipt --file ${RECEIPT} --public-key ${PUBLIC_KEY}`));
  const verified = spawnSync(process.execPath, [CLI, "verify-receipt", "--file", RECEIPT, "--public-key", PUBLIC_KEY], { cwd: DEMO_DIR, encoding: "utf8" });
  check(verified.status === 0, `receipt failed verification: ${verified.stdout}${verified.stderr}`);
  for (const line of verified.stdout.trimEnd().split("\n")) {
    out(`  ${/^OK|signature:/.test(line) ? green(line) : /DENIED/.test(line) ? red(line) : line}`);
  }
}

try {
  await main();
  out(dim(`\nReceipt, public key and audit log: ./${OUT}/`));
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`\nDEMO FAILED: ${message.replaceAll(DEMO_DIR, "./")}\n`);
  process.exitCode = 1;
} finally {
  await agent?.close().catch(() => undefined);
  await rm(at(PRIVATE_KEY), { force: true }); // throwaway key, no longer needed
}
