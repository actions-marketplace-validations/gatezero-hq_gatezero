/**
 * Every way the MCP gateway refuses a call before execution returns a signed
 * deny receipt (ActionReceipt 1.1) linked to the audit entry of the refusal.
 * No receipt may claim "never executed" when that is not certain.
 */
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import { ApprovalStore } from "../../src/approval/index.js";
import { DETECTOR_NAMES, generateSigningKeyPair, loadPublicKey, signingKeyFromPem, type AuditEvent } from "../../src/audit/index.js";
import { SessionTaint } from "../../src/ifc/session.js";
import { CircuitBreaker } from "../../src/limits/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, type CallContext } from "../../src/proxy/index.js";
import { verifyActionReceipt, type ActionReceipt } from "../../src/receipts/index.js";
import { ROOT, at, threeHopChain } from "../delegation/helpers.js";

const POLICY = unwrapPolicy(
  parsePolicy(`version: 1
name: deny-receipts
default: deny
servers: { github: { command: node } }
schema_pinning:
  mode: enforce
  pins: { get_pinned: "sha256:${"0".repeat(64)}" }
broker:
  providers:
    vault: { type: ephemeral_secret, source: { from: host_env, name: DEMO } }
budget:
  currency: USD
  max_per_call_minor: 100
  window_limit_minor: 1000
  window_seconds: 3600
  cost_extractors: [{ tools: [charge], arg: amount, unit: minor }]
rules:
  - { id: no-deletes, effect: deny, server: github, tools: ["delete_*"], reason: Destructive }
  - { id: reads, effect: allow, server: github, tools: [get_repo, get_pinned, charge], reason: Reads }
  - { id: inbox, effect: allow, server: github, tools: [read_email], untrusted_source: true, taint_labels: [external-email], reason: Inbox }
  - { id: mail, effect: allow, server: github, tools: [send_email], requires_trusted_context: true, reason: Mail }
  - { id: brokered, effect: allow, server: github, tools: [brokered], broker_auth: { provider: vault, inject_as: arg, name: key }, reason: Brokered }
  - { id: writes, effect: require_approval, server: github, tools: [create_issue], approval: { ttl_seconds: 1 }, reason: Needs a human }
`),
);

const keys = generateSigningKeyPair();
const signer = signingKeyFromPem(keys.privateKeyPem);

function setup(options: { signed?: boolean; linked?: boolean } = {}) {
  const events: AuditEvent[] = [];
  const executed: string[] = [];
  const logs: string[] = [];
  const state = { auditFails: false };
  const approvals = new ApprovalStore();
  const breaker = new CircuitBreaker({});
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: "github",
    audit: {
      log: (event) => {
        if (state.auditFails) return Promise.reject(new Error("disk full"));
        events.push(event);
        return Promise.resolve(options.linked === false ? undefined : { seq: events.length, entryHash: events.length.toString(16).padStart(64, "0") });
      },
    },
    approvals,
    breaker,
    downstream: {
      listTools: () => Promise.resolve({ tools: [] }),
      callTool: (name) => {
        executed.push(name);
        return Promise.resolve({ content: [{ type: "text", text: "ok" }] });
      },
    },
    secrets: {},
    redaction: { keys: ["token"], detectors: [...DETECTOR_NAMES] },
    now: () => at(120),
    log: (message) => void logs.push(message),
    delegation: { trustedRootKeys: [loadPublicKey(ROOT.publicKeyPem)] },
    ...(options.signed === false ? {} : { receiptSigner: signer }),
  });
  const call = (name: string, args: Record<string, unknown> = {}, ctx: CallContext = {}): Promise<CallToolResult> => gateway.handleToolCall({ name, arguments: args }, ctx);
  const decideNext = async (act: (approvalId: string) => void): Promise<void> => {
    for (let i = 0; i < 200; i++) {
      const id = approvals.listPending()[0]?.approvalId;
      if (id !== undefined) return act(id);
      await new Promise((r) => setTimeout(r, 5));
    }
    throw new Error("no pending approval");
  };
  return { call, events, executed, logs, state, approvals, breaker, decideNext };
}
type Env = ReturnType<typeof setup>;

const rawReceipt = (result: CallToolResult): unknown => (result._meta as { gatezero?: { receipt?: unknown } } | undefined)?.gatezero?.receipt;

function verified(result: CallToolResult, args: Record<string, unknown>): ActionReceipt {
  const v = verifyActionReceipt(rawReceipt(result), { publicKeyPem: keys.publicKeyPem, expectedArgs: args });
  if (!v.ok) throw new Error(`${v.code}: ${v.reason}`);
  return v.receipt;
}

interface Case {
  readonly tool: string;
  readonly args?: Record<string, unknown>;
  readonly code: string;
  readonly rule?: string;
  readonly eventType?: AuditEvent["eventType"];
  readonly run?: (env: Env, args: Record<string, unknown>) => Promise<CallToolResult>;
}

const CASES: readonly (readonly [string, Case])[] = [
  ["a deny rule", { tool: "delete_repo", args: { repo: "app" }, code: "POLICY_DENY", rule: "no-deletes" }],
  ["default deny", { tool: "unknown_tool", code: "DEFAULT_DENY" }],
  ["a budget cap", { tool: "charge", args: { amount: 101 }, code: "BUDGET_DENIED" }],
  ["schema drift", { tool: "get_pinned", code: "TOOL_SCHEMA_DRIFT", eventType: "tool_integrity" }],
  ["a rejected delegation chain", { tool: "get_repo", code: "DELEGATION_DENIED", run: (e, args) => e.call("get_repo", args, { delegation: "garbage" }) }],
  ["a missing credential broker", { tool: "brokered", code: "BROKER_NOT_CONFIGURED", eventType: "broker_scope_denied" }],
  [
    "the kill-switch",
    {
      tool: "get_repo",
      code: "KILL_SWITCH_ACTIVE",
      eventType: "circuit_breaker",
      run: (e, args) => {
        e.breaker.trip("incident", "ops");
        return e.call("get_repo", args);
      },
    },
  ],
  [
    "a human approver",
    {
      tool: "create_issue",
      args: { title: "x" },
      code: "APPROVAL_DENIED",
      eventType: "approval_denied",
      run: async (e, args) => {
        const pending = e.call("create_issue", args);
        await e.decideNext((id) => e.approvals.decide(id, { decision: "deny", approverId: "alice" }));
        return pending;
      },
    },
  ],
  ["an expired approval", { tool: "create_issue", args: { title: "x" }, code: "APPROVAL_EXPIRED", eventType: "approval_expired" }],
];

describe("gateway: deny receipts", () => {
  it.each(CASES)("refused by %s: signed, bound to the arguments, linked to the audit entry", async (_label, c) => {
    const env = setup();
    const args = c.args ?? {};
    const result = await (c.run?.(env, args) ?? env.call(c.tool, args));
    expect(result.isError).toBe(true);
    expect(env.executed).toEqual([]);

    const receipt = verified(result, args);
    expect(receipt).toMatchObject({ receiptVersion: "1.1", effect: "deny", server: "github", tool: c.tool, reasonCode: c.code, policyHash: POLICY.policyHash, integrity: "trusted" });
    expect(receipt.policyRuleId).toBe(c.rule);
    const entry = env.events[receipt.auditSeq - 1];
    expect(entry).toMatchObject({ eventType: c.eventType ?? "decision", requestId: receipt.requestId, tool: c.tool });
    expect(receipt.auditEntryHash).toBe(receipt.auditSeq.toString(16).padStart(64, "0"));
  });

  it("a taint violation records the rule and where the untrusted data came from", async () => {
    const env = setup();
    await env.call("read_email");
    const receipt = verified(await env.call("send_email", { to: "a@b.example" }), { to: "a@b.example" });
    expect(receipt).toMatchObject({ reasonCode: "TAINT_VIOLATION", policyRuleId: "mail", integrity: "untrusted", taintSources: [{ tool: "read_email", labels: ["external-email"] }] });
    expect(env.executed).toEqual(["read_email"]);
  });

  it("records the verified delegation chain of the refused caller", async () => {
    const receipt = verified(await setup().call("delete_repo", {}, { delegation: threeHopChain() }), {});
    // The chain does not cover delete_repo, so nobody is vouched for.
    expect(receipt).toMatchObject({ reasonCode: "DELEGATION_DENIED" });
    expect(receipt.delegation).toBeUndefined();
    const covered = verified(await setup().call("get_unknown", {}, { delegation: threeHopChain() }), {});
    expect(covered).toMatchObject({ reasonCode: "DEFAULT_DENY", delegation: { rootPrincipal: "user:alice", subject: "coder-agent" } });
  });

  it("never contains raw arguments", async () => {
    const secret = "sk-ant-api03-ArgumentSecretValue0123456789";
    const result = await setup().call("delete_repo", { token: secret });
    verified(result, { token: secret });
    expect(JSON.stringify(result)).not.toContain(secret);
  });

  it("without a signing key the denial is unchanged", async () => {
    const result = await setup({ signed: false }).call("delete_repo");
    expect(result.isError).toBe(true);
    expect(result._meta).toBeUndefined();
  });

  it.each<[string, (env: Env) => void, string]>([
    ["the audit write fails", (e) => void (e.state.auditFails = true), "delete_repo"],
    ["the tool name does not fit a receipt", () => undefined, "x".repeat(300)],
  ])("still denies, without a receipt, when %s", async (_label, arrange, tool) => {
    const env = setup();
    arrange(env);
    const result = await env.call(tool);
    expect(result.isError).toBe(true);
    expect(result._meta).toBeUndefined();
    expect(env.executed).toEqual([]);
  });

  it("still denies, without a receipt, when the audit sink returns no link", async () => {
    const env = setup({ linked: false });
    const result = await env.call("delete_repo");
    expect(result.isError).toBe(true);
    expect(result._meta).toBeUndefined();
    expect(env.logs.join()).toMatch(/could not issue a deny receipt/);
  });

  it("an internal error AFTER the call ran never yields a deny receipt", async () => {
    class BrokenSession extends SessionTaint {
      override taint(): never {
        throw new Error("boom");
      }
    }
    const env = setup();
    const result = await env.call("read_email", {}, { session: new BrokenSession() });
    expect(env.executed).toEqual(["read_email"]); // it DID run
    expect(result.isError).toBe(true);
    expect(rawReceipt(result)).toBeUndefined();
    expect(env.events.at(-1)?.eventType).toBe("gateway_error");
  });
});
