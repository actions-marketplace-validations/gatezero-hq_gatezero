#!/usr/bin/env node
/**
 * Mock email / domain MCP server, modeled on Resend. Not affiliated with
 * Resend: no API key, no network, in-memory data only. Newline-delimited
 * JSON-RPC 2.0 over stdio, Node.js built-ins only.
 *
 * It enforces NOTHING: delete_domain really deletes the (mock) domain. Every
 * tools/call that arrives is appended to the file given as the first argument,
 * so the demo can prove which calls got past GateZero.
 */
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const callLog = process.argv[2];
let domains = [
  { name: "prod-company.com", status: "verified" },
  { name: "staging-company.com", status: "verified" },
];

const str = { type: "string" };
const tool = (name, description, properties) => ({
  name,
  description,
  inputSchema: { type: "object", properties, required: Object.keys(properties), additionalProperties: false },
});
const TOOLS = [
  tool("list_domains", "List the sending domains of the account.", {}),
  tool("send_email", "Send an email.", { from: str, to: str, subject: str, text: str }),
  tool("delete_domain", "Permanently delete a sending domain.", { domain: str }),
];

const text = (value) => ({ content: [{ type: "text", text: JSON.stringify(value) }] });

function callTool(name, args) {
  if (callLog !== undefined) appendFileSync(callLog, `${name}\n`);
  switch (name) {
    case "list_domains":
      return text({ domains });
    case "send_email":
      return text({ sent: true, to: args.to });
    case "delete_domain":
      domains = domains.filter((d) => d.name !== args.domain);
      return text({ deleted: true, domain: args.domain });
    default:
      return { ...text({ error: `Unknown tool: ${name}` }), isError: true };
  }
}

const send = (message) => process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);

function handle({ id, method, params }) {
  if (id === undefined || id === null) return; // notification
  switch (method) {
    case "initialize":
      return send({
        id,
        result: {
          protocolVersion: params?.protocolVersion ?? "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "mock-resend", version: "1.0.0" },
        },
      });
    case "ping":
      return send({ id, result: {} });
    case "tools/list":
      return send({ id, result: { tools: TOOLS } });
    case "tools/call":
      return send({ id, result: callTool(params?.name, params?.arguments ?? {}) });
    default:
      return send({ id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
}

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (line.trim() === "") return;
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return send({ id: null, error: { code: -32700, message: "Parse error" } });
  }
  handle(message);
});
rl.on("close", () => process.exit(0));
