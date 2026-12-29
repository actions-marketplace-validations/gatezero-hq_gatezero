/**
 * Placeholder credentials in copy-paste configs are not leaked secrets, and
 * recognizing them must never hide a real one.
 */
import { describe, expect, it } from "vitest";
import { checkPlaintextSecrets, detectArgSecrets, detectKnownSecret, detectSecret, detectUrlSecret } from "../../src/scan/index.js";

// Synthetic credentials (assembled at runtime; never real).
const BODY = "a1B2c3D4e5".repeat(4);
const GITHUB = `ghp_${BODY}`;
const AWS = `AKIA${"ABCDEFGHIJKLMNOP"}`;

describe("placeholders are not reported as secrets", () => {
  it.each([
    // Underscore / hyphen phrases, any case.
    "your_api_token", "your_key_here", "YOUR_API_KEY", "YOUR-API-KEY", "YOUR_STITCH_API_KEY", "your-secret-token",
    "REPLACE_ME_WITH_TOKEN", "replace-with-a-long-random-token", "INSERT_TOKEN_HERE", "CHANGE_ME", "example_token", "your_api_key_2",
    // Behind a vendor prefix.
    "ghp_your_token_here", "figd_YOUR_TOKEN_HERE", "sk-ant-your-api-key-goes-here", "sk-your-openai-api-key-here",
    // Documentation keys and filler.
    `AKIA${"IOSFODNN7EXAMPLE"}`, `ASIA${"IOSFODNN7EXAMPLE"}`, `wJalrXUtnFEMI/K7MDENG/${"bPxRfiCYEXAMPLEKEY"}`,
    `ghp_${"x".repeat(20)}`, `ghp_${"x".repeat(36)}`, `glpat-${"x".repeat(20)}`, `sk-${"X".repeat(40)}`,
    // Masked samples.
    "ntn_****", "ntn_...", "glpat-...", "sk-ant-...", "ghp_ab...yz", "********",
    // References.
    "${GITHUB_TOKEN}", "$GITHUB_PAT", "%TOKEN%", "$env:API_TOKEN", "{env:API_TOKEN}", "${input:token}", "{{ secrets.TOKEN }}", "<your token>",
    // File paths.
    "PATH_TO_CREDENTIALS_JSON", "/path/to/credentials.json", "/home/me/.config/gcp/sa", "/secrets/sa.json", "~/.aws/credentials", "./creds.json", "C:\\Users\\me\\sa.json", "file:/run/secrets/token",
  ])("%s", (value) => {
    expect(detectSecret(value, "API_TOKEN")).toBeNull();
    expect(detectKnownSecret(value)).toBeNull();
    expect(detectArgSecrets(["--api-key", value])).toEqual([]);
    expect(detectArgSecrets([`--api-key=${value}`])).toEqual([]);
  });

  it("ignores placeholders in Bearer headers and URLs", () => {
    expect(detectSecret("Bearer your_mcp_sse_token", "Authorization")).toBeNull();
    expect(detectSecret("Bearer YOUR_TOKEN_HERE", "Authorization")).toBeNull();
    expect(detectSecret("Bearer {env:ANYSEARCH_API_KEY}", "Authorization")).toBeNull();
    expect(detectUrlSecret("https://api.example.com/mcp?api_key=YOUR_API_KEY")).toBeNull();
    expect(detectKnownSecret("postgresql://user:your_password@localhost/db")).toBeNull();
  });
});

describe("real-looking secrets are still caught", () => {
  it.each([
    ["GitHub", GITHUB, "ghp_***"],
    ["GitHub fine-grained", `github_pat_${BODY}`, "github_pat_***"],
    ["Anthropic", `sk-ant-${BODY}`, "sk-ant-***"],
    ["OpenAI", `sk-proj-${BODY}`, "sk-***"],
    ["Stripe", `sk_live_${BODY}`, "sk_live_***"],
    ["Slack", `xoxb-${"1234567890"}-${BODY}`, "xoxb-***"],
    ["AWS", AWS, "AKIA***"],
    ["Google", `AIza${BODY.slice(0, 35)}`, "AIza***"],
    ["GitLab", `glpat-${BODY.slice(0, 20)}`, "glpat-***"],
    ["Bearer", `Bearer ${BODY}`, "Bearer [REDACTED]"],
  ])("%s", (_name, value, masked) => {
    expect(detectKnownSecret(value)?.masked).toBe(masked);
    expect(detectSecret(value, "API_TOKEN")?.masked).toBe(masked);
  });

  it.each([
    "a-real-looking-value-123456",
    "hunter2-Sup3rSecret!",
    "my_s3cretPassw0rd",
    "my_secret_password", // `my_` stays a finding: weak real passwords look like this
    "your_a8f3k2m9q1z7", // placeholder verb, random tail
    "example_9f8e7d6c5b4a",
    "/9j4AAQSkZJRgABAQEAYABgAAD+abc/def", // base64 can start with "/"
    `${BODY}xxxx`,
    "ProductionEXAMPLE99",
  ])("literal value %s", (value) => {
    expect(detectSecret(value, "API_TOKEN")).toEqual({ kind: "literal value in API_TOKEN", masked: "[REDACTED]" });
  });

  it("a dummy never hides a real key in the same value", () => {
    expect(detectKnownSecret(`ghp_${"x".repeat(36)} ${GITHUB}`)?.masked).toBe("ghp_***");
    expect(detectKnownSecret(`AKIA${"IOSFODNN7EXAMPLE"},${AWS}`)?.masked).toBe("AKIA***");
    expect(detectSecret(`your_api_token ${GITHUB}`, "API_TOKEN")?.masked).toBe("ghp_***");
    expect(detectKnownSecret("postgres://u:your_password@a/db,postgres://u:hunter2-Sup3r@b/db")?.masked).toBe("postgres://[REDACTED]");
    expect(detectKnownSecret(`/home/me/${GITHUB}.json`)?.masked).toBe("ghp_***");
  });

  it("known formats win even with some filler or a placeholder word inside", () => {
    expect(detectKnownSecret(`ghp_${BODY}xxxxxxxx`)?.masked).toBe("ghp_***");
    expect(detectKnownSecret(`sk-${BODY}-your-key`)?.masked).toBe("sk-***");
    expect(detectKnownSecret(`Bearer my-${BODY}`)?.masked).toBe("Bearer [REDACTED]");
  });
});

it("a config reports only the server holding a real credential", () => {
  const server = (name: string, value: string) => ({ name, scope: "", command: "npx", args: [], env: { API_TOKEN: value }, headers: {} });
  const findings = checkPlaintextSecrets({
    client: "test",
    path: "mcp.json",
    servers: [server("template", "your_api_token"), server("aws-docs", `AKIA${"IOSFODNN7EXAMPLE"}`), server("leaky", GITHUB)],
  });
  expect(findings.map((f) => [f.servers, f.severity])).toEqual([[["leaky"], "CRITICAL"]]);
  expect(JSON.stringify(findings)).not.toContain(GITHUB);
});
