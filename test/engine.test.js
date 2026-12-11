// Run: node --test test/
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const E = require("../src/engine.js");

const sig = JSON.parse(fs.readFileSync(path.join(__dirname, "../signatures/signatures.json"), "utf8"));
const fx = (n) => JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", n + ".json"), "utf8"));
const run = (n, opts) => E.analyze(fx(n), sig, Object.assign({ scannedAt: "2026-12-10T00:00:00Z" }, opts));
const ids = (r) => r.findings.map((f) => f.id);
const sevOf = (r, id) => (r.findings.find((f) => f.id === id) || {}).severity;

test("clean machine stays clean", () => {
  const r = run("clean");
  assert.equal(r.status, "clean", E.formatText(r));
  assert.equal(E.exitCode(r), 0);
  assert.ok(ids(r).includes("ai-inventory"));
  assert.ok(ids(r).includes("ai-local-model-11434"));
  assert.equal(sevOf(r, "ai-local-model-11434"), "info");
  // "Pathfinder Literature Tool" must not match "pat"/"atera"; "Patchwork" must not match anything.
  assert.ok(!ids(r).some((i) => i.startsWith("remote-access")));
});

test("laptop farm is flagged investigate", () => {
  const r = run("laptop-farm");
  assert.equal(r.status, "investigate");
  assert.equal(E.exitCode(r), 2);
  for (const id of ["kvm-usb-pikvm-serial", "kvm-display", "remote-access-anydesk", "remote-access-rustdesk", "vpn-astrill", "jiggler-move-mouse", "remote-session-active", "pattern-remote-operation", "os-remote-enabled"]) {
    assert.ok(ids(r).includes(id), "missing " + id);
  }
  assert.equal(sevOf(r, "remote-access-teamviewer"), "info"); // installed, not running
  assert.equal(sevOf(r, "remote-access-parsec"), "look"); // Windows parsecd.exe is the real Parsec
  assert.ok(!ids(r).includes("timezone-mismatch"), "timezone only checked when configured");
});

test("allowlist and expected time zone", () => {
  const r = run("laptop-farm", { allow: ["anydesk", "RustDesk"], expectedTimezones: ["America/"] });
  assert.equal(sevOf(r, "remote-access-anydesk"), "info");
  assert.equal(sevOf(r, "remote-access-rustdesk"), "info");
  assert.equal(sevOf(r, "timezone-mismatch"), "look");
  const ok = run("clean", { expectedTimezones: ["America/"] });
  assert.ok(!ids(ok).includes("timezone-mismatch"));
});

test("AI agent risks", () => {
  const r = run("ai-agents");
  assert.equal(r.status, "look");
  for (const id of ["ai-secret-plaintext", "ai-unpinned-package", "ai-http-remote", "ai-broad-filesystem", "ai-shell-server", "ai-claude-bypass", "ai-claude-bash-allow", "ai-codex-never-ask", "ai-codex-full-access", "ai-vscode-autoapprove", "ai-cline-autoapprove", "ai-data-access", "pattern-unsupervised-agent", "ai-config-unreadable"]) {
    assert.ok(ids(r).includes(id), "missing " + id);
  }
  assert.equal(sevOf(r, "ai-local-model-11434"), "look");
  const inv = r.findings.find((f) => f.id === "ai-inventory");
  assert.match(inv.title, /^8 MCP servers/);
});

test("secrets are never echoed", () => {
  const text = E.formatText(run("ai-agents")) + JSON.stringify(run("ai-agents"));
  for (const secret of ["Sup3rS3cret", "sk_live_51H", "sk-ant-api03", "xoxb-1234567890"]) {
    assert.ok(!text.includes(secret), "leaked " + secret);
  }
});

test("helpers", () => {
  const { boundedMatch, isPinned, secretLabel } = E._internal;
  assert.ok(boundedMatch("AnyDesk.exe", "anydesk"));
  assert.ok(!boundedMatch("literature", "atera"));
  assert.ok(isPinned("@scope/pkg@1.2.3"));
  assert.ok(!isPinned("@scope/pkg"));
  assert.ok(!isPinned("pkg@latest"));
  assert.ok(isPinned("mcp-server-git==0.6.2"));
  assert.equal(secretLabel("${TOKEN}", "API_TOKEN", sig), null);
  assert.equal(secretLabel("short", "API_KEY", sig), null);
  assert.equal(secretLabel("/Users/dev/notes", "NOTES_PATH", sig), null);
  assert.ok(secretLabel("abcdefghijklmnop1234", "MY_API_KEY", sig));
  const t = E.parseCodexToml('approval_policy = "never" # x\n[mcp_servers.a]\ncommand = "npx"\nargs = ["-y", "p@1.0.0"]\nenv = { K = "v" }\n');
  assert.equal(t.approval_policy, "never");
  assert.deepEqual(t.mcp_servers.a.args, ["-y", "p@1.0.0"]);
  assert.equal(t.mcp_servers.a.env.K, "v");
});
