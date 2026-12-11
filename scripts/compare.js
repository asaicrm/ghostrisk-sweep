// Usage: node scripts/compare.js <case-name> <report.json> <exit-code>
// Checks a scanner's JSON report and exit code against test/expected/<case-name>.json.
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const [name, reportPath, code] = process.argv.slice(2);
const expected = JSON.parse(fs.readFileSync(path.join(__dirname, "../test/expected", name + ".json"), "utf8"));
const r = JSON.parse(fs.readFileSync(reportPath, "utf8").replace(/^﻿/, ""));
const norm = (fs2) => (fs2 || []).map((f) => ({ module: f.module, id: f.id, severity: f.severity, title: f.title, detail: f.detail, evidence: [].concat(f.evidence || []) }));
assert.equal(r.status, expected.status, name + ": status");
assert.deepEqual({ ...r.counts }, expected.counts, name + ": counts");
assert.deepEqual(norm(r.findings), norm(expected.findings), name + ": findings");
assert.equal(Number(code), expected.exitCode, name + ": exit code");
console.log("ok " + name);
