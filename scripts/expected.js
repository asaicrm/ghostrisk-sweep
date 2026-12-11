// Writes test/expected/<fixture>.json from the JS engine. The Windows and macOS CI jobs
// compare their own output against these files, so all three implementations agree.
const fs = require("node:fs");
const path = require("node:path");
const E = require("../src/engine.js");
const root = path.join(__dirname, "..");
const sig = JSON.parse(fs.readFileSync(path.join(root, "signatures/signatures.json"), "utf8"));
const cases = JSON.parse(fs.readFileSync(path.join(root, "test/cases.json"), "utf8"));
for (const c of cases) {
  const obs = JSON.parse(fs.readFileSync(path.join(root, "test/fixtures", c.fixture + ".json"), "utf8"));
  const r = E.analyze(obs, sig, Object.assign({ scannedAt: "2026-01-01T00:00:00.000Z" }, c.options || {}));
  const out = { status: r.status, counts: r.counts, exitCode: E.exitCode(r), findings: r.findings };
  fs.writeFileSync(path.join(root, "test/expected", c.name + ".json"), JSON.stringify(out, null, 2) + "\n");
  console.log(c.name, r.status);
}
