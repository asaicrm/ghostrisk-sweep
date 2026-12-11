const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const dist = path.join(__dirname, "../dist");

test("macOS bundle is valid bash and valid JavaScript", () => {
  const sh = fs.readFileSync(path.join(dist, "ghostrisk-sweep-macos.sh"), "utf8");
  execFileSync("bash", ["-n", path.join(dist, "ghostrisk-sweep-macos.sh")]);
  const start = sh.indexOf("<<'__GHOSTRISK_JS_END__'\n") + "<<'__GHOSTRISK_JS_END__'\n".length;
  const js = sh.slice(start, sh.indexOf("\n__GHOSTRISK_JS_END__\n"));
  new Function(js); // throws on syntax errors
  assert.ok(js.includes("function run(argv)"));
});

test("Windows bundle has embedded signatures and no placeholders", () => {
  const ps = fs.readFileSync(path.join(dist, "ghostrisk-sweep-windows.ps1"), "utf8");
  assert.ok(!ps.includes("__SIGNATURES_JSON__") && !ps.includes("__VERSION__"));
  assert.ok(ps.charCodeAt(0) === 0xfeff);
});

test("expected outputs are current", () => {
  const before = fs.readdirSync(path.join(__dirname, "expected")).map((f) => fs.readFileSync(path.join(__dirname, "expected", f), "utf8"));
  execFileSync("node", [path.join(__dirname, "../scripts/expected.js")]);
  const after = fs.readdirSync(path.join(__dirname, "expected")).map((f) => fs.readFileSync(path.join(__dirname, "expected", f), "utf8"));
  assert.deepEqual(after, before, "run npm run expected and commit test/expected");
});
