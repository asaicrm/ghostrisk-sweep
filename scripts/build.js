// Builds the two single-file scanners in dist/ from src/ and signatures/.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const root = path.join(__dirname, "..");
const read = (p) => fs.readFileSync(path.join(root, p), "utf8");
const version = JSON.parse(read("package.json")).version;
const signatures = JSON.parse(read("signatures/signatures.json"));
const sigJson = JSON.stringify(signatures, null, 2);
fs.mkdirSync(path.join(root, "dist"), { recursive: true });

// macOS: bash wrapper + one JavaScript for Automation payload.
const js = [
  "var GHOSTRISK_VERSION = " + JSON.stringify(version) + ";",
  "var GHOSTRISK_SIGNATURES = " + sigJson + ";",
  read("src/engine.js"),
  read("src/macos/collect.js"),
  read("src/macos/main.js")
].join("\n");
if (js.split("\n").some((l) => l === "__GHOSTRISK_JS_END__")) throw new Error("marker collision");
const mac = read("src/macos/wrapper.sh").replace(/__VERSION__/g, version).replace("__PAYLOAD__", () => js);
fs.writeFileSync(path.join(root, "dist/ghostrisk-sweep-macos.sh"), mac, { mode: 0o755 });

// Windows: one PowerShell script with signatures embedded. Single-quoted here-string, so the
// JSON must not contain a line starting with '@.
if (/\n'@/.test(sigJson)) throw new Error("signatures would end the here-string");
const ps = read("src/windows/sweep.ps1").replace(/__VERSION__/g, version).replace("__SIGNATURES_JSON__", () => sigJson);
// Windows PowerShell 5.1 reads BOM-less scripts as the system code page; write UTF-8 with BOM and CRLF.
const crlf = (t) => "\uFEFF" + t.replace(/\r?\n/g, "\r\n");
fs.writeFileSync(path.join(root, "dist/ghostrisk-sweep-windows.ps1"), crlf(ps));
// Intune Remediations can't pass parameters, so ship a copy with -Remediation on by default.
if (!ps.includes("[switch]$Remediation,")) throw new Error("Remediation switch not found");
fs.writeFileSync(path.join(root, "dist/ghostrisk-sweep-intune-detect.ps1"), crlf(ps.replace("[switch]$Remediation,", () => "[switch]$Remediation = $true,")));

const sums = ["ghostrisk-sweep-macos.sh", "ghostrisk-sweep-windows.ps1", "ghostrisk-sweep-intune-detect.ps1"].map((f) => {
  const h = crypto.createHash("sha256").update(fs.readFileSync(path.join(root, "dist", f))).digest("hex");
  return h + "  " + f;
});
fs.writeFileSync(path.join(root, "dist/SHA256SUMS"), sums.join("\n") + "\n");
console.log("built " + version + "\n" + sums.join("\n"));
