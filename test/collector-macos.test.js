// Tests the macOS collector against recorded command output, without a Mac.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const C = require("../src/macos/collect.js");
const E = require("../src/engine.js");

const IOREG = `+-o Root  <class IORegistryEntry, id 0x100000100, retain 24>
  +-o AppleT8112USBXHCI@00000000  <class AppleT8112USBXHCI, id 0x1000002e1, registered, matched, active, busy 0 (0 ms), retain 63>
    +-o Composite KVM Device@00100000  <class IOUSBHostDevice, id 0x10000aa1, registered, matched, active, busy 0 (0 ms), retain 30>
    |   {
    |     "idProduct" = 260
    |     "USB Vendor Name" = "PiKVM"
    |     "idVendor" = 7531
    |     "USB Product Name" = "Composite KVM Device"
    |     "USB Serial Number" = "CAFEBABE"
    |   }
    +-o Magic Keyboard@00200000  <class IOUSBHostDevice, id 0x10000aa2, registered, matched, active, busy 0 (0 ms), retain 30>
        {
          "idProduct" = 668
          "kUSBVendorString" = "Apple Inc."
          "idVendor" = 1452
        }
`;

const SP_USB = JSON.stringify({
  SPUSBHostDataType: [{ _name: "USB31Bus", _items: [{ _name: "Composite KVM Device", USBDeviceKeyVendorID: "0x1d6b", USBDeviceKeyProductID: "0x0104", USBDeviceKeySerialNumber: "CAFEBABE", USBDeviceKeyVendorName: "PiKVM" }] }],
  SPUSBDataType: [{ _name: "USB30Bus", _items: [{ _name: "NanoKVM", vendor_id: "0x3346  (Sipeed)", product_id: "0x1009", serial_num: "0001", manufacturer: "Sipeed" }] }]
});
const SP_DISPLAYS = JSON.stringify({ SPDisplaysDataType: [{ _name: "Apple M2", spdisplays_ndrvs: [{ _name: "PiKVM V3", "_spdisplays_display-vendor-id": "410c" }] }] });
const PS = `/sbin/launchd
/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
/Applications/AnyDesk.app/Contents/MacOS/AnyDesk
/Applications/Astrill.app/Contents/MacOS/Astrill
/usr/local/bin/ollama`;
const LSOF = `COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
ollama    812 dev    3u  IPv6 0x1234567890abcdef      0t0  TCP *:11434 (LISTEN)
rapportd  401 dev    9u  IPv4 0x1234567890abcdee      0t0  TCP 127.0.0.1:49152 (LISTEN)
ControlCe 520 dev   10u  IPv6 0x1234567890abcded      0t0  TCP [::1]:7000 (LISTEN)`;
const WHO = `dev      console  Dec 10 09:01
dev      ttys001  Dec 10 10:15 (203.0.113.7)`;

function fakeMac() {
  const files = {
    "/Users/dev/Library/Application Support/Claude/claude_desktop_config.json": '{ "mcpServers": { "fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/dev"] } } }',
    "/Users/dev/Library/Application Support/Code/User/settings.json": '{\n  // agent settings\n  "chat.tools.autoApprove": true,\n}',
    "/Users/dev/.codex/config.toml": 'approval_policy = "never"\n',
    "/Users/dev/.cursor/mcp.json": "{ not json"
  };
  const dirs = {
    "/Users": ["Shared", ".localized", "dev"],
    "/Applications": ["AnyDesk.app", "Astrill.app", "Slack.app", "README.txt"],
    "/Library/LaunchDaemons": ["com.teamviewer.service.plist"]
  };
  const sh = {
    "/bin/ps -axo comm= 2>/dev/null": PS,
    "/usr/bin/readlink /etc/localtime 2>/dev/null": "/var/db/timezone/zoneinfo/Asia/Shanghai",
    "/usr/sbin/ioreg -p IOUSB -l -w0 2>/dev/null": IOREG,
    "/usr/sbin/system_profiler SPUSBDataType SPUSBHostDataType -json 2>/dev/null": SP_USB,
    "/usr/sbin/system_profiler SPDisplaysDataType -json 2>/dev/null": SP_DISPLAYS,
    "/usr/sbin/scutil --get ComputerName 2>/dev/null": "Dev's MacBook",
    "/usr/bin/sw_vers -productVersion 2>/dev/null": "15.2",
    "/usr/bin/who 2>/dev/null": WHO,
    "/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null": LSOF
  };
  return {
    sh: (c) => (c in sh ? sh[c] : null),
    read: (p) => (p in files ? files[p] : null),
    list: (d) => dirs[d] || [],
    exists: (p) => p in files
  };
}

test("collects a Mac from recorded output", () => {
  const obs = C.collect(fakeMac(), E.parseJsonc);
  assert.deepEqual(obs.host, { hostname: "Dev's MacBook", os: "macOS", osVersion: "15.2", timezone: "Asia/Shanghai" });
  const kvm = obs.usb.filter((u) => u.vid === "1d6b");
  assert.ok(kvm.length >= 1 && kvm[0].pid === "0104" && kvm[0].serial === "CAFEBABE");
  assert.ok(obs.usb.some((u) => u.vid === "3346" && u.pid === "1009"));
  assert.ok(obs.usb.some((u) => u.vid === "05ac" && u.pid === "029c"));
  assert.deepEqual(obs.displays[0].name, "PiKVM V3");
  assert.ok(obs.processes.includes("AnyDesk") && obs.processes.includes("ollama"));
  assert.deepEqual(obs.apps, ["AnyDesk", "Astrill", "Slack"]);
  assert.equal(obs.services[0].name, "com.teamviewer.service");
  assert.deepEqual(obs.network.listening.find((l) => l.port === 11434), { process: "ollama", address: "0.0.0.0", port: 11434 });
  assert.equal(obs.network.listening.find((l) => l.port === 7000).address, "::1");
  assert.deepEqual(obs.remote.remoteSessions, ["dev on ttys001 from 203.0.113.7"]);
  assert.equal(obs.aiConfigs.length, 4);
  assert.equal(obs.aiConfigs.find((c) => c.tool === "cursor").error, "File is not valid JSON.");
  assert.equal(obs.aiConfigs.find((c) => c.tool === "vscode-settings").data["chat.tools.autoApprove"], true);
});

test("end to end on recorded Mac", () => {
  const sig = JSON.parse(fs.readFileSync(path.join(__dirname, "../signatures/signatures.json"), "utf8"));
  const r = E.analyze(C.collect(fakeMac(), E.parseJsonc), sig, { expectedTimezones: ["America/"] });
  const ids = r.findings.map((f) => f.id);
  assert.equal(r.status, "investigate");
  for (const id of ["kvm-usb-pikvm-serial", "kvm-usb-nanokvm", "kvm-display", "remote-access-anydesk", "vpn-astrill", "remote-access-teamviewer", "remote-session-active", "pattern-remote-operation", "timezone-mismatch", "ai-broad-filesystem", "ai-vscode-autoapprove", "ai-codex-never-ask", "ai-config-unreadable", "ai-local-model-11434"]) {
    assert.ok(ids.includes(id), "missing " + id);
  }
});

test("hex normalization", () => {
  const h = C._internal.hex4;
  assert.equal(h("0x1d6b  (Linux Foundation)"), "1d6b");
  assert.equal(h("7531"), "1d6b");
  assert.equal(h("0x0104"), "0104");
});
