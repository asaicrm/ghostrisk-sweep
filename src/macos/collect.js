// GhostRisk Sweep macOS collector.
// Gathers device observations through a small platform layer (shell, read, list, exists),
// so the same code runs under JXA on a Mac and under Node.js with recorded outputs in tests.
// Read-only: it lists devices, processes, apps and settings files. It never reads documents,
// keystrokes, screens or browsing history, and it never sends anything over the network.
//
// Copyright 2026 AHUJAS LLC. Licensed under the Apache License, Version 2.0.

var GhostRiskMacCollector = (function () {
  "use strict";

  function lines(s) {
    return s ? String(s).split(/\r?\n/) : [];
  }

  function base(p) {
    return String(p).replace(/\/+$/, "").split("/").pop();
  }

  function hex4(v) {
    if (v == null || v === "") return "";
    var s = String(v).trim();
    var m = /^0x([0-9a-f]+)/i.exec(s);
    if (m) return ("0000" + m[1].toLowerCase()).slice(-4);
    if (/^\d+$/.test(s)) return ("0000" + Number(s).toString(16)).slice(-4);
    return s.toLowerCase();
  }

  function parseJson(text) {
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch (e) {
      return null;
    }
  }

  function pick(obj, names) {
    for (var i = 0; i < names.length; i++) {
      if (obj[names[i]] != null && obj[names[i]] !== "") return String(obj[names[i]]);
    }
    return "";
  }

  // system_profiler USB output. Handles SPUSBDataType (macOS 14 and earlier) and SPUSBHostDataType (macOS 15+).
  function usbFromProfiler(json) {
    var out = [];
    function walk(node) {
      if (!node || typeof node !== "object") return;
      if (Object.prototype.toString.call(node) === "[object Array]") {
        for (var i = 0; i < node.length; i++) walk(node[i]);
        return;
      }
      var vid = hex4(pick(node, ["vendor_id", "USBDeviceKeyVendorID"]));
      if (vid) {
        out.push({
          name: pick(node, ["_name", "USBDeviceKeyProductName"]),
          manufacturer: pick(node, ["manufacturer", "USBDeviceKeyVendorName"]),
          vid: vid,
          pid: hex4(pick(node, ["product_id", "USBDeviceKeyProductID"])),
          serial: pick(node, ["serial_num", "USBDeviceKeySerialNumber"])
        });
      }
      for (var k in node) {
        if (Object.prototype.hasOwnProperty.call(node, k) && typeof node[k] === "object") walk(node[k]);
      }
    }
    walk(json);
    return out;
  }

  // ioreg -p IOUSB -l -w0: one block per device, properties as "key" = value.
  function usbFromIoreg(text) {
    var out = [];
    var cur = null;
    var ls = lines(text);
    for (var i = 0; i < ls.length; i++) {
      var l = ls[i];
      var head = /\+-o (.+?)@[0-9a-f]+\s+<class /i.exec(l);
      if (head) {
        if (cur && cur.vid) out.push(cur);
        cur = { name: head[1], manufacturer: "", vid: "", pid: "", serial: "" };
        continue;
      }
      if (!cur) continue;
      var kv = /"([^"]+)" = (.+)$/.exec(l);
      if (!kv) continue;
      var key = kv[1];
      var val = kv[2].trim().replace(/^"|"$/g, "");
      if (key === "idVendor") cur.vid = hex4(val);
      else if (key === "idProduct") cur.pid = hex4(val);
      else if (key === "USB Serial Number" || key === "kUSBSerialNumberString") cur.serial = val;
      else if (key === "USB Vendor Name" || key === "kUSBVendorString") cur.manufacturer = val;
      else if (key === "USB Product Name" || key === "kUSBProductString") cur.name = val;
    }
    if (cur && cur.vid) out.push(cur);
    return out;
  }

  function dedupeUsb(list) {
    var seen = {};
    var out = [];
    for (var i = 0; i < list.length; i++) {
      var d = list[i];
      var k = [d.vid, d.pid, d.serial, d.name].join("|").toLowerCase();
      if (seen[k]) continue;
      seen[k] = true;
      out.push(d);
    }
    return out;
  }

  function displaysFromProfiler(json) {
    var out = [];
    var gpus = (json && json.SPDisplaysDataType) || [];
    for (var i = 0; i < gpus.length; i++) {
      var ds = gpus[i].spdisplays_ndrvs || [];
      for (var j = 0; j < ds.length; j++) {
        out.push({
          name: ds[j]._name || "",
          manufacturer: ds[j]["_spdisplays_display-vendor-id"] || "",
          serial: ds[j]["_spdisplays_display-serial-number"] || ""
        });
      }
    }
    return out;
  }

  function processesFromPs(text) {
    var seen = {};
    var out = [];
    var ls = lines(text);
    for (var i = 0; i < ls.length; i++) {
      var p = ls[i].trim();
      if (!p) continue;
      var names = [base(p)];
      var app = /\/([^/]+)\.app\//.exec(p);
      if (app) names.push(app[1]);
      for (var j = 0; j < names.length; j++) {
        if (names[j] && !seen[names[j]]) {
          seen[names[j]] = true;
          out.push(names[j]);
        }
      }
    }
    return out;
  }

  function listeningFromLsof(text) {
    var out = [];
    var seen = {};
    var ls = lines(text);
    for (var i = 0; i < ls.length; i++) {
      var m = /^(\S+)\s+\d+\s+.*\s(\S+):(\d+)\s+\(LISTEN\)\s*$/.exec(ls[i]);
      if (!m) continue;
      var addr = m[2] === "*" ? "0.0.0.0" : m[2].replace(/^\[|\]$/g, "");
      var key = m[1] + addr + m[3];
      if (seen[key]) continue;
      seen[key] = true;
      out.push({ process: m[1].replace(/\\x20/g, " "), address: addr, port: Number(m[3]) });
    }
    return out;
  }

  function remoteSessionsFromWho(text) {
    var out = [];
    var ls = lines(text);
    for (var i = 0; i < ls.length; i++) {
      var m = /^(\S+)\s+(\S+)\s+.*\(([^)]+)\)\s*$/.exec(ls[i]);
      if (m && m[3] && !/^:\d/.test(m[3])) out.push(m[1] + " on " + m[2] + " from " + m[3]);
    }
    return out;
  }

  var AI_PATHS = [
    { tool: "claude-desktop", rel: "Library/Application Support/Claude/claude_desktop_config.json" },
    { tool: "claude-code", rel: ".claude.json" },
    { tool: "claude-code-settings", rel: ".claude/settings.json" },
    { tool: "cursor", rel: ".cursor/mcp.json" },
    { tool: "vscode", rel: "Library/Application Support/Code/User/mcp.json" },
    { tool: "vscode-settings", rel: "Library/Application Support/Code/User/settings.json" },
    { tool: "cline", rel: "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json" },
    { tool: "windsurf", rel: ".codeium/windsurf/mcp_config.json" },
    { tool: "gemini", rel: ".gemini/settings.json" },
    { tool: "codex", rel: ".codex/config.toml", toml: true },
    { tool: "zed", rel: ".config/zed/settings.json" },
    { tool: "lmstudio", rel: ".lmstudio/mcp.json" }
  ];

  function homes(P) {
    var names = P.list("/Users");
    var out = [];
    for (var i = 0; i < names.length; i++) {
      var n = names[i];
      if (n.charAt(0) === "." || n === "Shared" || n === "Guest") continue;
      out.push({ user: n, home: "/Users/" + n });
    }
    return out;
  }

  function aiConfigs(P, parseJsonc) {
    var out = [];
    var hs = homes(P);
    for (var h = 0; h < hs.length; h++) {
      for (var i = 0; i < AI_PATHS.length; i++) {
        var spec = AI_PATHS[i];
        var path = hs[h].home + "/" + spec.rel;
        if (!P.exists(path)) continue;
        var text = P.read(path);
        var cfg = { tool: spec.tool, path: path, user: hs[h].user };
        if (text == null) cfg.error = "File exists but couldn't be read (run the scan as root to cover every user).";
        else if (spec.toml) cfg.toml = text;
        else {
          try {
            cfg.data = parseJsonc(text);
          } catch (e) {
            cfg.error = "File is not valid JSON.";
          }
        }
        out.push(cfg);
      }
    }
    var managed = "/Library/Application Support/ClaudeCode/managed-settings.json";
    if (P.exists(managed)) out.push({ tool: "claude-code-managed", path: managed, data: {} });
    return out;
  }

  function appNames(P) {
    var dirs = ["/Applications", "/Applications/Utilities"];
    var hs = homes(P);
    for (var h = 0; h < hs.length; h++) dirs.push(hs[h].home + "/Applications");
    var out = [];
    for (var i = 0; i < dirs.length; i++) {
      var items = P.list(dirs[i]);
      for (var j = 0; j < items.length; j++) {
        if (/\.app$/i.test(items[j])) out.push(items[j].replace(/\.app$/i, ""));
      }
    }
    return out;
  }

  function launchItems(P) {
    var dirs = ["/Library/LaunchDaemons", "/Library/LaunchAgents"];
    var hs = homes(P);
    for (var h = 0; h < hs.length; h++) dirs.push(hs[h].home + "/Library/LaunchAgents");
    var out = [];
    for (var i = 0; i < dirs.length; i++) {
      var items = P.list(dirs[i]);
      for (var j = 0; j < items.length; j++) {
        if (/\.plist$/i.test(items[j])) out.push({ name: items[j].replace(/\.plist$/i, ""), displayName: "", running: false });
      }
    }
    return out;
  }

  function collect(P, parseJsonc) {
    var procs = processesFromPs(P.sh("/bin/ps -axo comm= 2>/dev/null"));
    var tzLink = P.sh("/usr/bin/readlink /etc/localtime 2>/dev/null") || "";
    var usb = usbFromIoreg(P.sh("/usr/sbin/ioreg -p IOUSB -l -w0 2>/dev/null"));
    usb = usb.concat(usbFromProfiler(parseJson(P.sh("/usr/sbin/system_profiler SPUSBDataType SPUSBHostDataType -json 2>/dev/null"))));
    var running = {};
    for (var i = 0; i < procs.length; i++) running[procs[i]] = true;
    var sessions = remoteSessionsFromWho(P.sh("/usr/bin/who 2>/dev/null"));
    if (running.screensharingd) sessions.push("Screen Sharing connection in progress");
    return {
      host: {
        hostname: (P.sh("/usr/sbin/scutil --get ComputerName 2>/dev/null") || P.sh("/bin/hostname") || "").trim(),
        os: "macOS",
        osVersion: (P.sh("/usr/bin/sw_vers -productVersion 2>/dev/null") || "").trim(),
        timezone: tzLink.indexOf("zoneinfo/") >= 0 ? tzLink.split("zoneinfo/").pop().trim() : ""
      },
      usb: dedupeUsb(usb),
      displays: displaysFromProfiler(parseJson(P.sh("/usr/sbin/system_profiler SPDisplaysDataType -json 2>/dev/null"))),
      processes: procs,
      apps: appNames(P),
      services: launchItems(P),
      remote: {
        screenSharingEnabled: P.sh("/bin/launchctl print system/com.apple.screensharing >/dev/null 2>&1 && echo yes") === "yes",
        remoteManagementEnabled: P.exists("/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"),
        sshServerEnabled: P.sh("/bin/launchctl print system/com.openssh.sshd >/dev/null 2>&1 && echo yes") === "yes",
        remoteSessions: sessions
      },
      network: { listening: listeningFromLsof(P.sh("/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null")) },
      aiConfigs: aiConfigs(P, parseJsonc)
    };
  }

  return {
    collect: collect,
    _internal: { usbFromProfiler: usbFromProfiler, usbFromIoreg: usbFromIoreg, displaysFromProfiler: displaysFromProfiler, processesFromPs: processesFromPs, listeningFromLsof: listeningFromLsof, remoteSessionsFromWho: remoteSessionsFromWho, hex4: hex4 }
  };
})();

if (typeof module !== "undefined" && module.exports) module.exports = GhostRiskMacCollector;
