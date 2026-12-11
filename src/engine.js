// GhostRisk Sweep analysis engine.
// Pure functions: observations in, findings out. No file, process or network access.
// Runs unchanged in macOS JavaScript for Automation (JXA) and in Node.js (tests).
// The Windows PowerShell scanner implements the same rules; keep them in sync.
//
// Copyright 2026 AHUJAS LLC. Licensed under the Apache License, Version 2.0.

var GhostRiskEngine = (function () {
  "use strict";

  var SEVERITY_RANK = { info: 0, look: 1, investigate: 2 };

  function lower(s) {
    return String(s == null ? "" : s).toLowerCase();
  }

  function isAlnum(ch) {
    return /[a-z0-9]/.test(ch);
  }

  // Match a pattern inside a name at word-ish boundaries, so "pat" does not match "path"
  // and "atera" does not match "literature". Patterns with spaces or dots match as substrings.
  function boundedMatch(haystack, pattern) {
    var h = lower(haystack);
    var p = lower(pattern);
    if (!p) return false;
    var from = 0;
    while (true) {
      var i = h.indexOf(p, from);
      if (i < 0) return false;
      var before = i === 0 ? "" : h.charAt(i - 1);
      var after = i + p.length >= h.length ? "" : h.charAt(i + p.length);
      if ((before === "" || !isAlnum(before)) && (after === "" || !isAlnum(after))) return true;
      from = i + 1;
    }
  }

  function anyMatch(names, patterns) {
    for (var i = 0; i < names.length; i++) {
      for (var j = 0; j < patterns.length; j++) {
        if (boundedMatch(names[i], patterns[j])) return names[i];
      }
    }
    return null;
  }

  function finding(module, id, severity, title, detail, evidence) {
    return { module: module, id: id, severity: severity, title: title, detail: detail, evidence: evidence || [] };
  }

  function isAllowed(options, tool) {
    var allow = (options && options.allow) || [];
    for (var i = 0; i < allow.length; i++) {
      var a = lower(allow[i]).trim();
      if (!a) continue;
      if (a === lower(tool.id) || a === lower(tool.name)) return true;
    }
    return false;
  }

  // ---------- Module A: remote control and laptop-farm signs ----------

  function usbFieldEquals(device, field, expected) {
    var v = lower(device[field]).replace(/^0x/, "");
    return v === lower(expected);
  }

  function checkKvm(obs, sig, out) {
    var usb = obs.usb || [];
    for (var i = 0; i < usb.length; i++) {
      var d = usb[i];
      var label = [d.name, d.manufacturer].filter(Boolean).join(" / ") || "USB device";
      var hit = null;
      for (var j = 0; j < sig.kvm.usb.length; j++) {
        var rule = sig.kvm.usb[j];
        var ok = true;
        for (var f in rule.match) {
          if (Object.prototype.hasOwnProperty.call(rule.match, f) && !usbFieldEquals(d, f, rule.match[f])) {
            ok = false;
            break;
          }
        }
        if (ok) {
          hit = rule;
          break;
        }
      }
      if (hit) {
        out.push(
          finding("remote-control", "kvm-usb-" + hit.id, hit.severity, hit.name + " connected",
            hit.severity === "investigate"
              ? "A KVM-over-IP device lets someone control this computer remotely at the hardware level, invisible to remote-access software. The FBI names these devices in North Korean IT worker laptop farms. Confirm with the employee whether it is approved."
              : "This USB device type is used by single-board KVM-over-IP devices, though other hardware uses it too. Check what is plugged in.",
            [label + (d.vid ? " (VID " + d.vid + (d.pid ? ", PID " + d.pid : "") + ")" : "")])
        );
        continue;
      }
      var kw = anyMatch([d.name || "", d.manufacturer || "", d.product || ""], sig.kvm.nameKeywords);
      if (kw) {
        out.push(finding("remote-control", "kvm-usb-name", "investigate", "USB device identifies as a KVM-over-IP device",
          "A device with a KVM-over-IP name is connected. These allow hardware-level remote control. Confirm whether it is approved.", [label]));
      }
    }
    var displays = obs.displays || [];
    for (var k = 0; k < displays.length; k++) {
      var disp = displays[k];
      var dk = anyMatch([disp.name || "", disp.manufacturer || "", disp.serial || ""], sig.kvm.displayKeywords);
      if (dk) {
        out.push(finding("remote-control", "kvm-display", "investigate", "Display output goes to a KVM-over-IP device",
          "The connected 'display' announces itself as a KVM-over-IP device, which captures the screen for remote viewing.",
          [[disp.name, disp.manufacturer].filter(Boolean).join(" / ")]));
      }
    }
  }

  // Look for a tool across running processes, installed apps and services.
  // Exact names to ignore for a tool, such as Apple's own parsecd and parsec-fbf system processes.
  function withoutExcluded(names, tool) {
    var ex = tool.excludeNames || [];
    if (!ex.length) return names;
    var lowered = ex.map(lower);
    return names.filter(function (n) {
      return lowered.indexOf(lower(n)) < 0;
    });
  }

  function locateTool(obs, tool) {
    var where = [];
    var proc = anyMatch(withoutExcluded(obs.processes || [], tool), tool.patterns);
    if (proc) where.push({ kind: "running", name: proc });
    var svc = null;
    var services = obs.services || [];
    for (var i = 0; i < services.length; i++) {
      var s = services[i];
      if (anyMatch([s.name || "", s.displayName || ""], tool.patterns)) {
        svc = s;
        break;
      }
    }
    if (svc) where.push({ kind: svc.running ? "running" : "installed", name: "service " + (svc.displayName || svc.name) });
    var app = anyMatch(withoutExcluded(obs.apps || [], tool), tool.patterns);
    if (app) where.push({ kind: "installed", name: app });
    return where;
  }

  function summarize(where) {
    var running = false;
    var ev = [];
    for (var i = 0; i < where.length; i++) {
      if (where[i].kind === "running") running = true;
      ev.push(where[i].kind + ": " + where[i].name);
    }
    return { running: running, evidence: ev };
  }

  function checkSoftware(obs, sig, options, out, state) {
    var lists = [
      { key: "remoteAccess", id: "remote-access", flag: "remote" },
      { key: "consumerVpn", id: "vpn", flag: "vpn" },
      { key: "mouseJigglers", id: "jiggler", flag: "jiggler" }
    ];
    for (var l = 0; l < lists.length; l++) {
      var list = sig[lists[l].key];
      for (var i = 0; i < list.length; i++) {
        var tool = list[i];
        var where = locateTool(obs, tool);
        if (!where.length) continue;
        var s = summarize(where);
        var allowed = isAllowed(options, tool);
        var sev;
        var title;
        var detail;
        if (lists[l].flag === "remote") {
          sev = allowed ? "info" : s.running ? "look" : "info";
          title = tool.name + (s.running ? " is running" : " is installed");
          detail = allowed
            ? "Listed as approved for this organization."
            : "Remote-access software lets someone control this computer from elsewhere. If your organization doesn't use " + tool.name + ", find out why it's here.";
        } else if (lists[l].flag === "vpn") {
          var astrill = tool.id === "astrill";
          sev = allowed ? "info" : s.running ? (astrill ? "investigate" : "look") : astrill ? "look" : "info";
          title = tool.name + (s.running ? " is running" : " is installed");
          detail = allowed
            ? "Listed as approved for this organization."
            : "A consumer VPN hides where this computer is connecting from." + (tool.note ? " " + tool.note : "");
        } else {
          sev = allowed ? "info" : s.running ? "look" : "info";
          title = tool.name + (s.running ? " is running" : " is installed");
          detail = "Mouse-movement tools keep a computer looking active while no one is using it.";
        }
        out.push(finding("remote-control", lists[l].id + "-" + tool.id, sev, title, detail, s.evidence));
        if (s.running && !allowed) state[lists[l].flag] = true;
      }
    }
  }

  function checkOsRemote(obs, out, state) {
    var r = obs.remote || {};
    var enabled = [];
    if (r.rdpEnabled) enabled.push("Remote Desktop (RDP)");
    if (r.screenSharingEnabled) enabled.push("Screen Sharing");
    if (r.remoteManagementEnabled) enabled.push("Apple Remote Management");
    if (r.sshServerEnabled) enabled.push("SSH server (Remote Login)");
    if (enabled.length) {
      out.push(finding("remote-control", "os-remote-enabled", "info", "Built-in remote access is turned on",
        "Common for IT-managed machines. Make sure it's expected for this device.", enabled));
    }
    var sessions = r.remoteSessions || [];
    if (sessions.length) {
      state.remoteSession = true;
      out.push(finding("remote-control", "remote-session-active", "look", "Someone is connected remotely right now",
        "An active remote session was found at scan time.", sessions));
    }
  }

  function checkTimezone(obs, options, out) {
    var expected = (options && options.expectedTimezones) || [];
    var tz = obs.host && obs.host.timezone;
    var alt = (obs.host && obs.host.timezoneAlt) || "";
    if (!expected.length || !tz) return;
    for (var i = 0; i < expected.length; i++) {
      var e = String(expected[i]).trim();
      if (e && (String(tz).indexOf(e) === 0 || (alt && String(alt).indexOf(e) === 0))) return;
    }
    out.push(finding("remote-control", "timezone-mismatch", "look", "Clock is set to an unexpected time zone",
      "This computer's time zone doesn't match the region you configured for this device. Travel is a common, harmless reason.",
      ["time zone: " + tz + (alt ? " (" + alt + ")" : ""), "expected: " + expected.join(", ")]));
  }

  function checkCorrelation(out, state) {
    var signals = [];
    if (state.remote) signals.push("remote-access software running");
    if (state.vpn) signals.push("consumer VPN running");
    if (state.jiggler) signals.push("mouse-movement tool running");
    if (state.remoteSession) signals.push("active remote session");
    if (signals.length >= 2) {
      out.push(finding("remote-control", "pattern-remote-operation", "investigate", "Several signs of remote operation together",
        "No single sign proves anything, but this combination is typical of a laptop being operated from somewhere else. Review with HR and security before drawing conclusions.",
        signals));
    }
  }

  // ---------- Module B: AI agents ----------

  function keyTokens(name) {
    return String(name)
      .replace(/([a-z])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(Boolean);
  }

  function secretLabel(value, keyName, sig) {
    var v = String(value == null ? "" : value).trim();
    if (!v) return null;
    var pats = sig.ai.secretValuePatterns;
    for (var i = 0; i < pats.length; i++) {
      if (new RegExp(pats[i].pattern).test(v)) return pats[i].label;
    }
    if (keyName != null && new RegExp(sig.ai.placeholderPattern, "i").test(v) === false && v.length >= 12) {
      var toks = keyTokens(keyName);
      for (var t = 0; t < toks.length; t++) {
        if (sig.ai.secretKeyTokens.indexOf(toks[t]) >= 0) return "credential in " + keyName;
      }
    }
    return null;
  }

  function baseCommand(cmd) {
    var c = String(cmd || "").split(/[\\/]/).pop().toLowerCase();
    return c.replace(/\.(cmd|exe|bat|ps1)$/, "");
  }

  function packageArg(server, sig) {
    var cmd = baseCommand(server.command);
    if (sig.ai.packageRunners.indexOf(cmd) < 0) return null;
    var args = server.args || [];
    var i = 0;
    if ((cmd === "pnpm" || cmd === "yarn") && args[0] !== "dlx") return null;
    if (cmd === "pnpm" || cmd === "yarn") i = 1;
    for (; i < args.length; i++) {
      var a = String(args[i]);
      if (a.charAt(0) === "-") {
        if (a === "--package" || a === "-p" || a === "--from") i++;
        continue;
      }
      return a;
    }
    return null;
  }

  function isPinned(pkg) {
    if (/^(https?:|git\+|file:|\.|\/)/.test(pkg)) return true; // path or URL: not a registry package
    if (pkg.indexOf("==") > 0) return true; // python pin
    var at = pkg.charAt(0) === "@" ? pkg.indexOf("@", 1) : pkg.indexOf("@");
    if (at <= 0) return false;
    var ver = pkg.slice(at + 1);
    return !!ver && ver !== "latest" && ver !== "next" && ver !== "*";
  }

  // Redact anything that looks like a credential before it is shown in evidence.
  function maskArg(arg, sig) {
    var a = String(arg);
    var eq = a.indexOf("=");
    if (eq > 0 && secretLabel(a.slice(eq + 1), a.slice(0, eq).replace(/^-+/, ""), sig)) return a.slice(0, eq + 1) + "[redacted]";
    if (secretLabel(a, null, sig)) return "[redacted]";
    return a.replace(/(\/\/[^\s:@/]+:)[^\s@]+@/g, "$1[redacted]@").replace(/([?&](api[_-]?key|token|key|secret)=)[^&]+/gi, "$1[redacted]");
  }

  function serverIdentity(name, server) {
    return [name, server.command || "", (server.args || []).join(" "), server.url || ""].join(" ");
  }

  function analyzeServer(tool, cfgPath, name, server, sig, out, ctx) {
    var where = tool + " (" + cfgPath + ")";
    var ident = serverIdentity(name, server);

    // Plain-text secrets in env, headers or args. Never echo the value.
    var secrets = [];
    var env = server.env || {};
    for (var k in env) {
      if (!Object.prototype.hasOwnProperty.call(env, k)) continue;
      var lab = secretLabel(env[k], k, sig);
      if (lab) secrets.push(k + ": " + lab);
    }
    var headers = server.headers || {};
    for (var h in headers) {
      if (!Object.prototype.hasOwnProperty.call(headers, h)) continue;
      var hv = String(headers[h]).replace(/^(bearer|token|basic)\s+/i, "");
      var hl = secretLabel(hv, h, sig);
      if (hl) secrets.push("header " + h + ": " + hl);
    }
    var args = server.args || [];
    for (var a = 0; a < args.length; a++) {
      var argVal = String(args[a]);
      var eq = argVal.indexOf("=");
      var al = eq > 0 ? secretLabel(argVal.slice(eq + 1), argVal.slice(0, eq).replace(/^-+/, ""), sig) : secretLabel(argVal, null, sig);
      if (al) secrets.push("argument " + (a + 1) + ": " + al);
    }
    if (server.url) {
      var ul = secretLabel(server.url, null, sig);
      if (ul) secrets.push("url: " + ul);
      if (/[?&](api[_-]?key|token|key|secret)=[^&]{8,}/i.test(server.url)) secrets.push("url: credential in query string");
    }
    if (secrets.length) {
      out.push(finding("ai-agents", "ai-secret-plaintext", "look", "API key or password stored in plain text for '" + name + "'",
        "Anyone or anything that can read this file, including other AI agents, can use these credentials. Move them to a secrets manager or an environment variable set outside the file, and rotate them.",
        [where].concat(secrets)));
    }

    // Unpinned packages fetched and run on every start.
    var pkg = packageArg(server, sig);
    if (pkg && !isPinned(pkg)) {
      out.push(finding("ai-agents", "ai-unpinned-package", "look", "'" + name + "' downloads and runs the latest version of " + pkg + " each time",
        "If that package is ever compromised, the new code runs automatically with this user's access. Pin a specific version.",
        [where, baseCommand(server.command) + " " + args.map(function (x) { return maskArg(x, sig); }).join(" ")]));
    }

    // Insecure transport.
    if (server.url && /^http:\/\//i.test(server.url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(server.url)) {
      out.push(finding("ai-agents", "ai-http-remote", "look", "'" + name + "' connects over unencrypted HTTP",
        "Traffic to this MCP server, including anything the agent sends, can be read on the network.", [where, maskArg(server.url, sig)]));
    }

    // Broad filesystem access.
    if (/filesystem/i.test(ident)) {
      for (var b = 0; b < args.length; b++) {
        var p = String(args[b]);
        if (p === "/" || p === "~" || /^[A-Za-z]:\\?$/.test(p) || /^\/(Users|home)\/[^/]+\/?$/.test(p) || /^[A-Za-z]:\\Users\\[^\\]+\\?$/.test(p)) {
          out.push(finding("ai-agents", "ai-broad-filesystem", "look", "'" + name + "' can read and change " + (p === "/" || /^[A-Za-z]:\\?$/.test(p) ? "the whole disk" : "the entire home folder"),
            "Limit filesystem MCP servers to the project folders they need.", [where, maskArg(p, sig)]));
          break;
        }
      }
    }

    // Command execution.
    if (anyMatch([name, server.command || "", args.join(" ")], sig.ai.shellLikeServerPatterns)) {
      ctx.shell.push(name);
      out.push(finding("ai-agents", "ai-shell-server", "look", "'" + name + "' lets the AI run commands on this computer",
        "An agent with a shell can do anything this user can. Combined with auto-approve settings, it acts without asking.", [where]));
    }

    // Data and cloud connections (inventory).
    var data = anyMatch([name, args.join(" "), server.command || "", server.url || ""], sig.ai.dataServerPatterns);
    if (data) ctx.data.push(name);
  }

  function collectServers(cfg) {
    var d = cfg.data;
    var list = [];
    function addMap(map, scope) {
      if (!map || typeof map !== "object") return;
      for (var n in map) {
        if (Object.prototype.hasOwnProperty.call(map, n) && map[n] && typeof map[n] === "object") {
          list.push({ name: n, server: map[n], scope: scope });
        }
      }
    }
    if (!d) return list;
    switch (cfg.tool) {
      case "claude-code":
        addMap(d.mcpServers, "user");
        if (d.projects && typeof d.projects === "object") {
          for (var proj in d.projects) {
            if (Object.prototype.hasOwnProperty.call(d.projects, proj) && d.projects[proj]) addMap(d.projects[proj].mcpServers, proj);
          }
        }
        break;
      case "vscode":
      case "vscode-settings":
        addMap(d.servers, "user");
        if (d.mcp && d.mcp.servers) addMap(d.mcp.servers, "settings");
        break;
      case "zed":
        addMap(d.context_servers, "user");
        break;
      default:
        addMap(d.mcpServers, "user");
        if (d.mcp_servers) addMap(d.mcp_servers, "user"); // codex (parsed TOML)
    }
    return list;
  }

  var TOOL_NAMES = {
    "claude-desktop": "Claude Desktop",
    "claude-code": "Claude Code",
    "claude-code-settings": "Claude Code settings",
    "claude-code-managed": "Claude Code managed policy",
    cursor: "Cursor",
    vscode: "VS Code",
    "vscode-settings": "VS Code settings",
    windsurf: "Windsurf",
    gemini: "Gemini CLI",
    codex: "OpenAI Codex CLI",
    cline: "Cline",
    zed: "Zed",
    lmstudio: "LM Studio"
  };

  function checkAgentSettings(cfg, out, ctx) {
    var d = cfg.data || {};
    var where = (TOOL_NAMES[cfg.tool] || cfg.tool) + " (" + cfg.path + ")";
    if (cfg.tool === "claude-code-settings") {
      var perms = d.permissions || {};
      if (perms.defaultMode === "bypassPermissions" || d.skipDangerousModePermissionPrompt === true) {
        ctx.autoApprove.push("Claude Code");
        out.push(finding("ai-agents", "ai-claude-bypass", "look", "Claude Code is set to skip all permission prompts",
          "In bypass mode the agent edits files and runs commands without asking. Use it only in isolated environments.", [where]));
      }
      var allow = perms.allow || [];
      for (var i = 0; i < allow.length; i++) {
        if (/^Bash(\((\*|:\*)\))?$/.test(String(allow[i]))) {
          ctx.autoApprove.push("Claude Code shell");
          out.push(finding("ai-agents", "ai-claude-bash-allow", "look", "Claude Code may run any shell command without asking",
            "The permission list pre-approves every Bash command.", [where, "permissions.allow: " + allow[i]]));
          break;
        }
      }
    }
    if (cfg.tool === "claude-code-managed") {
      out.push(finding("ai-agents", "ai-claude-managed", "info", "Claude Code organization policy is installed",
        "A managed settings file is present, so your organization's Claude Code rules apply on this device.", [cfg.path]));
    }
    if (cfg.tool === "codex") {
      if (d.approval_policy === "never") {
        ctx.autoApprove.push("Codex");
        out.push(finding("ai-agents", "ai-codex-never-ask", "look", "Codex CLI never asks before acting",
          "approval_policy is 'never', so commands run without confirmation.", [where]));
      }
      if (d.sandbox_mode === "danger-full-access") {
        out.push(finding("ai-agents", "ai-codex-full-access", "look", "Codex CLI sandbox is turned off",
          "sandbox_mode is 'danger-full-access', giving the agent unrestricted access to files and network.", [where]));
      }
    }
    if (cfg.tool === "vscode-settings" && (d["chat.tools.autoApprove"] === true || d["chat.tools.global.autoApprove"] === true)) {
      ctx.autoApprove.push("VS Code agent");
      out.push(finding("ai-agents", "ai-vscode-autoapprove", "look", "VS Code's AI agent auto-approves all tools",
        "Tool calls, including terminal commands, run without confirmation.", [where]));
    }
    if (cfg.tool === "cline") {
      var servers = (d && d.mcpServers) || {};
      for (var n in servers) {
        if (!Object.prototype.hasOwnProperty.call(servers, n)) continue;
        var s = servers[n] || {};
        var auto = (s.autoApprove || []).concat(s.alwaysAllow || []);
        if (auto.length) {
          ctx.autoApprove.push("Cline " + n);
          out.push(finding("ai-agents", "ai-cline-autoapprove", "look", "Cline auto-approves tools on '" + n + "'",
            "These tools run without asking: " + auto.slice(0, 8).join(", ") + (auto.length > 8 ? "…" : ""), [where]));
        }
      }
    }
  }

  function checkLocalModels(obs, sig, out) {
    var listening = (obs.network && obs.network.listening) || [];
    var procs = obs.processes || [];
    for (var i = 0; i < sig.ai.localModelPorts.length; i++) {
      var lm = sig.ai.localModelPorts[i];
      for (var j = 0; j < listening.length; j++) {
        var l = listening[j];
        if (Number(l.port) !== lm.port) continue;
        if (lm.requireProcess && !anyMatch([l.process || ""].concat(procs), lm.requireProcess)) continue;
        var addr = String(l.address || "");
        var open = !/^(127\.|::1$|\[::1\]|localhost)/.test(addr);
        out.push(finding("ai-agents", "ai-local-model-" + lm.port, open ? "look" : "info",
          lm.name + (open ? " is reachable from the network" : " is running locally"),
          open
            ? "The local model server listens on " + addr + ", so other devices on the network can use it without a password."
            : "A local AI model server is running, bound to this computer only.",
          [addr + ":" + l.port + (l.process ? " (" + l.process + ")" : "")]));
        break;
      }
    }
  }

  function checkAi(obs, sig, out) {
    var configs = obs.aiConfigs || [];
    var inventory = {};
    var ctx = { shell: [], data: [], autoApprove: [] };
    for (var i = 0; i < configs.length; i++) {
      var cfg = configs[i];
      var toolName = TOOL_NAMES[cfg.tool] || cfg.tool;
      if (!cfg.data && cfg.toml != null) {
        try {
          cfg.data = parseCodexToml(cfg.toml);
        } catch (e) {
          cfg.error = "Settings file couldn't be parsed.";
        }
      }
      if (cfg.error) {
        out.push(finding("ai-agents", "ai-config-unreadable", "info", toolName + " settings couldn't be read", cfg.error, [cfg.path]));
        continue;
      }
      checkAgentSettings(cfg, out, ctx);
      var servers = collectServers(cfg);
      if (cfg.tool === "claude-code-settings" || cfg.tool === "claude-code-managed") continue;
      for (var s = 0; s < servers.length; s++) {
        var sv = servers[s];
        var key = toolName + (cfg.user ? " (" + cfg.user + ")" : "");
        (inventory[key] = inventory[key] || []).push(sv.name + (sv.scope !== "user" ? " [" + sv.scope + "]" : ""));
        analyzeServer(toolName, cfg.path, sv.name, sv.server, sig, out, ctx);
      }
    }
    var keys = Object.keys(inventory);
    if (keys.length) {
      var ev = [];
      var total = 0;
      for (var k = 0; k < keys.length; k++) {
        total += inventory[keys[k]].length;
        ev.push(keys[k] + ": " + inventory[keys[k]].join(", "));
      }
      out.unshift(finding("ai-agents", "ai-inventory", "info", total + " MCP server" + (total === 1 ? "" : "s") + " configured in AI tools",
        "MCP servers give AI agents tools: files, browsers, databases, other apps.", ev));
    }
    if (ctx.data.length) {
      out.push(finding("ai-agents", "ai-data-access", "info", "AI agents can reach databases or cloud services",
        "Review what each of these can read and change.", ctx.data));
    }
    if (ctx.autoApprove.length && (ctx.shell.length || ctx.data.length)) {
      out.push(finding("ai-agents", "pattern-unsupervised-agent", "look", "An AI agent can act on systems without asking first",
        "Auto-approve is on and the agent has command or data access. This is the setup where a single bad instruction, or text hidden in a web page or document, does real damage.",
        ["auto-approve: " + ctx.autoApprove.join(", ")].concat(ctx.shell.length ? ["command access: " + ctx.shell.join(", ")] : [], ctx.data.length ? ["data access: " + ctx.data.join(", ")] : [])));
    }
    checkLocalModels(obs, sig, out);
  }

  // ---------- Report ----------

  function analyze(obs, sig, options) {
    options = options || {};
    var findings = [];
    var state = {};
    var modules = options.modules || ["remote-control", "ai-agents"];
    if (modules.indexOf("remote-control") >= 0) {
      checkKvm(obs, sig, findings);
      checkSoftware(obs, sig, options, findings, state);
      checkOsRemote(obs, findings, state);
      checkTimezone(obs, options, findings);
      checkCorrelation(findings, state);
    }
    var aiFindings = [];
    if (modules.indexOf("ai-agents") >= 0) checkAi(obs, sig, aiFindings);
    findings = findings.concat(aiFindings);

    var status = "clean";
    var counts = { investigate: 0, look: 0, info: 0 };
    for (var i = 0; i < findings.length; i++) {
      counts[findings[i].severity]++;
    }
    if (counts.investigate) status = "investigate";
    else if (counts.look) status = "look";
    findings.sort(function (a, b) {
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    });
    return {
      tool: "ghostrisk-sweep",
      version: options.version || "dev",
      signaturesVersion: sig.version,
      scannedAt: options.scannedAt || new Date().toISOString(),
      host: obs.host || {},
      status: status,
      counts: counts,
      findings: findings,
      privacy: "Read-only scan of device configuration. No file contents, keystrokes, screens or browsing are collected, and nothing is sent anywhere."
    };
  }

  var LABEL = { investigate: "INVESTIGATE", look: "LOOK", info: "INFO" };
  var STATUS_TEXT = {
    clean: "No signs found.",
    look: "Worth a look. Some settings or software deserve a quick review.",
    investigate: "Investigate. Signs that deserve a careful review with HR and security."
  };
  var MODULE_TEXT = { "remote-control": "Remote control and laptop-farm signs", "ai-agents": "AI agents" };

  function formatText(report) {
    var lines = [];
    var h = report.host || {};
    lines.push("GhostRisk Sweep " + report.version + " (signatures " + report.signaturesVersion + ")");
    lines.push((h.hostname || "this computer") + (h.os ? " | " + h.os + (h.osVersion ? " " + h.osVersion : "") : "") + " | " + report.scannedAt);
    lines.push("");
    lines.push("Result: " + STATUS_TEXT[report.status]);
    lines.push("        " + report.counts.investigate + " investigate, " + report.counts.look + " look, " + report.counts.info + " info");
    var mods = ["remote-control", "ai-agents"];
    for (var m = 0; m < mods.length; m++) {
      var items = report.findings.filter(function (f) {
        return f.module === mods[m];
      });
      lines.push("");
      lines.push("== " + MODULE_TEXT[mods[m]] + " ==");
      if (!items.length) {
        lines.push("  Nothing found.");
        continue;
      }
      for (var i = 0; i < items.length; i++) {
        var f = items[i];
        lines.push("  [" + LABEL[f.severity] + "] " + f.title);
        lines.push("      " + f.detail);
        for (var e = 0; e < f.evidence.length; e++) lines.push("      - " + f.evidence[e]);
      }
    }
    lines.push("");
    lines.push(report.privacy);
    lines.push("Findings are signals to review, not proof of wrongdoing. https://www.ghostrisk.com/sweep");
    return lines.join("\n");
  }

  // One line for MDM consoles (Intune Remediations, Jamf extension attributes).
  function formatSummary(report) {
    var c = report.counts;
    var line = "GhostRisk Sweep: " + report.status + " (" + c.investigate + " investigate, " + c.look + " look)";
    var top = report.findings.filter(function (f) {
      return f.severity !== "info";
    }).slice(0, 3).map(function (f) {
      return f.title;
    });
    if (top.length) line += ". " + top.join("; ");
    return line;
  }

  function exitCode(report) {
    return report.status === "investigate" ? 2 : report.status === "look" ? 1 : 0;
  }

  // Minimal TOML reader for Codex config: top-level keys and [mcp_servers.NAME] / [mcp_servers.NAME.env] tables.
  function parseCodexToml(text) {
    var root = {};
    var cur = root;
    var lines = String(text).split(/\r?\n/);
    function val(raw) {
      raw = raw.trim();
      if (/^".*"$/.test(raw) || /^'.*'$/.test(raw)) return raw.slice(1, -1);
      if (raw === "true") return true;
      if (raw === "false") return false;
      if (/^-?\d+(\.\d+)?$/.test(raw)) return Number(raw);
      if (raw.charAt(0) === "[") {
        var items = [];
        var re = /"((?:[^"\\]|\\.)*)"|'([^']*)'/g;
        var mm;
        while ((mm = re.exec(raw))) items.push(mm[1] != null ? mm[1] : mm[2]);
        return items;
      }
      if (raw.charAt(0) === "{") {
        var obj = {};
        var re2 = /([A-Za-z0-9_-]+|"[^"]+")\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*'|[^,}]+)/g;
        var m2;
        while ((m2 = re2.exec(raw))) obj[m2[1].replace(/^"|"$/g, "")] = val(m2[2]);
        return obj;
      }
      return raw;
    }
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].replace(/\s+#.*$/, "").trim();
      if (!line || line.charAt(0) === "#") continue;
      var sec = /^\[([^\]]+)\]$/.exec(line);
      if (sec) {
        var parts = sec[1].split(".").map(function (p) {
          return p.trim().replace(/^"|"$/g, "");
        });
        cur = root;
        for (var p = 0; p < parts.length; p++) {
          cur[parts[p]] = cur[parts[p]] || {};
          cur = cur[parts[p]];
        }
        continue;
      }
      var kv = /^([A-Za-z0-9_."-]+)\s*=\s*(.+)$/.exec(line);
      if (kv) cur[kv[1].replace(/^"|"$/g, "")] = val(kv[2]);
    }
    return root;
  }

  // JSON with comments and trailing commas (VS Code, Zed, Cursor settings).
  function parseJsonc(text) {
    var src = String(text).replace(/^\uFEFF/, "");
    var out = "";
    var i = 0;
    var n = src.length;
    while (i < n) {
      var c = src.charAt(i);
      if (c === '"') {
        var j = i + 1;
        while (j < n && src.charAt(j) !== '"') j += src.charAt(j) === "\\" ? 2 : 1;
        out += src.slice(i, j + 1);
        i = j + 1;
      } else if (c === "/" && src.charAt(i + 1) === "/") {
        while (i < n && src.charAt(i) !== "\n") i++;
      } else if (c === "/" && src.charAt(i + 1) === "*") {
        var end = src.indexOf("*/", i + 2);
        i = end < 0 ? n : end + 2;
      } else {
        out += c;
        i++;
      }
    }
    out = out.replace(/,(\s*[}\]])/g, "$1");
    return JSON.parse(out);
  }

  return {
    analyze: analyze,
    parseJsonc: parseJsonc,
    formatText: formatText,
    formatSummary: formatSummary,
    exitCode: exitCode,
    parseCodexToml: parseCodexToml,
    _internal: { boundedMatch: boundedMatch, secretLabel: secretLabel, isPinned: isPinned, packageArg: packageArg, keyTokens: keyTokens }
  };
})();

if (typeof module !== "undefined" && module.exports) module.exports = GhostRiskEngine;
