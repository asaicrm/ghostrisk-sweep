#!/bin/bash
# GhostRisk Sweep for macOS 0.1.0
# Read-only check for laptop-farm signs and risky AI agent setups.
# https://www.ghostrisk.com/sweep  |  Apache License 2.0  |  Copyright 2026 AHUJAS LLC
#
# Run as root (Jamf, Kandji, Intune) to cover every user on the Mac:
#   sudo ./ghostrisk-sweep-macos.sh [--allow teamviewer] [--json /path/report.json] [--help]
# As root, the last report is also saved to /Library/Application Support/GhostRisk/last-report.json.
# Exit codes: 0 nothing found, 1 worth a look, 2 investigate, 3 scan error.

set -u
# Jamf runs scripts as: script <mount point> <computer name> <user> [param 4] ... [param 11].
# Drop the first three and split each parameter, so "--allow teamviewer" works as one Jamf field.
if [ $# -ge 3 ] && [ "${1#-}" = "$1" ]; then
  shift 3
  # shellcheck disable=SC2046
  set -f; set -- $(printf '%s ' "$@"); set +f
fi
work="$(/usr/bin/mktemp -d /tmp/ghostrisk-sweep.XXXXXX)" || exit 3
trap '/bin/rm -rf "$work"' EXIT

/bin/cat > "$work/sweep.js" <<'__GHOSTRISK_JS_END__'
var GHOSTRISK_VERSION = "0.1.0";
var GHOSTRISK_SIGNATURES = {
  "version": "2026.12.2",
  "sources": [
    "FBI PSA I-101326-PSA (Oct 2026): TinyPilot, PiKVM, GL.iNet and other KVM-over-IP devices; Splashtop and RMM tools",
    "MITRE ATT&CK T1219.003 Remote Access Hardware; DET0159",
    "SANS ISC diary 32824 'Detecting IP KVMs' (Mar 2026)",
    "Grumpy Goose Labs KVM indicator notes (Nov 2025)"
  ],
  "kvm": {
    "usb": [
      {
        "id": "tinypilot",
        "name": "TinyPilot KVM",
        "match": {
          "manufacturer": "tinypilot"
        },
        "severity": "investigate"
      },
      {
        "id": "tinypilot-serial",
        "name": "TinyPilot KVM (default serial)",
        "match": {
          "serial": "6b65796d696d6570690"
        },
        "severity": "investigate"
      },
      {
        "id": "pikvm-serial",
        "name": "PiKVM (default serial)",
        "match": {
          "vid": "1d6b",
          "pid": "0104",
          "serial": "CAFEBABE"
        },
        "severity": "investigate"
      },
      {
        "id": "nanokvm",
        "name": "Sipeed NanoKVM",
        "match": {
          "vid": "3346",
          "pid": "1009"
        },
        "severity": "investigate"
      },
      {
        "id": "linux-gadget",
        "name": "Linux USB composite gadget (used by PiKVM, TinyPilot and other single-board KVMs)",
        "match": {
          "vid": "1d6b",
          "pid": "0104"
        },
        "severity": "look"
      }
    ],
    "nameKeywords": [
      "pikvm",
      "tinypilot",
      "nanokvm",
      "jetkvm",
      "gl.inet",
      "gl-inet",
      "glinet",
      "comet kvm",
      "blikvm",
      "kvm over ip",
      "ip-kvm",
      "ipkvm"
    ],
    "displayKeywords": [
      "pikvm",
      "tinypilot",
      "nanokvm",
      "jetkvm",
      "blikvm",
      "gl.inet",
      "gl-inet",
      "cafebabe"
    ]
  },
  "remoteAccess": [
    {
      "id": "anydesk",
      "name": "AnyDesk",
      "patterns": [
        "anydesk"
      ]
    },
    {
      "id": "teamviewer",
      "name": "TeamViewer",
      "patterns": [
        "teamviewer"
      ]
    },
    {
      "id": "rustdesk",
      "name": "RustDesk",
      "patterns": [
        "rustdesk"
      ]
    },
    {
      "id": "chrome-remote-desktop",
      "name": "Chrome Remote Desktop",
      "patterns": [
        "remoting_host",
        "chrome remote desktop",
        "chromeremotedesktop"
      ]
    },
    {
      "id": "splashtop",
      "name": "Splashtop",
      "patterns": [
        "splashtop",
        "srstreamer",
        "srservice"
      ]
    },
    {
      "id": "parsec",
      "name": "Parsec",
      "patterns": [
        "parsec",
        "parsecd.exe"
      ],
      "excludeNames": [
        "parsecd",
        "parsec-fbf"
      ]
    },
    {
      "id": "anyviewer",
      "name": "AnyViewer",
      "patterns": [
        "anyviewer"
      ]
    },
    {
      "id": "screenconnect",
      "name": "ConnectWise ScreenConnect",
      "patterns": [
        "screenconnect",
        "connectwisecontrol"
      ]
    },
    {
      "id": "logmein",
      "name": "LogMeIn / GoTo",
      "patterns": [
        "logmein",
        "gotoassist",
        "goto resolve",
        "gotoresolve"
      ]
    },
    {
      "id": "ultraviewer",
      "name": "UltraViewer",
      "patterns": [
        "ultraviewer"
      ]
    },
    {
      "id": "ammyy",
      "name": "Ammyy Admin",
      "patterns": [
        "ammyy"
      ]
    },
    {
      "id": "nomachine",
      "name": "NoMachine",
      "patterns": [
        "nomachine",
        "nxserver",
        "nxnode"
      ]
    },
    {
      "id": "vnc",
      "name": "VNC server",
      "patterns": [
        "realvnc",
        "vncserver",
        "tightvnc",
        "tvnserver",
        "ultravnc",
        "winvnc",
        "tigervnc",
        "x11vnc"
      ]
    },
    {
      "id": "meshcentral",
      "name": "MeshCentral agent",
      "patterns": [
        "meshagent",
        "meshcentral"
      ]
    },
    {
      "id": "zoho-assist",
      "name": "Zoho Assist",
      "patterns": [
        "zohoassist",
        "zoho assist",
        "zaservice"
      ]
    },
    {
      "id": "dwservice",
      "name": "DWService",
      "patterns": [
        "dwagent",
        "dwservice"
      ]
    },
    {
      "id": "remote-utilities",
      "name": "Remote Utilities",
      "patterns": [
        "rutserv",
        "remote utilities"
      ]
    },
    {
      "id": "supremo",
      "name": "Supremo",
      "patterns": [
        "supremo"
      ]
    },
    {
      "id": "hoptodesk",
      "name": "HopToDesk",
      "patterns": [
        "hoptodesk"
      ]
    },
    {
      "id": "getscreen",
      "name": "Getscreen.me",
      "patterns": [
        "getscreen"
      ]
    },
    {
      "id": "atera",
      "name": "Atera agent",
      "patterns": [
        "ateraagent",
        "atera"
      ]
    },
    {
      "id": "level",
      "name": "Level RMM",
      "patterns": [
        "level-remote",
        "levelrmm"
      ]
    },
    {
      "id": "action1",
      "name": "Action1",
      "patterns": [
        "action1"
      ]
    },
    {
      "id": "jump-desktop",
      "name": "Jump Desktop",
      "patterns": [
        "jump desktop",
        "jumpdesktop"
      ]
    }
  ],
  "consumerVpn": [
    {
      "id": "astrill",
      "name": "Astrill VPN",
      "patterns": [
        "astrill"
      ],
      "note": "Named in multiple North Korean IT worker investigations."
    },
    {
      "id": "nordvpn",
      "name": "NordVPN",
      "patterns": [
        "nordvpn"
      ]
    },
    {
      "id": "expressvpn",
      "name": "ExpressVPN",
      "patterns": [
        "expressvpn"
      ]
    },
    {
      "id": "surfshark",
      "name": "Surfshark",
      "patterns": [
        "surfshark"
      ]
    },
    {
      "id": "protonvpn",
      "name": "Proton VPN",
      "patterns": [
        "protonvpn",
        "proton vpn"
      ]
    },
    {
      "id": "pia",
      "name": "Private Internet Access",
      "patterns": [
        "private internet access",
        "pia-client",
        "pia-daemon"
      ]
    },
    {
      "id": "cyberghost",
      "name": "CyberGhost",
      "patterns": [
        "cyberghost"
      ]
    },
    {
      "id": "mullvad",
      "name": "Mullvad",
      "patterns": [
        "mullvad"
      ]
    },
    {
      "id": "windscribe",
      "name": "Windscribe",
      "patterns": [
        "windscribe"
      ]
    },
    {
      "id": "hotspot-shield",
      "name": "Hotspot Shield",
      "patterns": [
        "hotspot shield",
        "hotspotshield",
        "hsscp"
      ]
    },
    {
      "id": "tunnelbear",
      "name": "TunnelBear",
      "patterns": [
        "tunnelbear"
      ]
    },
    {
      "id": "ipvanish",
      "name": "IPVanish",
      "patterns": [
        "ipvanish"
      ]
    },
    {
      "id": "hideme",
      "name": "hide.me",
      "patterns": [
        "hide.me",
        "hideme"
      ]
    },
    {
      "id": "psiphon",
      "name": "Psiphon",
      "patterns": [
        "psiphon"
      ]
    },
    {
      "id": "lantern",
      "name": "Lantern",
      "patterns": [
        "lantern"
      ]
    },
    {
      "id": "hola",
      "name": "Hola VPN",
      "patterns": [
        "hola vpn",
        "holavpn"
      ]
    },
    {
      "id": "urban-vpn",
      "name": "Urban VPN",
      "patterns": [
        "urban vpn",
        "urbanvpn"
      ]
    }
  ],
  "mouseJigglers": [
    {
      "id": "move-mouse",
      "name": "Move Mouse",
      "patterns": [
        "move mouse",
        "movemouse"
      ]
    },
    {
      "id": "jiggler",
      "name": "Mouse Jiggler",
      "patterns": [
        "jiggler",
        "mousejiggle",
        "mouse jiggle"
      ]
    },
    {
      "id": "wiggle",
      "name": "Wiggle/automation clicker",
      "patterns": [
        "autoclicker",
        "auto clicker",
        "opautoclicker"
      ]
    }
  ],
  "ai": {
    "secretValuePatterns": [
      {
        "label": "Anthropic API key",
        "pattern": "^sk-ant-[A-Za-z0-9_-]{10,}"
      },
      {
        "label": "OpenAI-style API key",
        "pattern": "^sk-[A-Za-z0-9_-]{16,}"
      },
      {
        "label": "Stripe secret key",
        "pattern": "^(sk|rk)_(live|test)_[A-Za-z0-9]{10,}"
      },
      {
        "label": "GitHub token",
        "pattern": "^gh[pousr]_[A-Za-z0-9]{20,}"
      },
      {
        "label": "GitHub fine-grained token",
        "pattern": "^github_pat_[A-Za-z0-9_]{20,}"
      },
      {
        "label": "Slack token",
        "pattern": "^xox[abprs]-[A-Za-z0-9-]{10,}"
      },
      {
        "label": "AWS access key",
        "pattern": "^AKIA[0-9A-Z]{16}$"
      },
      {
        "label": "Google API key",
        "pattern": "^AIza[0-9A-Za-z_-]{30,}"
      },
      {
        "label": "GitLab token",
        "pattern": "^glpat-[A-Za-z0-9_-]{16,}"
      },
      {
        "label": "npm token",
        "pattern": "^npm_[A-Za-z0-9]{30,}"
      },
      {
        "label": "Database connection string with password",
        "pattern": "^(postgres|postgresql|mysql|mongodb(\\+srv)?|redis)://[^\\s:@/]+:[^\\s@]+@"
      }
    ],
    "placeholderPattern": "^(\\$\\{?[A-Za-z_][A-Za-z0-9_]*\\}?|<[^>]+>|your[_-].*|xxx+|changeme|\\*+|)$",
    "shellLikeServerPatterns": [
      "shell",
      "terminal",
      "exec",
      "desktop-commander",
      "desktop_commander",
      "computer-use",
      "computer_use",
      "run-command",
      "commandline",
      "cmd"
    ],
    "dataServerPatterns": [
      "postgres",
      "mysql",
      "mongodb",
      "redis",
      "snowflake",
      "bigquery",
      "supabase",
      "sqlite",
      "aws",
      "gcp",
      "azure",
      "kubernetes",
      "kubectl",
      "stripe",
      "salesforce"
    ],
    "packageRunners": [
      "npx",
      "bunx",
      "uvx",
      "pnpx",
      "pnpm",
      "yarn"
    ],
    "localModelPorts": [
      {
        "port": 11434,
        "name": "Ollama"
      },
      {
        "port": 1234,
        "name": "LM Studio"
      },
      {
        "port": 8080,
        "name": "llama.cpp server",
        "requireProcess": [
          "llama-server",
          "llama.cpp",
          "server"
        ]
      }
    ],
    "secretKeyTokens": [
      "key",
      "apikey",
      "token",
      "secret",
      "password",
      "passwd",
      "pwd",
      "pat",
      "auth",
      "credential",
      "credentials",
      "privatekey"
    ]
  }
};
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

// GhostRisk Sweep macOS entry point (JavaScript for Automation).
// Copyright 2026 AHUJAS LLC. Licensed under the Apache License, Version 2.0.
/* global ObjC, $, Application, GhostRiskEngine, GhostRiskMacCollector, GHOSTRISK_SIGNATURES, GHOSTRISK_VERSION */

ObjC.import("Foundation");

function run(argv) {
  var app = Application.currentApplication();
  app.includeStandardAdditions = true;
  var fm = $.NSFileManager.defaultManager;

  var P = {
    sh: function (cmd) {
      try {
        return app.doShellScript(cmd).replace(/\r/g, "\n");
      } catch (e) {
        return null;
      }
    },
    read: function (p) {
      var s = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null);
      return s.isNil() ? null : ObjC.unwrap(s);
    },
    list: function (d) {
      var a = fm.contentsOfDirectoryAtPathError(d, null);
      return a.isNil() ? [] : ObjC.deepUnwrap(a);
    },
    exists: function (p) {
      return fm.fileExistsAtPath(p);
    },
    write: function (p, text) {
      var dir = p.replace(/\/[^/]*$/, "");
      fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(dir, true, $(), null);
      return $(text).writeToFileAtomicallyEncodingError(p, true, $.NSUTF8StringEncoding, null);
    }
  };

  function done(code, text) {
    return "__GHOSTRISK_EXIT__=" + code + "\n" + text;
  }

  var opts = { allow: [], expectedTimezones: [], json: null, observations: null, dump: null, config: "/Library/Application Support/GhostRisk/sweep.json", quiet: false, save: true, summary: false };
  var list = function (v) {
    return String(v || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
  };
  for (var i = 0; i < argv.length; i++) {
    var a = argv[i];
    if (a === "") continue;
    if (a === "--json") opts.json = argv[++i];
    else if (a === "--observations") opts.observations = argv[++i];
    else if (a === "--dump-observations") opts.dump = argv[++i];
    else if (a === "--allow") opts.allow = opts.allow.concat(list(argv[++i]));
    else if (a === "--expected-tz") opts.expectedTimezones = opts.expectedTimezones.concat(list(argv[++i]));
    else if (a === "--config") opts.config = argv[++i];
    else if (a === "--quiet") opts.quiet = true;
    else if (a === "--summary") opts.summary = true;
    else if (a === "--no-save") opts.save = false;
    else if (a === "--version") return done(0, "GhostRisk Sweep " + GHOSTRISK_VERSION + " (signatures " + GHOSTRISK_SIGNATURES.version + ")");
    else if (a === "--help" || a === "-h") {
      return done(0, [
        "Usage: ghostrisk-sweep-macos.sh [options]",
        "  --json PATH              Also write the full report as JSON",
        "  --allow LIST             Approved tools, comma separated (for example: teamviewer,zoom)",
        "  --expected-tz LIST       Expected time zone prefixes (for example: America/,Europe/London)",
        "  --config PATH            Settings file (default /Library/Application Support/GhostRisk/sweep.json)",
        "  --quiet                  Print only the result line",
        "  --summary                Print one line (for MDM consoles)",
        "  --no-save                Don't save last-report.json (saved by default when run as root)",
        "  --observations PATH      Analyze a saved observations file instead of this Mac",
        "  --dump-observations PATH Save what was observed, for support or testing",
        "Exit codes: 0 nothing found, 1 worth a look, 2 investigate, 3 scan error"
      ].join("\n"));
    } else return done(3, "Unknown option: " + a + " (try --help)");
  }

  var cfgText = opts.config && P.exists(opts.config) ? P.read(opts.config) : null;
  if (cfgText) {
    try {
      var cfg = GhostRiskEngine.parseJsonc(cfgText);
      opts.allow = opts.allow.concat(cfg.allow || []);
      opts.expectedTimezones = opts.expectedTimezones.concat(cfg.expectedTimezones || []);
      if (!opts.json && cfg.jsonReport) opts.json = cfg.jsonReport;
    } catch (e) {
      return done(3, "Settings file " + opts.config + " is not valid JSON.");
    }
  }

  var obs;
  if (opts.observations) {
    var t = P.read(opts.observations);
    if (t == null) return done(3, "Can't read " + opts.observations);
    obs = JSON.parse(t);
  } else {
    obs = GhostRiskMacCollector.collect(P, GhostRiskEngine.parseJsonc);
  }
  if (opts.dump) P.write(opts.dump, JSON.stringify(obs, null, 2));

  var report = GhostRiskEngine.analyze(obs, GHOSTRISK_SIGNATURES, {
    version: GHOSTRISK_VERSION,
    allow: opts.allow,
    expectedTimezones: opts.expectedTimezones
  });
  var json = JSON.stringify(report, null, 2);
  if (opts.json) P.write(opts.json, json);
  if (opts.save && !opts.observations && P.sh("/usr/bin/id -u") === "0") P.write("/Library/Application Support/GhostRisk/last-report.json", json);
  var text = GhostRiskEngine.formatText(report);
  if (opts.quiet) text = text.split("\n").slice(3, 5).join("\n");
  if (opts.summary) text = GhostRiskEngine.formatSummary(report);
  return done(GhostRiskEngine.exitCode(report), text);
}

__GHOSTRISK_JS_END__

out="$(/usr/bin/osascript -l JavaScript "$work/sweep.js" "$@" 2>&1)"
status=$?
code="$(printf '%s\n' "$out" | /usr/bin/sed -n 's/^__GHOSTRISK_EXIT__=\([0-9]\)$/\1/p' | /usr/bin/head -n 1)"
if [ $status -ne 0 ] || [ -z "$code" ]; then
  printf 'GhostRisk Sweep could not complete the scan.\n%s\n' "$out" >&2
  exit 3
fi
printf '%s\n' "$out" | /usr/bin/sed '/^__GHOSTRISK_EXIT__=/d'
exit "$code"
