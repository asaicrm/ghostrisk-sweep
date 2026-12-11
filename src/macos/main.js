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
