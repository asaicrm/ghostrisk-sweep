# GhostRisk Sweep

A free, read-only check you run on company laptops to find two kinds of risk:

1. **Remote-control and laptop-farm signs.** KVM-over-IP hardware (PiKVM, TinyPilot, NanoKVM and similar), remote-access software, consumer VPNs, mouse jigglers and live remote sessions. These are the patterns the FBI describes in North Korean IT worker schemes, where a company laptop is shipped to a "laptop farm" and operated from abroad.
2. **Risky AI agent setups.** MCP servers configured in Claude, Cursor, VS Code, Cline, Windsurf, Gemini CLI, Codex and Zed. Sweep flags API keys stored in plain text, agents that run commands without asking, unpinned packages that download new code on every start, filesystem access to the whole disk, and local model servers open to the network.

One script per platform: PowerShell for Windows, a shell script for macOS. No agent to install, no account, no network calls.

```
GhostRisk Sweep 0.1.0 (signatures 2026.12.1)
CORP-LT-0412 | Windows 11 23H2 | 2026-12-10T17:02:11.000Z

Result: Investigate. Signs that deserve a careful review with HR and security.
        4 investigate, 4 look, 2 info

== Remote control and laptop-farm signs ==
  [INVESTIGATE] PiKVM (default serial) connected
      A KVM-over-IP device lets someone control this computer remotely at the hardware level ...
      - Composite KVM Input / PiKVM (VID 1d6b, PID 0104)
  [INVESTIGATE] Several signs of remote operation together
      - remote-access software running
      - consumer VPN running
  ...
```

## What it never does

- It doesn't read documents, email, browsing history, keystrokes or the screen.
- It doesn't send anything anywhere. There is no network code in either script.
- It doesn't change anything on the device. The only file it writes is its own report.
- It doesn't print secrets. When it finds an API key in a config file, it names the kind of key and where it is, never the value.
- It doesn't look at language, keyboard layout, names or national origin. Time zone is checked only if you set the regions you expect.

Read the scripts before you deploy them. That is the point of publishing them.

## Run it

**Windows** (PowerShell 5.1 or 7, as an administrator to cover every user profile):

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\ghostrisk-sweep-windows.ps1
```

**macOS** (12 or later, with sudo to cover every user):

```bash
sudo ./ghostrisk-sweep-macos.sh
```

Download from [`dist/`](dist): `ghostrisk-sweep-windows.ps1`, `ghostrisk-sweep-macos.sh`, and `ghostrisk-sweep-intune-detect.ps1` for Intune Remediations. Check them against [`dist/SHA256SUMS`](dist/SHA256SUMS).

### Options

| Windows | macOS | What it does |
|---|---|---|
| `-Json PATH` | `--json PATH` | Also write the full report as JSON |
| `-Allow anydesk,zoom` | `--allow anydesk,zoom` | Tools your organization approves; they're reported as info |
| `-ExpectedTimezone "America/"` | `--expected-tz America/` | Flag clocks set outside these regions |
| `-Summary` | `--summary` | Print one line, for MDM consoles |
| `-Quiet` | `--quiet` | Print only the result |
| `-NoSave` | `--no-save` | Don't save `last-report.json` |
| `-Config PATH` | `--config PATH` | Settings file (see below) |
| `-ObservationsFile PATH` | `--observations PATH` | Analyze a saved observations file instead of this device |
| `-DumpObservations PATH` | `--dump-observations PATH` | Save what was observed, for support |

Run as an administrator or root, Sweep saves its last report to `C:\ProgramData\GhostRisk\last-report.json` or `/Library/Application Support/GhostRisk/last-report.json`, so your MDM can report the status.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing found |
| 1 | Worth a look |
| 2 | Investigate |
| 3 | The scan couldn't run |

### Settings file

Push one settings file with your MDM instead of passing options. Windows: `C:\ProgramData\GhostRisk\sweep.json`. macOS: `/Library/Application Support/GhostRisk/sweep.json`.

```json
{
  "allow": ["teamviewer", "zoom"],
  "expectedTimezones": ["America/", "Pacific Standard Time", "Eastern Standard Time"]
}
```

Use IANA names (`America/Chicago`) on macOS. Windows reports both its own name (`Central Standard Time`) and the IANA name where PowerShell 7 can convert it, and either will match.

## Deploy

- [Microsoft Intune](docs/intune.md): Remediations, daily, with results in the Intune console.
- [Jamf Pro](docs/jamf.md): a recurring policy plus an extension attribute for smart groups.
- Anything else that can run a script as SYSTEM or root (Kandji, Mosyle, NinjaOne, a scheduled task) works the same way: run it, read the exit code.

## Reading the results

[docs/findings.md](docs/findings.md) explains each finding and what to do about it.

A finding is a signal, not proof. A developer may use AnyDesk to help a relative, and people travel. Talk to the employee, involve HR, and follow the employee-monitoring rules where you operate before acting on anything Sweep reports.

## How it's built

- `signatures/signatures.json` is the list of devices, tools and patterns. Most updates are a pull request to this file.
- `src/engine.js` turns observations into findings. The macOS script runs it directly. `src/windows/sweep.ps1` is a PowerShell port of the same rules.
- `src/macos/collect.js` and the collector in `sweep.ps1` gather the observations.
- `npm run build` creates the single-file scripts in `dist/`. `npm test` runs the tests.
- CI runs both scripts on real Windows (PowerShell 5.1 and 7) and macOS machines and checks that every platform reports exactly the same findings for the same sample laptops.

## Fleet

Sweep checks one device at a time and keeps results on that device. GhostRisk Fleet, coming later, collects results across devices, tracks changes and sends alerts. Join the waitlist at [ghostrisk.com/sweep](https://www.ghostrisk.com/sweep).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). "GhostRisk" is a trademark of AHUJAS LLC; the license doesn't grant rights to the name.
