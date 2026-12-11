# Deploy with Jamf Pro

A recurring policy runs the scan as root, and an extension attribute reports each Mac's result so you can build smart groups.

## 1. Add the script

1. Download [`dist/ghostrisk-sweep-macos.sh`](../dist/ghostrisk-sweep-macos.sh).
2. In Jamf Pro, go to **Settings > Computer management > Scripts > New**, name it `GhostRisk Sweep`, and paste the file's contents.
3. Optional: under **Options**, label parameter 4 `Options` so you can pass flags such as `--allow teamviewer,zoom` or `--expected-tz America/`.

Jamf passes its own first three arguments; the script ignores them. Each parameter field can hold one option and its value.

## 2. Create the policy

1. **Computers > Policies > New**, name it `GhostRisk Sweep`.
2. **Trigger:** Recurring Check-in. **Execution frequency:** Once every day.
3. **Scripts:** add `GhostRisk Sweep`.
4. **Scope:** the Macs you want to check.

The policy log shows the full report. The exit code (0 nothing found, 1 worth a look, 2 investigate) is in the log too. Jamf may show a non-zero exit code as a failed policy run. That's expected here, and it makes devices with findings easy to spot.

## 3. Report status with an extension attribute

**Settings > Computer management > Extension attributes > New**, data type String, input type Script:

```bash
#!/bin/bash
f="/Library/Application Support/GhostRisk/last-report.json"
if [ -f "$f" ]; then
  s="$(/usr/bin/plutil -extract status raw -o - "$f" 2>/dev/null)"
  echo "<result>${s:-unknown}</result>"
else
  echo "<result>not scanned</result>"
fi
```

Build smart groups on `GhostRisk Sweep` is `investigate` or `look`.

## Approved tools and expected regions

Instead of policy parameters, you can push `/Library/Application Support/GhostRisk/sweep.json` (with a package or a script):

```json
{ "allow": ["teamviewer"], "expectedTimezones": ["America/"] }
```

## Privacy prompts

The script uses standard macOS tools (`ioreg`, `system_profiler`, `ps`, `lsof`, `launchctl`) and reads AI tool settings files in each user's home folder. It doesn't need Full Disk Access for those paths. If your configuration profiles restrict `osascript`, allow it for this policy.
