# Deploy with Microsoft Intune

Remediations run the scan on a schedule and show each device's one-line result in the Intune console. Remediations needs a license that includes it (Windows Enterprise E3 or E5, for example); check Microsoft's current requirements for your tenant.

## Remediations (recommended)

1. Download [`dist/ghostrisk-sweep-intune-detect.ps1`](../dist/ghostrisk-sweep-intune-detect.ps1). It's the Windows scanner with one-line output switched on, because Remediations can't pass parameters.
2. In the Intune admin center, go to **Devices > Scripts and remediations > Remediations** and choose **Create**.
3. Name it `GhostRisk Sweep`.
4. On **Settings**, upload the file as the **Detection script**. Leave the remediation script empty.
5. Set **Run this script using the logged-on credentials** to **No** (it runs as SYSTEM and covers every user profile), **Enforce script signature check** to **No**, and **Run script in 64-bit PowerShell** to **Yes**.
6. Assign it to a device group and set the schedule to **Daily**.

Each device reports **Without issues** when nothing was found and **With issues** otherwise. Add the **Pre-remediation detection output** column to see the one-line result, for example:

```
GhostRisk Sweep: investigate (4 investigate, 4 look). PiKVM (default serial) connected; Astrill VPN is running; ...
```

The full report is on the device at `C:\ProgramData\GhostRisk\last-report.json`.

## Approved tools and expected regions

Remediations can't pass options, so push a settings file to `C:\ProgramData\GhostRisk\sweep.json` (with a Win32 app or a one-time platform script):

```json
{ "allow": ["teamviewer"], "expectedTimezones": ["Pacific Standard Time", "Eastern Standard Time"] }
```

## Without Remediations

Under **Devices > Scripts and remediations > Platform scripts**, add `dist/ghostrisk-sweep-windows.ps1` and run it as SYSTEM in 64-bit PowerShell. Platform scripts run once per device, so they suit a one-time sweep; for a repeating scan, use Remediations, your RMM tool, or a scheduled task.
