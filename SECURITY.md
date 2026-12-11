# Security

## Reporting a problem

If you find a way Sweep could expose data, change a device, or be tricked into hiding something it should report, please report it privately using GitHub's **Report a vulnerability** button on this repository's Security tab. Please don't open a public issue for it.

We aim to acknowledge reports within three business days.

## Verifying a download

Each release lists SHA-256 checksums in `dist/SHA256SUMS`.

```bash
shasum -a 256 ghostrisk-sweep-macos.sh
```

```powershell
Get-FileHash .\ghostrisk-sweep-windows.ps1 -Algorithm SHA256
```

## Design rules

These hold for every change:

- Read-only. The scripts write only their own report.
- No network access of any kind.
- Secret values are never printed or saved. Findings name the kind of credential and the file it's in.
- No checks based on language, keyboard layout, names or national origin.
