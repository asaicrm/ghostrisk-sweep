<#
.SYNOPSIS
  GhostRisk Sweep for Windows 0.1.0
  Read-only check for laptop-farm signs and risky AI agent setups.

.DESCRIPTION
  Looks for KVM-over-IP hardware, remote-access software, consumer VPNs, mouse jigglers and
  active remote sessions, and reviews AI agent settings (MCP servers, auto-approve modes,
  plain-text API keys, unpinned packages, local model servers open to the network).

  Read-only. It never reads documents, keystrokes, screens or browsing history, and it never
  sends anything over the network. Run as SYSTEM or an administrator to cover every user.

  https://www.ghostrisk.com/sweep  |  Apache License 2.0  |  Copyright 2026 AHUJAS LLC

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File ghostrisk-sweep-windows.ps1 -Json C:\ProgramData\GhostRisk\last-report.json

.NOTES
  Exit codes: 0 nothing found, 1 worth a look, 2 investigate, 3 scan error.
  With -Remediation (Intune Remediations detection script): prints one line and exits 1 when
  anything worth a look was found, 0 when clean.
  Run as SYSTEM or an administrator, the last report is saved to
  C:\ProgramData\GhostRisk\last-report.json unless -NoSave is given.
#>
[CmdletBinding()]
param(
  [string]$Json,
  [string[]]$Allow = @(),
  [string[]]$ExpectedTimezone = @(),
  [string]$Config = (Join-Path $env:ProgramData 'GhostRisk\sweep.json'),
  [switch]$Quiet,
  [switch]$Summary,
  [switch]$Remediation = $true,
  [switch]$NoSave,
  [string]$ObservationsFile,
  [string]$DumpObservations,
  [switch]$Version
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$GhostRiskVersion = '0.1.0'
$SignaturesJson = @'
{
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
}
'@

# ---------------- helpers ----------------

function Get-Prop($obj, [string]$name) {
  if ($null -eq $obj) { return $null }
  if ($obj -is [System.Collections.IDictionary]) { if ($obj.Contains($name)) { return $obj[$name] } else { return $null } }
  $p = $obj.PSObject.Properties[$name]
  if ($p) { return $p.Value }
  return $null
}

function Get-Keys($obj) {
  if ($null -eq $obj) { return @() }
  if ($obj -is [System.Collections.IDictionary]) { return @($obj.Keys) }
  if ($obj -is [string] -or $obj -is [ValueType] -or $obj -is [array]) { return @() }
  return @($obj.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' } | ForEach-Object { $_.Name })
}

function As-Array($v) {
  if ($null -eq $v) { return @() }
  if ($v -is [string]) { return @($v) }
  if ($v -is [System.Collections.IEnumerable] -and -not ($v -is [System.Collections.IDictionary])) { return @($v) }
  return @($v)
}

function Is-Alnum([string]$ch) { return $ch -match '^[a-z0-9]$' }

function Test-Bounded([string]$haystack, [string]$pattern) {
  $h = ([string]$haystack).ToLowerInvariant()
  $p = ([string]$pattern).ToLowerInvariant()
  if (-not $p) { return $false }
  $from = 0
  while ($true) {
    $i = $h.IndexOf($p, $from, [StringComparison]::Ordinal)
    if ($i -lt 0) { return $false }
    $before = if ($i -eq 0) { '' } else { $h.Substring($i - 1, 1) }
    $after = if ($i + $p.Length -ge $h.Length) { '' } else { $h.Substring($i + $p.Length, 1) }
    if (($before -eq '' -or -not (Is-Alnum $before)) -and ($after -eq '' -or -not (Is-Alnum $after))) { return $true }
    $from = $i + 1
  }
}

function Find-Match($names, $patterns) {
  foreach ($n in (As-Array $names)) { foreach ($p in (As-Array $patterns)) { if (Test-Bounded ([string]$n) ([string]$p)) { return [string]$n } } }
  return $null
}

function New-Finding($module, $id, $severity, $title, $detail, $evidence) {
  return [ordered]@{ module = $module; id = $id; severity = $severity; title = $title; detail = $detail; evidence = @(As-Array $evidence | ForEach-Object { [string]$_ }) }
}

function Test-Allowed($tool, $allow) {
  foreach ($a in (As-Array $allow)) {
    $x = ([string]$a).Trim().ToLowerInvariant()
    if (-not $x) { continue }
    if ($x -eq ([string]$tool.id).ToLowerInvariant() -or $x -eq ([string]$tool.name).ToLowerInvariant()) { return $true }
  }
  return $false
}

function ConvertFrom-Jsonc([string]$text) {
  $src = $text.TrimStart([char]0xFEFF)
  $sb = New-Object System.Text.StringBuilder
  $i = 0; $n = $src.Length
  while ($i -lt $n) {
    $c = $src[$i]
    if ($c -eq '"') {
      $j = $i + 1
      while ($j -lt $n -and $src[$j] -ne '"') { if ($src[$j] -eq '\') { $j += 2 } else { $j += 1 } }
      $len = [Math]::Min($j + 1, $n) - $i
      [void]$sb.Append($src.Substring($i, $len)); $i = $j + 1
    } elseif ($c -eq '/' -and $i + 1 -lt $n -and $src[$i + 1] -eq '/') {
      while ($i -lt $n -and $src[$i] -ne "`n") { $i++ }
    } elseif ($c -eq '/' -and $i + 1 -lt $n -and $src[$i + 1] -eq '*') {
      $end = $src.IndexOf('*/', $i + 2)
      if ($end -lt 0) { $i = $n } else { $i = $end + 2 }
    } else { [void]$sb.Append($c); $i++ }
  }
  $clean = [regex]::Replace($sb.ToString(), ',(\s*[}\]])', '$1')
  return ($clean | ConvertFrom-Json)
}

function ConvertFrom-CodexToml([string]$text) {
  $root = [ordered]@{}
  $cur = $root
  function Parse-Val([string]$raw) {
    $raw = $raw.Trim()
    if ($raw -match '^"(.*)"$' -or $raw -match "^'(.*)'$") { return $Matches[1] }
    if ($raw -eq 'true') { return $true }
    if ($raw -eq 'false') { return $false }
    if ($raw -match '^-?\d+(\.\d+)?$') { return [double]$raw }
    if ($raw.StartsWith('[')) {
      $items = @()
      foreach ($m in [regex]::Matches($raw, '"((?:[^"\\]|\\.)*)"|''([^'']*)''')) { if ($m.Groups[1].Success) { $items += $m.Groups[1].Value } else { $items += $m.Groups[2].Value } }
      return ,$items
    }
    if ($raw.StartsWith('{')) {
      $obj = [ordered]@{}
      foreach ($m in [regex]::Matches($raw, '([A-Za-z0-9_-]+|"[^"]+")\s*=\s*("(?:[^"\\]|\\.)*"|''[^'']*''|[^,}]+)')) { $obj[$m.Groups[1].Value.Trim('"')] = Parse-Val $m.Groups[2].Value }
      return $obj
    }
    return $raw
  }
  foreach ($rawLine in ($text -split "`r?`n")) {
    $line = ([regex]::Replace($rawLine, '\s+#.*$', '')).Trim()
    if (-not $line -or $line.StartsWith('#')) { continue }
    if ($line -match '^\[([^\]]+)\]$') {
      $cur = $root
      foreach ($part in ($Matches[1] -split '\.')) {
        $k = $part.Trim().Trim('"')
        if (-not $cur.Contains($k)) { $cur[$k] = [ordered]@{} }
        $cur = $cur[$k]
      }
      continue
    }
    if ($line -match '^([A-Za-z0-9_."-]+)\s*=\s*(.+)$') { $cur[$Matches[1].Trim('"')] = Parse-Val $Matches[2] }
  }
  return $root
}

# ---------------- engine (mirror of src/engine.js) ----------------

$SeverityRank = @{ info = 0; look = 1; investigate = 2 }

function Test-UsbField($device, $field, $expected) {
  $v = ([string](Get-Prop $device $field)).ToLowerInvariant() -replace '^0x', ''
  return $v -eq ([string]$expected).ToLowerInvariant()
}

function Invoke-KvmCheck($obs, $sig, $out) {
  foreach ($d in (As-Array (Get-Prop $obs 'usb'))) {
    $label = (@((Get-Prop $d 'name'), (Get-Prop $d 'manufacturer')) | Where-Object { $_ }) -join ' / '
    if (-not $label) { $label = 'USB device' }
    $hit = $null
    foreach ($rule in (As-Array $sig.kvm.usb)) {
      $ok = $true
      foreach ($f in (Get-Keys $rule.match)) { if (-not (Test-UsbField $d $f (Get-Prop $rule.match $f))) { $ok = $false; break } }
      if ($ok) { $hit = $rule; break }
    }
    if ($hit) {
      $detail = if ($hit.severity -eq 'investigate') { 'A KVM-over-IP device lets someone control this computer remotely at the hardware level, invisible to remote-access software. The FBI names these devices in North Korean IT worker laptop farms. Confirm with the employee whether it is approved.' } else { 'This USB device type is used by single-board KVM-over-IP devices, though other hardware uses it too. Check what is plugged in.' }
      $vid = Get-Prop $d 'vid'; $ev = $label
      if ($vid) { $ev += ' (VID ' + $vid; $pid2 = Get-Prop $d 'pid'; if ($pid2) { $ev += ', PID ' + $pid2 }; $ev += ')' }
      [void]$out.Add((New-Finding 'remote-control' ('kvm-usb-' + $hit.id) $hit.severity ($hit.name + ' connected') $detail @($ev)))
      continue
    }
    if (Find-Match @((Get-Prop $d 'name'), (Get-Prop $d 'manufacturer'), (Get-Prop $d 'product')) $sig.kvm.nameKeywords) {
      [void]$out.Add((New-Finding 'remote-control' 'kvm-usb-name' 'investigate' 'USB device identifies as a KVM-over-IP device' 'A device with a KVM-over-IP name is connected. These allow hardware-level remote control. Confirm whether it is approved.' @($label)))
    }
  }
  foreach ($disp in (As-Array (Get-Prop $obs 'displays'))) {
    if (Find-Match @((Get-Prop $disp 'name'), (Get-Prop $disp 'manufacturer'), (Get-Prop $disp 'serial')) $sig.kvm.displayKeywords) {
      $dl = (@((Get-Prop $disp 'name'), (Get-Prop $disp 'manufacturer')) | Where-Object { $_ }) -join ' / '
      [void]$out.Add((New-Finding 'remote-control' 'kvm-display' 'investigate' 'Display output goes to a KVM-over-IP device' "The connected 'display' announces itself as a KVM-over-IP device, which captures the screen for remote viewing." @($dl)))
    }
  }
}

function Remove-Excluded($names, $tool) {
  $ex = @(As-Array (Get-Prop $tool 'excludeNames') | ForEach-Object { ([string]$_).ToLowerInvariant() })
  if (-not $ex.Count) { return @(As-Array $names) }
  return @(As-Array $names | Where-Object { $ex -notcontains ([string]$_).ToLowerInvariant() })
}

function Find-Tool($obs, $tool) {
  $where = New-Object System.Collections.ArrayList
  $proc = Find-Match (Remove-Excluded (Get-Prop $obs 'processes') $tool) $tool.patterns
  if ($proc) { [void]$where.Add(@{ kind = 'running'; name = $proc }) }
  foreach ($s in (As-Array (Get-Prop $obs 'services'))) {
    if (Find-Match @([string](Get-Prop $s 'name'), [string](Get-Prop $s 'displayName')) $tool.patterns) {
      $nm = Get-Prop $s 'displayName'; if (-not $nm) { $nm = Get-Prop $s 'name' }
      $kind = if (Get-Prop $s 'running') { 'running' } else { 'installed' }
      [void]$where.Add(@{ kind = $kind; name = 'service ' + $nm })
      break
    }
  }
  $app = Find-Match (Remove-Excluded (Get-Prop $obs 'apps') $tool) $tool.patterns
  if ($app) { [void]$where.Add(@{ kind = 'installed'; name = $app }) }
  return ,$where
}

function Invoke-SoftwareCheck($obs, $sig, $options, $out, $state) {
  $lists = @(@{ key = 'remoteAccess'; id = 'remote-access'; flag = 'remote' }, @{ key = 'consumerVpn'; id = 'vpn'; flag = 'vpn' }, @{ key = 'mouseJigglers'; id = 'jiggler'; flag = 'jiggler' })
  foreach ($l in $lists) {
    foreach ($tool in (As-Array (Get-Prop $sig $l.key))) {
      $where = Find-Tool $obs $tool
      if ($where.Count -eq 0) { continue }
      $running = $false; $ev = @()
      foreach ($w in $where) { if ($w.kind -eq 'running') { $running = $true }; $ev += ($w.kind + ': ' + $w.name) }
      $allowed = Test-Allowed $tool $options.allow
      $title = $tool.name + $(if ($running) { ' is running' } else { ' is installed' })
      if ($l.flag -eq 'remote') {
        $sev = if ($allowed) { 'info' } elseif ($running) { 'look' } else { 'info' }
        $detail = if ($allowed) { 'Listed as approved for this organization.' } else { "Remote-access software lets someone control this computer from elsewhere. If your organization doesn't use " + $tool.name + ", find out why it's here." }
      } elseif ($l.flag -eq 'vpn') {
        $astrill = $tool.id -eq 'astrill'
        $sev = if ($allowed) { 'info' } elseif ($running) { if ($astrill) { 'investigate' } else { 'look' } } elseif ($astrill) { 'look' } else { 'info' }
        $note = Get-Prop $tool 'note'
        $detail = if ($allowed) { 'Listed as approved for this organization.' } else { 'A consumer VPN hides where this computer is connecting from.' + $(if ($note) { ' ' + $note } else { '' }) }
      } else {
        $sev = if ($allowed) { 'info' } elseif ($running) { 'look' } else { 'info' }
        $detail = 'Mouse-movement tools keep a computer looking active while no one is using it.'
      }
      [void]$out.Add((New-Finding 'remote-control' ($l.id + '-' + $tool.id) $sev $title $detail $ev))
      if ($running -and -not $allowed) { $state[$l.flag] = $true }
    }
  }
}

function Invoke-OsRemoteCheck($obs, $out, $state) {
  $r = Get-Prop $obs 'remote'
  $enabled = @()
  if (Get-Prop $r 'rdpEnabled') { $enabled += 'Remote Desktop (RDP)' }
  if (Get-Prop $r 'screenSharingEnabled') { $enabled += 'Screen Sharing' }
  if (Get-Prop $r 'remoteManagementEnabled') { $enabled += 'Apple Remote Management' }
  if (Get-Prop $r 'sshServerEnabled') { $enabled += 'SSH server (Remote Login)' }
  if ($enabled.Count) { [void]$out.Add((New-Finding 'remote-control' 'os-remote-enabled' 'info' 'Built-in remote access is turned on' "Common for IT-managed machines. Make sure it's expected for this device." $enabled)) }
  $sessions = @(As-Array (Get-Prop $r 'remoteSessions'))
  if ($sessions.Count) {
    $state['remoteSession'] = $true
    [void]$out.Add((New-Finding 'remote-control' 'remote-session-active' 'look' 'Someone is connected remotely right now' 'An active remote session was found at scan time.' $sessions))
  }
}

function Invoke-TimezoneCheck($obs, $options, $out) {
  $expected = @(As-Array $options.expectedTimezones)
  $hostInfo = Get-Prop $obs 'host'
  $tz = [string](Get-Prop $hostInfo 'timezone'); $alt = [string](Get-Prop $hostInfo 'timezoneAlt')
  if (-not $expected.Count -or -not $tz) { return }
  foreach ($e in $expected) {
    $e = ([string]$e).Trim()
    if ($e -and ($tz.StartsWith($e, [StringComparison]::Ordinal) -or ($alt -and $alt.StartsWith($e, [StringComparison]::Ordinal)))) { return }
  }
  $shown = 'time zone: ' + $tz + $(if ($alt) { ' (' + $alt + ')' } else { '' })
  [void]$out.Add((New-Finding 'remote-control' 'timezone-mismatch' 'look' 'Clock is set to an unexpected time zone' "This computer's time zone doesn't match the region you configured for this device. Travel is a common, harmless reason." @($shown, ('expected: ' + ($expected -join ', ')))))
}

function Invoke-CorrelationCheck($out, $state) {
  $signals = @()
  if ($state['remote']) { $signals += 'remote-access software running' }
  if ($state['vpn']) { $signals += 'consumer VPN running' }
  if ($state['jiggler']) { $signals += 'mouse-movement tool running' }
  if ($state['remoteSession']) { $signals += 'active remote session' }
  if ($signals.Count -ge 2) {
    [void]$out.Add((New-Finding 'remote-control' 'pattern-remote-operation' 'investigate' 'Several signs of remote operation together' 'No single sign proves anything, but this combination is typical of a laptop being operated from somewhere else. Review with HR and security before drawing conclusions.' $signals))
  }
}

function Get-KeyTokens([string]$name) {
  $s = [regex]::Replace($name, '([a-z])([A-Z])', '$1 $2').ToLowerInvariant()
  return @($s -split '[^a-z0-9]+' | Where-Object { $_ })
}

function Get-SecretLabel($value, $keyName, $sig) {
  $v = ([string]$value).Trim()
  if (-not $v) { return $null }
  foreach ($p in $sig.ai.secretValuePatterns) { if ([regex]::IsMatch($v, $p.pattern)) { return $p.label } }
  if ($null -ne $keyName -and -not [regex]::IsMatch($v, $sig.ai.placeholderPattern, 'IgnoreCase') -and $v.Length -ge 12) {
    foreach ($t in (Get-KeyTokens ([string]$keyName))) { if ($sig.ai.secretKeyTokens -contains $t) { return 'credential in ' + $keyName } }
  }
  return $null
}

function Get-BaseCommand($cmd) {
  $c = (([string]$cmd) -split '[\\/]')[-1].ToLowerInvariant()
  return ($c -replace '\.(cmd|exe|bat|ps1)$', '')
}

function Get-PackageArg($server, $sig) {
  $cmd = Get-BaseCommand (Get-Prop $server 'command')
  if ($sig.ai.packageRunners -notcontains $cmd) { return $null }
  $args2 = @(As-Array (Get-Prop $server 'args'))
  $i = 0
  if ($cmd -eq 'pnpm' -or $cmd -eq 'yarn') { if ($args2.Count -eq 0 -or $args2[0] -ne 'dlx') { return $null }; $i = 1 }
  for (; $i -lt $args2.Count; $i++) {
    $a = [string]$args2[$i]
    if ($a.StartsWith('-')) { if ($a -eq '--package' -or $a -eq '-p' -or $a -eq '--from') { $i++ }; continue }
    return $a
  }
  return $null
}

function Test-Pinned([string]$pkg) {
  if ($pkg -match '^(https?:|git\+|file:|\.|/)') { return $true }
  if ($pkg.IndexOf('==') -gt 0) { return $true }
  $at = if ($pkg.StartsWith('@')) { $pkg.IndexOf('@', 1) } else { $pkg.IndexOf('@') }
  if ($at -le 0) { return $false }
  $ver = $pkg.Substring($at + 1)
  return ($ver -and $ver -ne 'latest' -and $ver -ne 'next' -and $ver -ne '*')
}

function Hide-Secret($arg, $sig) {
  $a = [string]$arg
  $eq = $a.IndexOf('=')
  if ($eq -gt 0 -and (Get-SecretLabel $a.Substring($eq + 1) ($a.Substring(0, $eq) -replace '^-+', '') $sig)) { return $a.Substring(0, $eq + 1) + '[redacted]' }
  if (Get-SecretLabel $a $null $sig) { return '[redacted]' }
  $a = [regex]::Replace($a, '(//[^\s:@/]+:)[^\s@]+@', '$1[redacted]@')
  return [regex]::Replace($a, '([?&](api[_-]?key|token|key|secret)=)[^&]+', '$1[redacted]', 'IgnoreCase')
}

function Invoke-ServerCheck($tool, $cfgPath, $name, $server, $sig, $out, $ctx) {
  $where = $tool + ' (' + $cfgPath + ')'
  $args2 = @(As-Array (Get-Prop $server 'args') | ForEach-Object { [string]$_ })
  $command = [string](Get-Prop $server 'command')
  $url = [string](Get-Prop $server 'url')
  $ident = @($name, $command, ($args2 -join ' '), $url) -join ' '

  $secrets = @()
  $env2 = Get-Prop $server 'env'
  foreach ($k in (Get-Keys $env2)) { $lab = Get-SecretLabel (Get-Prop $env2 $k) $k $sig; if ($lab) { $secrets += ($k + ': ' + $lab) } }
  $headers = Get-Prop $server 'headers'
  foreach ($h in (Get-Keys $headers)) {
    $hv = [regex]::Replace([string](Get-Prop $headers $h), '^(bearer|token|basic)\s+', '', 'IgnoreCase')
    $hl = Get-SecretLabel $hv $h $sig; if ($hl) { $secrets += ('header ' + $h + ': ' + $hl) }
  }
  for ($a = 0; $a -lt $args2.Count; $a++) {
    $argVal = $args2[$a]; $eq = $argVal.IndexOf('=')
    $al = if ($eq -gt 0) { Get-SecretLabel $argVal.Substring($eq + 1) ($argVal.Substring(0, $eq) -replace '^-+', '') $sig } else { Get-SecretLabel $argVal $null $sig }
    if ($al) { $secrets += ('argument ' + ($a + 1) + ': ' + $al) }
  }
  if ($url) {
    $ul = Get-SecretLabel $url $null $sig; if ($ul) { $secrets += ('url: ' + $ul) }
    if ($url -match '[?&](api[_-]?key|token|key|secret)=[^&]{8,}') { $secrets += 'url: credential in query string' }
  }
  if ($secrets.Count) {
    [void]$out.Add((New-Finding 'ai-agents' 'ai-secret-plaintext' 'look' ("API key or password stored in plain text for '" + $name + "'") 'Anyone or anything that can read this file, including other AI agents, can use these credentials. Move them to a secrets manager or an environment variable set outside the file, and rotate them.' (@($where) + $secrets)))
  }

  $pkg = Get-PackageArg $server $sig
  if ($pkg -and -not (Test-Pinned $pkg)) {
    $shown = (Get-BaseCommand $command) + ' ' + (($args2 | ForEach-Object { Hide-Secret $_ $sig }) -join ' ')
    [void]$out.Add((New-Finding 'ai-agents' 'ai-unpinned-package' 'look' ("'" + $name + "' downloads and runs the latest version of " + $pkg + ' each time') "If that package is ever compromised, the new code runs automatically with this user's access. Pin a specific version." @($where, $shown)))
  }

  if ($url -match '^http://' -and $url -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)') {
    [void]$out.Add((New-Finding 'ai-agents' 'ai-http-remote' 'look' ("'" + $name + "' connects over unencrypted HTTP") 'Traffic to this MCP server, including anything the agent sends, can be read on the network.' @($where, (Hide-Secret $url $sig))))
  }

  if ($ident -match 'filesystem') {
    foreach ($p in $args2) {
      if ($p -eq '/' -or $p -eq '~' -or $p -match '^[A-Za-z]:\\?$' -or $p -match '^/(Users|home)/[^/]+/?$' -or $p -match '^[A-Za-z]:\\Users\\[^\\]+\\?$') {
        $scope = if ($p -eq '/' -or $p -match '^[A-Za-z]:\\?$') { 'the whole disk' } else { 'the entire home folder' }
        [void]$out.Add((New-Finding 'ai-agents' 'ai-broad-filesystem' 'look' ("'" + $name + "' can read and change " + $scope) 'Limit filesystem MCP servers to the project folders they need.' @($where, (Hide-Secret $p $sig))))
        break
      }
    }
  }

  if (Find-Match @($name, $command, ($args2 -join ' ')) $sig.ai.shellLikeServerPatterns) {
    [void]$ctx.shell.Add($name)
    [void]$out.Add((New-Finding 'ai-agents' 'ai-shell-server' 'look' ("'" + $name + "' lets the AI run commands on this computer") 'An agent with a shell can do anything this user can. Combined with auto-approve settings, it acts without asking.' @($where)))
  }
  if (Find-Match @($name, ($args2 -join ' '), $command, $url) $sig.ai.dataServerPatterns) { [void]$ctx.data.Add($name) }
}

function Get-Servers($cfg) {
  $d = $cfg.data
  $list = New-Object System.Collections.ArrayList
  function Add-Map($map, $scope) {
    foreach ($n in (Get-Keys $map)) {
      $v = Get-Prop $map $n
      if ($null -ne $v -and -not ($v -is [string]) -and -not ($v -is [ValueType])) { [void]$list.Add(@{ name = $n; server = $v; scope = $scope }) }
    }
  }
  if ($null -eq $d) { return ,$list }
  switch ($cfg.tool) {
    'claude-code' {
      Add-Map (Get-Prop $d 'mcpServers') 'user'
      $projects = Get-Prop $d 'projects'
      foreach ($proj in (Get-Keys $projects)) { $pv = Get-Prop $projects $proj; if ($pv) { Add-Map (Get-Prop $pv 'mcpServers') $proj } }
    }
    { $_ -eq 'vscode' -or $_ -eq 'vscode-settings' } {
      Add-Map (Get-Prop $d 'servers') 'user'
      $mcp = Get-Prop $d 'mcp'; if ($mcp) { Add-Map (Get-Prop $mcp 'servers') 'settings' }
    }
    'zed' { Add-Map (Get-Prop $d 'context_servers') 'user' }
    default {
      Add-Map (Get-Prop $d 'mcpServers') 'user'
      $ms = Get-Prop $d 'mcp_servers'; if ($ms) { Add-Map $ms 'user' }
    }
  }
  return ,$list
}

$ToolNames = @{
  'claude-desktop' = 'Claude Desktop'; 'claude-code' = 'Claude Code'; 'claude-code-settings' = 'Claude Code settings'; 'claude-code-managed' = 'Claude Code managed policy'
  'cursor' = 'Cursor'; 'vscode' = 'VS Code'; 'vscode-settings' = 'VS Code settings'; 'windsurf' = 'Windsurf'; 'gemini' = 'Gemini CLI'; 'codex' = 'OpenAI Codex CLI'
  'cline' = 'Cline'; 'zed' = 'Zed'; 'lmstudio' = 'LM Studio'
}

function Get-ToolName($tool) { if ($ToolNames.ContainsKey($tool)) { return $ToolNames[$tool] } else { return $tool } }

function Invoke-AgentSettingsCheck($cfg, $out, $ctx) {
  $d = $cfg.data
  $where = (Get-ToolName $cfg.tool) + ' (' + $cfg.path + ')'
  if ($cfg.tool -eq 'claude-code-settings') {
    $perms = Get-Prop $d 'permissions'
    if ((Get-Prop $perms 'defaultMode') -eq 'bypassPermissions' -or (Get-Prop $d 'skipDangerousModePermissionPrompt') -eq $true) {
      [void]$ctx.autoApprove.Add('Claude Code')
      [void]$out.Add((New-Finding 'ai-agents' 'ai-claude-bypass' 'look' 'Claude Code is set to skip all permission prompts' 'In bypass mode the agent edits files and runs commands without asking. Use it only in isolated environments.' @($where)))
    }
    foreach ($a in (As-Array (Get-Prop $perms 'allow'))) {
      if ([string]$a -match '^Bash(\((\*|:\*)\))?$') {
        [void]$ctx.autoApprove.Add('Claude Code shell')
        [void]$out.Add((New-Finding 'ai-agents' 'ai-claude-bash-allow' 'look' 'Claude Code may run any shell command without asking' 'The permission list pre-approves every Bash command.' @($where, ('permissions.allow: ' + $a))))
        break
      }
    }
  }
  if ($cfg.tool -eq 'claude-code-managed') {
    [void]$out.Add((New-Finding 'ai-agents' 'ai-claude-managed' 'info' 'Claude Code organization policy is installed' "A managed settings file is present, so your organization's Claude Code rules apply on this device." @($cfg.path)))
  }
  if ($cfg.tool -eq 'codex') {
    if ((Get-Prop $d 'approval_policy') -eq 'never') {
      [void]$ctx.autoApprove.Add('Codex')
      [void]$out.Add((New-Finding 'ai-agents' 'ai-codex-never-ask' 'look' 'Codex CLI never asks before acting' "approval_policy is 'never', so commands run without confirmation." @($where)))
    }
    if ((Get-Prop $d 'sandbox_mode') -eq 'danger-full-access') {
      [void]$out.Add((New-Finding 'ai-agents' 'ai-codex-full-access' 'look' 'Codex CLI sandbox is turned off' "sandbox_mode is 'danger-full-access', giving the agent unrestricted access to files and network." @($where)))
    }
  }
  if ($cfg.tool -eq 'vscode-settings' -and ((Get-Prop $d 'chat.tools.autoApprove') -eq $true -or (Get-Prop $d 'chat.tools.global.autoApprove') -eq $true)) {
    [void]$ctx.autoApprove.Add('VS Code agent')
    [void]$out.Add((New-Finding 'ai-agents' 'ai-vscode-autoapprove' 'look' "VS Code's AI agent auto-approves all tools" 'Tool calls, including terminal commands, run without confirmation.' @($where)))
  }
  if ($cfg.tool -eq 'cline') {
    $servers = Get-Prop $d 'mcpServers'
    foreach ($n in (Get-Keys $servers)) {
      $s = Get-Prop $servers $n
      $auto = @(As-Array (Get-Prop $s 'autoApprove')) + @(As-Array (Get-Prop $s 'alwaysAllow'))
      if ($auto.Count) {
        [void]$ctx.autoApprove.Add('Cline ' + $n)
        $shownTools = ($auto | Select-Object -First 8) -join ', '
        if ($auto.Count -gt 8) { $shownTools += [char]0x2026 }
        [void]$out.Add((New-Finding 'ai-agents' 'ai-cline-autoapprove' 'look' ("Cline auto-approves tools on '" + $n + "'") ('These tools run without asking: ' + $shownTools) @($where)))
      }
    }
  }
}

function Invoke-LocalModelCheck($obs, $sig, $out) {
  $listening = @(As-Array (Get-Prop (Get-Prop $obs 'network') 'listening'))
  $procs = @(As-Array (Get-Prop $obs 'processes'))
  foreach ($lm in $sig.ai.localModelPorts) {
    foreach ($l in $listening) {
      if ([int](Get-Prop $l 'port') -ne [int]$lm.port) { continue }
      $req = Get-Prop $lm 'requireProcess'
      if ($req -and -not (Find-Match (@([string](Get-Prop $l 'process')) + $procs) $req)) { continue }
      $addr = [string](Get-Prop $l 'address')
      $open = -not ($addr -match '^(127\.|::1$|\[::1\]|localhost)')
      $proc = [string](Get-Prop $l 'process')
      $ev = $addr + ':' + (Get-Prop $l 'port') + $(if ($proc) { ' (' + $proc + ')' } else { '' })
      if ($open) {
        [void]$out.Add((New-Finding 'ai-agents' ('ai-local-model-' + $lm.port) 'look' ($lm.name + ' is reachable from the network') ('The local model server listens on ' + $addr + ', so other devices on the network can use it without a password.') @($ev)))
      } else {
        [void]$out.Add((New-Finding 'ai-agents' ('ai-local-model-' + $lm.port) 'info' ($lm.name + ' is running locally') 'A local AI model server is running, bound to this computer only.' @($ev)))
      }
      break
    }
  }
}

function Invoke-AiCheck($obs, $sig, $out) {
  $inventory = [ordered]@{}
  $ctx = @{ shell = (New-Object System.Collections.ArrayList); data = (New-Object System.Collections.ArrayList); autoApprove = (New-Object System.Collections.ArrayList) }
  foreach ($c in (As-Array (Get-Prop $obs 'aiConfigs'))) {
    $cfg = @{ tool = [string](Get-Prop $c 'tool'); path = [string](Get-Prop $c 'path'); user = Get-Prop $c 'user'; data = Get-Prop $c 'data'; error = Get-Prop $c 'error' }
    $toml = Get-Prop $c 'toml'
    if ($null -eq $cfg.data -and $null -ne $toml) { try { $cfg.data = ConvertFrom-CodexToml ([string]$toml) } catch { $cfg.error = "Settings file couldn't be parsed." } }
    $toolName = Get-ToolName $cfg.tool
    if ($cfg.error) { [void]$out.Add((New-Finding 'ai-agents' 'ai-config-unreadable' 'info' ($toolName + " settings couldn't be read") $cfg.error @($cfg.path))); continue }
    Invoke-AgentSettingsCheck $cfg $out $ctx
    if ($cfg.tool -eq 'claude-code-settings' -or $cfg.tool -eq 'claude-code-managed') { continue }
    foreach ($sv in (Get-Servers $cfg)) {
      $key = $toolName + $(if ($cfg.user) { ' (' + $cfg.user + ')' } else { '' })
      if (-not $inventory.Contains($key)) { $inventory[$key] = New-Object System.Collections.ArrayList }
      [void]$inventory[$key].Add($sv.name + $(if ($sv.scope -ne 'user') { ' [' + $sv.scope + ']' } else { '' }))
      Invoke-ServerCheck $toolName $cfg.path $sv.name $sv.server $sig $out $ctx
    }
  }
  if ($inventory.Count) {
    $total = 0; $ev = @()
    foreach ($k in $inventory.Keys) { $total += $inventory[$k].Count; $ev += ($k + ': ' + ($inventory[$k] -join ', ')) }
    $title = [string]$total + ' MCP server' + $(if ($total -eq 1) { '' } else { 's' }) + ' configured in AI tools'
    $out.Insert(0, (New-Finding 'ai-agents' 'ai-inventory' 'info' $title 'MCP servers give AI agents tools: files, browsers, databases, other apps.' $ev))
  }
  if ($ctx.data.Count) { [void]$out.Add((New-Finding 'ai-agents' 'ai-data-access' 'info' 'AI agents can reach databases or cloud services' 'Review what each of these can read and change.' @($ctx.data))) }
  if ($ctx.autoApprove.Count -and ($ctx.shell.Count -or $ctx.data.Count)) {
    $ev = @('auto-approve: ' + ($ctx.autoApprove -join ', '))
    if ($ctx.shell.Count) { $ev += 'command access: ' + ($ctx.shell -join ', ') }
    if ($ctx.data.Count) { $ev += 'data access: ' + ($ctx.data -join ', ') }
    [void]$out.Add((New-Finding 'ai-agents' 'pattern-unsupervised-agent' 'look' 'An AI agent can act on systems without asking first' 'Auto-approve is on and the agent has command or data access. This is the setup where a single bad instruction, or text hidden in a web page or document, does real damage.' $ev))
  }
  Invoke-LocalModelCheck $obs $sig $out
}

function Invoke-Analysis($obs, $sig, $options) {
  $remote = New-Object System.Collections.ArrayList
  $state = @{}
  Invoke-KvmCheck $obs $sig $remote
  Invoke-SoftwareCheck $obs $sig $options $remote $state
  Invoke-OsRemoteCheck $obs $remote $state
  Invoke-TimezoneCheck $obs $options $remote
  Invoke-CorrelationCheck $remote $state
  $ai = New-Object System.Collections.ArrayList
  Invoke-AiCheck $obs $sig $ai
  $all = @($remote) + @($ai)
  $counts = [ordered]@{ investigate = 0; look = 0; info = 0 }
  foreach ($f in $all) { $counts[$f.severity]++ }
  $status = if ($counts.investigate) { 'investigate' } elseif ($counts.look) { 'look' } else { 'clean' }
  # Highest severity first, original order within a severity (matches the JS engine's stable sort).
  $sorted = New-Object System.Collections.ArrayList
  foreach ($sev in @('investigate', 'look', 'info')) { foreach ($f in $all) { if ($f.severity -eq $sev) { [void]$sorted.Add($f) } } }
  return [ordered]@{
    tool = 'ghostrisk-sweep'; version = $GhostRiskVersion; signaturesVersion = $sig.version
    scannedAt = $(if ($options.scannedAt) { $options.scannedAt } else { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') })
    host = (Get-Prop $obs 'host'); status = $status; counts = $counts; findings = $sorted
    privacy = 'Read-only scan of device configuration. No file contents, keystrokes, screens or browsing are collected, and nothing is sent anywhere.'
  }
}

function Format-Summary($report) {
  $c = $report.counts
  $line = 'GhostRisk Sweep: ' + $report.status + ' (' + $c.investigate + ' investigate, ' + $c.look + ' look)'
  $top = @($report.findings | Where-Object { $_.severity -ne 'info' } | Select-Object -First 3 | ForEach-Object { $_.title })
  if ($top.Count) { $line += '. ' + ($top -join '; ') }
  return $line
}

function Format-Report($report) {
  $label = @{ investigate = 'INVESTIGATE'; look = 'LOOK'; info = 'INFO' }
  $statusText = @{ clean = 'No signs found.'; look = 'Worth a look. Some settings or software deserve a quick review.'; investigate = 'Investigate. Signs that deserve a careful review with HR and security.' }
  $moduleText = [ordered]@{ 'remote-control' = 'Remote control and laptop-farm signs'; 'ai-agents' = 'AI agents' }
  $h = $report.host
  $hn = [string](Get-Prop $h 'hostname'); if (-not $hn) { $hn = 'this computer' }
  $os = [string](Get-Prop $h 'os'); $osv = [string](Get-Prop $h 'osVersion')
  $lines = New-Object System.Collections.ArrayList
  [void]$lines.Add('GhostRisk Sweep ' + $report.version + ' (signatures ' + $report.signaturesVersion + ')')
  [void]$lines.Add($hn + $(if ($os) { ' | ' + $os + $(if ($osv) { ' ' + $osv } else { '' }) } else { '' }) + ' | ' + $report.scannedAt)
  [void]$lines.Add('')
  [void]$lines.Add('Result: ' + $statusText[$report.status])
  [void]$lines.Add('        ' + $report.counts.investigate + ' investigate, ' + $report.counts.look + ' look, ' + $report.counts.info + ' info')
  foreach ($m in $moduleText.Keys) {
    [void]$lines.Add(''); [void]$lines.Add('== ' + $moduleText[$m] + ' ==')
    $items = @($report.findings | Where-Object { $_.module -eq $m })
    if (-not $items.Count) { [void]$lines.Add('  Nothing found.'); continue }
    foreach ($f in $items) {
      [void]$lines.Add('  [' + $label[$f.severity] + '] ' + $f.title)
      [void]$lines.Add('      ' + $f.detail)
      foreach ($e in $f.evidence) { [void]$lines.Add('      - ' + $e) }
    }
  }
  [void]$lines.Add(''); [void]$lines.Add($report.privacy)
  [void]$lines.Add('Findings are signals to review, not proof of wrongdoing. https://www.ghostrisk.com/sweep')
  return ($lines -join "`n")
}

# ---------------- Windows collector ----------------

function Try-Run([scriptblock]$block, $default) {
  try { $r = & $block; if ($null -eq $r) { return $default } else { return $r } } catch { return $default }
}

function Get-ProfileHomes {
  $out = @()
  $base = Join-Path $env:SystemDrive 'Users'
  foreach ($d in (Try-Run { Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction Stop } @())) {
    if ($d.Name -in @('Public', 'Default', 'Default User', 'All Users', 'defaultuser0', 'WDAGUtilityAccount')) { continue }
    if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
    $out += @{ user = $d.Name; home = $d.FullName }
  }
  return $out
}

$AiPaths = @(
  @{ tool = 'claude-desktop'; rel = 'AppData\Roaming\Claude\claude_desktop_config.json' },
  @{ tool = 'claude-code'; rel = '.claude.json' },
  @{ tool = 'claude-code-settings'; rel = '.claude\settings.json' },
  @{ tool = 'cursor'; rel = '.cursor\mcp.json' },
  @{ tool = 'vscode'; rel = 'AppData\Roaming\Code\User\mcp.json' },
  @{ tool = 'vscode-settings'; rel = 'AppData\Roaming\Code\User\settings.json' },
  @{ tool = 'cline'; rel = 'AppData\Roaming\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json' },
  @{ tool = 'windsurf'; rel = '.codeium\windsurf\mcp_config.json' },
  @{ tool = 'gemini'; rel = '.gemini\settings.json' },
  @{ tool = 'codex'; rel = '.codex\config.toml'; toml = $true },
  @{ tool = 'zed'; rel = 'AppData\Roaming\Zed\settings.json' },
  @{ tool = 'lmstudio'; rel = '.lmstudio\mcp.json' }
)

function Get-AiConfigs {
  $out = @()
  foreach ($h in (Get-ProfileHomes)) {
    foreach ($spec in $AiPaths) {
      $path = Join-Path $h.home $spec.rel
      if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
      $cfg = [ordered]@{ tool = $spec.tool; path = $path; user = $h.user }
      try {
        $text = [IO.File]::ReadAllText($path)
        if ($spec.toml) { $cfg.toml = $text } else { try { $cfg.data = ConvertFrom-Jsonc $text } catch { $cfg.error = 'File is not valid JSON.' } }
      } catch { $cfg.error = "File exists but couldn't be read (run the scan as SYSTEM or an administrator to cover every user)." }
      $out += $cfg
    }
  }
  $managed = Join-Path $env:ProgramFiles 'ClaudeCode\managed-settings.json'
  if (Test-Path -LiteralPath $managed) { $out += [ordered]@{ tool = 'claude-code-managed'; path = $managed; data = @{} } }
  return $out
}

function Get-Usb {
  $out = @()
  foreach ($d in (Try-Run { Get-CimInstance Win32_PnPEntity -Filter "DeviceID LIKE 'USB%'" -ErrorAction Stop } @())) {
    $id = [string]$d.DeviceID
    if ($id -notmatch 'VID_([0-9A-F]{4})&PID_([0-9A-F]{4})') { continue }
    $vid = $Matches[1].ToLowerInvariant(); $pid2 = $Matches[2].ToLowerInvariant()
    $parts = $id -split '\\'
    $serial = if ($parts.Count -ge 3 -and $parts[2] -notmatch '&') { $parts[2] } else { '' }
    $out += [ordered]@{ name = [string]$d.Name; manufacturer = [string]$d.Manufacturer; vid = $vid; pid = $pid2; serial = $serial }
  }
  $seen = @{}; $uniq = @()
  foreach ($u in $out) { $k = ($u.vid, $u.pid, $u.serial, $u.name) -join '|'; if (-not $seen[$k]) { $seen[$k] = $true; $uniq += $u } }
  return $uniq
}

function Get-Displays {
  $dec = { param($a) if ($a) { (-join ($a | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })).Trim() } else { '' } }
  $out = @()
  foreach ($m in (Try-Run { Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop } @())) {
    $out += [ordered]@{ name = (& $dec $m.UserFriendlyName); manufacturer = (& $dec $m.ManufacturerName); serial = (& $dec $m.SerialNumberID) }
  }
  return $out
}

function Get-Apps {
  $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
  foreach ($sid in (Try-Run { Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } } @())) {
    $keys += ('Registry::HKEY_USERS\' + $sid.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
  }
  $names = @{}
  foreach ($k in $keys) {
    foreach ($e in (Try-Run { Get-ItemProperty -Path $k -ErrorAction SilentlyContinue } @())) { if ($e.DisplayName) { $names[[string]$e.DisplayName] = $true } }
  }
  return @($names.Keys)
}

function Get-RemoteSessions {
  $out = @()
  $raw = Try-Run { & "$env:SystemRoot\System32\qwinsta.exe" 2>$null } @()
  foreach ($line in $raw) { if ($line -match '(rdp-tcp#\d+)\s+(\S+)?\s+\d+\s+Active') { $out += ($Matches[1] + ' (' + $(if ($Matches[2]) { $Matches[2] } else { 'user' }) + ', active)') } }
  return $out
}

function Get-Observations {
  $os = Try-Run { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } $null
  $tz = Try-Run { [TimeZoneInfo]::Local } $null
  $iana = $null
  if ($tz) { try { $tmp = $null; if ([TimeZoneInfo]::TryConvertWindowsIdToIanaId($tz.Id, [ref]$tmp)) { $iana = $tmp } } catch { } }
  $procs = @(Try-Run { Get-Process -ErrorAction Stop | ForEach-Object { $_.ProcessName + '.exe' } | Sort-Object -Unique } @())
  $services = @(Try-Run { Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object { [ordered]@{ name = [string]$_.Name; displayName = [string]$_.DisplayName; running = ($_.State -eq 'Running') } } } @())
  $procById = @{}
  foreach ($p in (Try-Run { Get-Process -ErrorAction Stop } @())) { $procById[$p.Id] = $p.ProcessName }
  $listening = @(Try-Run { Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object { [ordered]@{ address = [string]$_.LocalAddress; port = [int]$_.LocalPort; process = [string]$procById[[int]$_.OwningProcess] } } } @())
  $rdp = Try-Run { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections -eq 0 } $false
  $sshd = Try-Run { (Get-Service sshd -ErrorAction Stop).Status -eq 'Running' } $false
  return [ordered]@{
    host = [ordered]@{
      hostname = $env:COMPUTERNAME; os = 'Windows'
      osVersion = $(if ($os) { ([string]$os.Caption -replace '^Microsoft Windows\s*', '') + ' (' + $os.Version + ')' } else { '' })
      timezone = $(if ($iana) { $iana } elseif ($tz) { $tz.Id } else { '' })
      timezoneAlt = $(if ($iana -and $tz) { $tz.Id } else { '' })
    }
    usb = @(Get-Usb); displays = @(Get-Displays); processes = $procs; apps = @(Get-Apps); services = $services
    remote = [ordered]@{ rdpEnabled = [bool]$rdp; sshServerEnabled = [bool]$sshd; remoteSessions = @(Get-RemoteSessions) }
    network = [ordered]@{ listening = $listening }
    aiConfigs = @(Get-AiConfigs)
  }
}

# ---------------- main ----------------

function Write-Utf8([string]$path, [string]$text) {
  $dir = Split-Path -Parent $path
  if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  [IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
}

try {
  $sig = $SignaturesJson | ConvertFrom-Json
  if ($Version) { Write-Output ('GhostRisk Sweep ' + $GhostRiskVersion + ' (signatures ' + $sig.version + ')'); exit 0 }
  $options = @{ allow = @($Allow | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }); expectedTimezones = @($ExpectedTimezone | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }); scannedAt = $env:GHOSTRISK_SCANNED_AT }
  if ($Config -and (Test-Path -LiteralPath $Config -PathType Leaf)) {
    try { $cfg = ConvertFrom-Jsonc ([IO.File]::ReadAllText($Config)) } catch { Write-Error ('Settings file ' + $Config + ' is not valid JSON.'); exit 3 }
    $options.allow += @(As-Array $cfg.allow)
    $options.expectedTimezones += @(As-Array $cfg.expectedTimezones)
    if (-not $Json -and $cfg.jsonReport) { $Json = [string]$cfg.jsonReport }
  }
  if ($ObservationsFile) { $obs = [IO.File]::ReadAllText($ObservationsFile) | ConvertFrom-Json } else { $obs = Get-Observations }
  if ($DumpObservations) { Write-Utf8 $DumpObservations ($obs | ConvertTo-Json -Depth 30) }
  $report = Invoke-Analysis $obs $sig $options
  $reportJson = $report | ConvertTo-Json -Depth 30
  if ($Json) { Write-Utf8 $Json $reportJson }
  $isAdmin = Try-Run { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } $false
  if (-not $NoSave -and -not $ObservationsFile -and $isAdmin) { Try-Run { Write-Utf8 (Join-Path $env:ProgramData 'GhostRisk\last-report.json') $reportJson } $null | Out-Null }
  $text = Format-Report $report
  if ($Quiet) { $text = (($text -split "`n")[3..4]) -join "`n" }
  if ($Summary -or $Remediation) { $text = Format-Summary $report }
  Write-Output $text
  if ($Remediation) { if ($report.status -eq 'clean') { exit 0 } else { exit 1 } }
  if ($report.status -eq 'investigate') { exit 2 } elseif ($report.status -eq 'look') { exit 1 } else { exit 0 }
} catch {
  Write-Output ('GhostRisk Sweep could not complete the scan: ' + $_.Exception.Message)
  exit 3
}
