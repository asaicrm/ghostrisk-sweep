#!/bin/bash
# GhostRisk Sweep for macOS __VERSION__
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
__PAYLOAD__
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
