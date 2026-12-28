#!/usr/bin/env bash
# =============================================================================
# Project-Malaria — Portable macOS LaunchAgent Installer for Control Plane &
# Computer Use Host Bridge (:8010)
# =============================================================================
# • Dynamic path detection (works on any Mac / username after `git clone`)
# • Runs control_plane.py directly under macOS `launchd`, so Screen Recording &
#   Accessibility permissions bind cleanly to `Python` (never Antigravity/IDE)
# • Auto-starts on login and stays alive automatically
#
# Usage:
#   ./install-host-bridge.command              # install / refresh and start
#   ./install-host-bridge.command --quiet      # non-interactive (called by start.command)
#   ./install-host-bridge.command --uninstall  # stop and remove LaunchAgent
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PIPELINE="$(cd "$HERE/.." && pwd)"
# Keep LaunchAgent logs outside TCC-protected folders (~/Desktop, ~/Documents, ~/Downloads)
# so macOS launchd/xpcproxy never fails with exit(78) EPERM when the repo lives on Desktop.
LOG_DIR="$HOME/Library/Logs/Project-Malaria"
LABEL="com.projectmalaria.control-plane"
PLIST_DIR="$HOME/Library/LaunchAgents"
PLIST="$PLIST_DIR/${LABEL}.plist"
UID_NUM="$(id -u)"
QUIET=0
UNINSTALL=0

for arg in "$@"; do
  case "$arg" in
    --quiet|-q) QUIET=1 ;;
    --uninstall) UNINSTALL=1 ;;
  esac
done

log() {
  if [ "$QUIET" -eq 0 ]; then
    echo "$@"
  fi
}

if [ "$UNINSTALL" -eq 1 ]; then
  launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
  rm -f "$PLIST"
  log "[OK] ถอด LaunchAgent ${LABEL} ออกแล้ว"
  exit 0
fi

if [ "$(uname -s)" != "Darwin" ]; then
  log "[SKIP] สคริปต์นี้ใช้สำหรับ macOS เท่านั้น"
  exit 0
fi

# Resolve best python3 binary dynamically (Homebrew first, then system PATH)
PYTHON_BIN=""
for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON_BIN="$cand"
    break
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "[ERROR] ไม่พบ python3 บนเครื่องนี้" >&2
  exit 1
fi

mkdir -p "$LOG_DIR" "$PLIST_DIR"

# Stop any ad-hoc control_plane.py process (e.g. launched from IDE/Terminal) before handing off to launchd
launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
EXISTING_PIDS="$(lsof -sTCP:LISTEN -ti :"${CONTROL_PORT:-8010}" 2>/dev/null || true)"
if [ -n "$EXISTING_PIDS" ]; then
  # shellcheck disable=SC2086
  kill $EXISTING_PIDS 2>/dev/null || true
  sleep 0.6
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${PYTHON_BIN}</string>
    <string>${PIPELINE}/control_plane.py</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${HOME}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/Applications/Docker.app/Contents/Resources/bin</string>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/control-plane.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/control-plane.log</string>
</dict>
</plist>
EOF

launchctl bootstrap "gui/${UID_NUM}" "$PLIST"
launchctl kickstart -k "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true

log "[OK] ติดตั้งและสตาร์ท LaunchAgent ${LABEL} เรียบร้อย"
log "     Python : ${PYTHON_BIN}"
log "     Script : ${PIPELINE}/control_plane.py"
log "     Plist  : ${PLIST}"
log "     (สิทธิ์ macOS Screen Recording / Accessibility จะผูกกับ Python โดยตรง และเริ่มอัตโนมัติเมื่อเปิดเครื่อง)"
