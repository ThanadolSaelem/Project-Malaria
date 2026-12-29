#!/usr/bin/env bash
# =============================================================================
# Project-Malaria — Portable macOS LaunchAgent & App Wrapper Installer for
# Control Plane & Computer Use Host Bridge (:8010)
# =============================================================================
# • Dynamic path detection (works on any Mac / username after `git clone`)
# • Builds a lightweight native macOS app bundle (`~/Applications/Malaria Host Bridge.app`)
#   so macOS Privacy & Security (Screen Recording & Accessibility) shows
#   "Malaria Host Bridge" cleanly instead of raw Python or an IDE
# • Caches the binary hash so re-running never re-signs or resets macOS TCC grants
# • Runs directly under macOS `launchd` (auto-starts on login, KeepAlive=true)
#
# Usage:
#   ./install-host-bridge.command              # install / refresh and start
#   ./install-host-bridge.command --quiet      # non-interactive (called by start.command)
#   ./install-host-bridge.command --uninstall  # stop and remove LaunchAgent + app bundle
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PIPELINE="$(cd "$HERE/.." && pwd)"
# Keep LaunchAgent logs outside TCC-protected folders (~/Desktop, ~/Documents, ~/Downloads)
# so macOS launchd/xpcproxy never fails with exit(78) EPERM when the repo lives on Desktop.
LOG_DIR="$HOME/Library/Logs/Project-Malaria"
LABEL="com.projectmalaria.control-plane"
BUNDLE_ID="com.projectmalaria.host-bridge"
APP_NAME="Malaria Host Bridge"
APP_DIR="$HOME/Applications/${APP_NAME}.app"
APP_BIN="$APP_DIR/Contents/MacOS/MalariaHostBridge"
APP_HASH_FILE="$APP_DIR/Contents/.launcher-version"
LAUNCHER_VERSION="v1"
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
  pkill -f "Project-Malaria/MalariaOverlay" 2>/dev/null || true
  rm -f "$PLIST"
  rm -rf "$APP_DIR" "$HOME/Library/Application Support/Project-Malaria/MalariaOverlay" "$HOME/Library/Application Support/Project-Malaria/.overlay-src.sha256"
  log "[OK] ถอด LaunchAgent ${LABEL}, ${APP_NAME}.app และ Overlay ออกแล้ว"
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

mkdir -p "$LOG_DIR" "$PLIST_DIR" "$HOME/Applications"

# Build lightweight native .app wrapper once (never re-sign needlessly so TCC grants persist!)
USE_APP_WRAPPER=0
if command -v clang >/dev/null 2>&1; then
  NEED_BUILD=0
  if [ ! -x "$APP_BIN" ] || [ ! -f "$APP_HASH_FILE" ] || [ "$(cat "$APP_HASH_FILE" 2>/dev/null || true)" != "$LAUNCHER_VERSION" ]; then
    NEED_BUILD=1
  fi
  if [ "$NEED_BUILD" -eq 1 ]; then
    mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
    cat > "$APP_DIR/Contents/Info.plist" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>${APP_NAME}</string>
  <key>CFBundleDisplayName</key>
  <string>${APP_NAME}</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleVersion</key>
  <string>1.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundleExecutable</key>
  <string>MalariaHostBridge</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSScreenCaptureUsageDescription</key>
  <string>Project-Malaria Host Bridge captures the screen so Computer Use can view and assist with macOS applications.</string>
</dict>
</plist>
PLISTEOF

    TMP_SRC="$(mktemp /tmp/malaria_host_bridge.XXXXXX.c)"
    cat > "$TMP_SRC" <<'CEOF'
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile pid_t g_child = -1;

static void forward_sig(int sig) {
    if (g_child > 0) {
        kill(g_child, sig);
    }
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: MalariaHostBridge <python3> <script.py> [args...]\n");
        return 2;
    }
    signal(SIGTERM, forward_sig);
    signal(SIGINT, forward_sig);
    signal(SIGHUP, forward_sig);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        execv(argv[1], &argv[1]);
        perror("execv");
        _exit(127);
    }
    g_child = pid;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        /* retry on EINTR */
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 0;
}
CEOF
    if clang -O2 -Wall -o "$APP_BIN" "$TMP_SRC" 2>/dev/null; then
      chmod +x "$APP_BIN"
      codesign --force --deep --sign - --identifier "$BUNDLE_ID" "$APP_DIR" >/dev/null 2>&1 || true
      echo "$LAUNCHER_VERSION" > "$APP_HASH_FILE"
      # Register bundle with LaunchServices so macOS System Settings displays its name cleanly
      /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_DIR" >/dev/null 2>&1 || true
      USE_APP_WRAPPER=1
    fi
    rm -f "$TMP_SRC"
  else
    USE_APP_WRAPPER=1
  fi
fi

# Build standalone Native SwiftUI Floating Overlay binary outside Malaria Host Bridge.app
# (keeps Malaria Host Bridge.app's codesign hash untouched so existing macOS TCC grants never reset!)
OVERLAY_SRC="$HERE/overlay/MalariaOverlay.swift"
OVERLAY_SUPPORT_DIR="$HOME/Library/Application Support/Project-Malaria"
OVERLAY_BIN="$OVERLAY_SUPPORT_DIR/MalariaOverlay"
OVERLAY_HASH_FILE="$OVERLAY_SUPPORT_DIR/.overlay-src.sha256"
if [ -f "$OVERLAY_SRC" ] && command -v swiftc >/dev/null 2>&1; then
  mkdir -p "$OVERLAY_SUPPORT_DIR"
  CUR_SHA="$(shasum -a 256 "$OVERLAY_SRC" | awk '{print $1}')"
  PREV_SHA="$(cat "$OVERLAY_HASH_FILE" 2>/dev/null || true)"
  if [ ! -x "$OVERLAY_BIN" ] || [ "$CUR_SHA" != "$PREV_SHA" ]; then
    log "     … กำลังคอมไพล์ Native macOS Floating Overlay (SwiftUI + AppKit)…"
    pkill -f "Project-Malaria/MalariaOverlay" 2>/dev/null || true
    if swiftc -O -framework AppKit -framework SwiftUI "$OVERLAY_SRC" -o "${OVERLAY_BIN}.tmp" 2>/dev/null; then
      mv -f "${OVERLAY_BIN}.tmp" "$OVERLAY_BIN"
      chmod +x "$OVERLAY_BIN"
      echo "$CUR_SHA" > "$OVERLAY_HASH_FILE"
      log "     [OK] คอมไพล์ MalariaOverlay เรียบร้อย (${OVERLAY_BIN})"
    else
      rm -f "${OVERLAY_BIN}.tmp"
      log "     [WARN] คอมไพล์ MalariaOverlay ไม่สำเร็จ (Host Bridge ยังทำงานได้ตามปกติ)"
    fi
  fi
fi

# Stop any ad-hoc control_plane.py / MalariaOverlay process before handing off to launchd
pkill -f "Project-Malaria/MalariaOverlay" 2>/dev/null || true
launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
EXISTING_PIDS="$(lsof -sTCP:LISTEN -ti :"${CONTROL_PORT:-8010}" 2>/dev/null || true)"
if [ -n "$EXISTING_PIDS" ]; then
  # shellcheck disable=SC2086
  kill $EXISTING_PIDS 2>/dev/null || true
  sleep 0.6
fi

if [ "$USE_APP_WRAPPER" -eq 1 ]; then
  PROG_ARGS=$(cat <<ARGSEOF
    <string>${APP_BIN}</string>
    <string>${PYTHON_BIN}</string>
    <string>${PIPELINE}/control_plane.py</string>
ARGSEOF
)
  BUNDLE_XML=$(cat <<BEOF
  <key>AssociatedBundleIdentifiers</key>
  <array>
    <string>${BUNDLE_ID}</string>
  </array>
BEOF
)
  APP_LABEL="${APP_NAME}"
else
  PROG_ARGS=$(cat <<ARGSEOF
    <string>${PYTHON_BIN}</string>
    <string>${PIPELINE}/control_plane.py</string>
ARGSEOF
)
  BUNDLE_XML=""
  APP_LABEL="Python"
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
${BUNDLE_XML}
  <key>ProgramArguments</key>
  <array>
${PROG_ARGS}
  </array>
  <key>WorkingDirectory</key>
  <string>${HOME}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/Applications/Docker.app/Contents/Resources/bin</string>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
    <key>MALARIA_HOST_APP_NAME</key>
    <string>${APP_LABEL}</string>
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
log "     App    : ${APP_LABEL} (${APP_DIR})"
log "     Python : ${PYTHON_BIN}"
log "     Script : ${PIPELINE}/control_plane.py"
log "     Plist  : ${PLIST}"
log "     (สิทธิ์ macOS Screen Recording / Accessibility จะขึ้นชื่อ \"${APP_LABEL}\" และเริ่มอัตโนมัติเมื่อเปิดเครื่อง)"
