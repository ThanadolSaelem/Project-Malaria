#!/usr/bin/env bash
# =============================================================================
# "ปุ่มปิดครบชุด" บน Mac — ปิดทั้ง Docker Stack และ Host Services (:8010, :8005, :8090-:8093)
# ปลอดภัย: ปิดเฉพาะ process ที่ LISTEN บนพอร์ตเป้าหมายเท่านั้น ไม่ยุ่งกับ Docker Desktop client FDs
# =============================================================================
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PIPELINE="$(cd "$HERE/.." && pwd)"

echo "════════════════════════════════════════════════════════════"
echo "  Project-Malaria — ปิดทุก Service (Docker + Host Native)"
echo "════════════════════════════════════════════════════════════"

stop_listen_port() {
  local port="$1" label="$2"
  local pids
  pids="$(lsof -sTCP:LISTEN -ti :"$port" 2>/dev/null || true)"
  if [ -z "$pids" ]; then
    echo "  • ${label} (:${port}) ไม่ได้ทำงานอยู่"
    return
  fi
  echo "  … กำลังปิด ${label} (:${port} PID: $(echo "$pids" | tr '\n' ' '))"
  # shellcheck disable=SC2086
  kill $pids 2>/dev/null || true
  for _ in $(seq 1 10); do
    [ -z "$(lsof -sTCP:LISTEN -ti :"$port" 2>/dev/null || true)" ] && break
    sleep 0.5
  done
  pids="$(lsof -sTCP:LISTEN -ti :"$port" 2>/dev/null || true)"
  if [ -n "$pids" ]; then
    # shellcheck disable=SC2086
    kill -9 $pids 2>/dev/null || true
  fi
  echo "  [OK] ปิด ${label} (:${port}) แล้ว"
}

echo "[1/3] ปิด Docker Compose Full Stack…"
if cd "$PIPELINE" 2>/dev/null && docker info >/dev/null 2>&1; then
  docker compose -f docker-compose.yml -f docker-compose.mac.yml -f docker-compose.rust.yml --profile full down
else
  echo "  [WARN] ข้าม docker compose down (Docker Desktop ไม่พร้อม)"
fi

echo "[2/3] ปิด Host Services (:8010, :8005), Floating Overlay และ LAN IP Watcher…"
if [ "$(uname -s)" = "Darwin" ]; then
  launchctl bootout "gui/$(id -u)/com.projectmalaria.control-plane" 2>/dev/null || true
  pkill -f "Project-Malaria/MalariaOverlay" 2>/dev/null || true
fi
stop_listen_port "${CONTROL_PORT:-8010}" "Model Studio API (control_plane.py)"
stop_listen_port "${WATCH_PORT:-8005}"   "Observer Dashboard (summarize-watch.py)"

WATCH_PID_FILE="$HERE/logs/lan-ip-watch.pid"
if [ -f "$WATCH_PID_FILE" ]; then
  wpid="$(cat "$WATCH_PID_FILE" 2>/dev/null || true)"
  if [ -n "$wpid" ] && kill -0 "$wpid" 2>/dev/null; then
    kill "$wpid" 2>/dev/null || true
    echo "  [OK] ปิด LAN IP watcher (PID $wpid) แล้ว"
  fi
  rm -f "$WATCH_PID_FILE"
fi

echo "[3/3] ปิด Local GGUF Models (:8090–:8093)…"
stop_listen_port "${LLAMA_PORT:-8090}"            "Orchestrator"
stop_listen_port "${LLAMA_PORT_SPECIALIST:-8091}" "Cyber-Model"
stop_listen_port "${LLAMA_PORT_SUMMARIZER:-8092}" "Summarizer"
stop_listen_port "${LLAMA_PORT_VISION:-8093}"     "Vision"

echo ""
echo "════════════════════════════════════════════════════════════"
echo "  ปิด Project-Malaria ครบทุกส่วนแล้ว"
echo "════════════════════════════════════════════════════════════"
