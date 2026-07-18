#!/usr/bin/env bash
#
# Apply a code change to a running deployment.
#
# `docker restart` does NOT pick up a rebuilt image — it restarts the existing
# container, which stays pinned to the image ID it was created from. The
# container must be removed and recreated. This script does that, preserving the
# surrogate key and worker count so aliases stay consistent across the update.
#
#   sudo bash deploy/redeploy.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log(){ printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }

if systemctl is-active --quiet redactor 2>/dev/null; then
  log "Native deployment — syncing code and restarting"
  for d in redactor server web policy tests gold deploy; do
    [[ -d "$SRC/$d" ]] && { rm -rf "/opt/redactor/$d"; cp -rT "$SRC/$d" "/opt/redactor/$d"; }
  done
  chown -R redactor:redactor /opt/redactor
  systemctl restart redactor
else
  log "Docker deployment — rebuilding and recreating the container"
  PORT=$(docker port redactor 8000 2>/dev/null | head -1)
  KEY=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' redactor 2>/dev/null \
        | sed -n 's/^REDACTOR_KEY_HEX=//p' | head -1)
  WORKERS=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' redactor 2>/dev/null \
        | sed -n 's/^REDACTOR_WORKERS=//p' | head -1)
  [[ -n "${KEY:-}" ]] || KEY=$(cat /etc/redactor.key 2>/dev/null || head -c 32 /dev/urandom | xxd -p -c 64)
  [[ -n "${WORKERS:-}" ]] || WORKERS=8
  # Keep whatever binding is in use: 127.0.0.1:8000 if hardened, else 0.0.0.0:80.
  BIND="-p 80:8000"; [[ "${PORT:-}" == 127.0.0.1:* ]] && BIND="-p 127.0.0.1:8000:8000"
  echo "  preserving key ${KEY:0:8}…  workers=$WORKERS  binding='$BIND'"

  cd "$SRC"
  docker build -t redaction-bench:1.0 -f deploy/Dockerfile .
  docker rm -f redactor >/dev/null 2>&1 || true
  docker run -d --name redactor --restart=always $BIND \
    -e REDACTOR_WORKERS="$WORKERS" -e REDACTOR_MAX_UPLOAD_MB=64 \
    -e REDACTOR_KEY_HEX="$KEY" \
    --memory=48g --tmpfs /tmp/redactor:size=8g redaction-bench:1.0 >/dev/null
fi

log "Waiting for the service"
for i in $(seq 1 60); do
  curl -fsS localhost:8000/api/health >/dev/null 2>&1 && break
  curl -fsS localhost/api/health      >/dev/null 2>&1 && break
  sleep 2
done
curl -fsS localhost:8000/api/health 2>/dev/null || curl -fsS localhost/api/health 2>/dev/null || true
echo
log "Live. Re-upload your document to confirm the change took effect."
