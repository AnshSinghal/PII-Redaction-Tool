#!/usr/bin/env bash
#
# Container install. Use this when the host has no Python between 3.9 and 3.13 —
# the image pins its own 3.12, so the host's interpreter is irrelevant.
#
#   sudo bash deploy/install-docker.sh
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log(){ printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }

log "Installing Docker"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends docker.io curl xxd
systemctl enable --now docker

log "Creating the persistent surrogate key"
KEY_FILE=/etc/redactor.key
[[ -f $KEY_FILE ]] || { head -c 32 /dev/urandom | xxd -p -c 64 > $KEY_FILE; chmod 600 $KEY_FILE; }
KEY=$(tr -d '\n' < $KEY_FILE)
echo "  $KEY_FILE"

log "Building the image (3-6 min: installs spaCy and the 55 MB model)"
cd "$SRC"
docker build -q -t redaction-bench:1.0 -f deploy/Dockerfile . | tail -1

log "Starting the container"
CORES=$(nproc); WORKERS=$(( CORES > 8 ? 8 : (CORES > 1 ? CORES - 1 : 1) ))
docker rm -f redactor 2>/dev/null || true
docker run -d --name redactor --restart=always \
  -p 80:8000 \
  -e REDACTOR_WORKERS="$WORKERS" \
  -e REDACTOR_MAX_UPLOAD_MB=64 \
  -e REDACTOR_KEY_HEX="$KEY" \
  --memory=48g --tmpfs /tmp/redactor:size=8g \
  redaction-bench:1.0

log "Waiting for it to come up"
for i in $(seq 1 90); do
  curl -fsS localhost/api/health >/dev/null 2>&1 && break
  sleep 2
done

echo
curl -fsS localhost/api/health && echo
IP=$(curl -fsS -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip 2>/dev/null || echo "<vm-ip>")
cat <<TXT

  Redaction Bench is running in Docker.

    Open      http://$IP/
    Logs      docker logs -f redactor
    Restart   docker restart redactor
    Rebuild   cd $SRC && sudo bash deploy/install-docker.sh
    Workers   $WORKERS concurrent documents ($CORES vCPU)

  Key: $KEY_FILE — back it up. Same key means the same person gets the same
  alias across every document. Losing it changes every future alias.

TXT
