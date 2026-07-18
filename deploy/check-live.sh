#!/usr/bin/env bash
# Confirm the running deployment actually contains a given fix.
#   bash deploy/check-live.sh            # against localhost
#   bash deploy/check-live.sh 8.231.115.48 analyst:password
set -uo pipefail
HOST=${1:-localhost}
AUTH=${2:-}
CURL=(curl -fsS); [[ -n $AUTH ]] && CURL+=(-u "$AUTH")

echo
echo "Checking $HOST"
"${CURL[@]}" "http://$HOST/api/health" || { echo "  unreachable"; exit 1; }
echo

# Image freshness: a container created before the image was built is running old
# code. This is exactly what `docker restart` after `docker build` produces.
if command -v docker &>/dev/null && sudo docker ps --format '{{.Names}}' 2>/dev/null | grep -qx redactor; then
  C=$(sudo docker inspect -f '{{.Created}}' redactor)
  I=$(sudo docker inspect -f '{{.Created}}' "$(sudo docker inspect -f '{{.Image}}' redactor)")
  echo "  container created : $C"
  echo "  image built       : $I"
  if [[ "$C" < "$I" ]]; then
    echo
    echo "  *** The container predates the image. It is running OLD code."
    echo "      'docker restart' does not adopt a rebuilt image."
    echo "      Fix:  sudo bash deploy/redeploy.sh"
    exit 2
  fi
  echo "  OK — container is newer than the image it runs"
fi
echo
