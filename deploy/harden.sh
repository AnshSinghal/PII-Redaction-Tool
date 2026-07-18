#!/usr/bin/env bash
#
# Lock down a publicly exposed instance. Works with either deployment shape:
#
#   native  — systemd unit on :8000, nginx already in front on :80
#   docker  — container publishing :80 directly, no nginx present
#
# The docker case needs more than a config edit: the container is republished on
# 127.0.0.1:8000 and nginx is installed in front of it, so there is somewhere to
# put authentication and rate limits at all.
#
#   sudo bash deploy/harden.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
log(){ printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
die(){ printf '\n\033[1;31mFAILED:\033[0m %s\n' "$*"; exit 1; }

# ---------------------------------------------------------------- detect shape
MODE=none
if systemctl is-active --quiet redactor 2>/dev/null; then
  MODE=native
elif command -v docker &>/dev/null && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx redactor; then
  MODE=docker
fi
[[ $MODE == none ]] && die "No running 'redactor' service or container found."
log "Detected a $MODE deployment"

# ------------------------------------------------------- put nginx in front
log "Installing nginx"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends nginx apache2-utils curl

if [[ $MODE == docker ]]; then
  log "Rebinding the container to localhost so nginx owns port 80"
  # Published on 0.0.0.0:80 the container is reachable directly, and nginx could
  # never intercept it. Recreate it bound to the loopback instead.
  IMAGE=$(docker inspect -f '{{.Config.Image}}' redactor)
  KEY=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' redactor \
        | sed -n 's/^REDACTOR_KEY_HEX=//p' | head -1)
  WORKERS=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' redactor \
        | sed -n 's/^REDACTOR_WORKERS=//p' | head -1)
  [[ -n "$KEY" ]] || KEY=$(cat /etc/redactor.key 2>/dev/null || head -c 32 /dev/urandom | xxd -p -c 64)
  [[ -n "$WORKERS" ]] || WORKERS=8
  echo "  image=$IMAGE workers=$WORKERS key=${KEY:0:8}…"
  docker rm -f redactor >/dev/null
  docker run -d --name redactor --restart=always \
    -p 127.0.0.1:8000:8000 \
    -e REDACTOR_WORKERS="$WORKERS" -e REDACTOR_MAX_UPLOAD_MB=64 \
    -e REDACTOR_KEY_HEX="$KEY" \
    --memory=48g --tmpfs /tmp/redactor:size=8g "$IMAGE" >/dev/null
  echo "  container now on 127.0.0.1:8000"
fi

# ------------------------------------------------------------------ password
log "Setting a password"
mkdir -p /etc/nginx
if [[ -f /etc/nginx/.htpasswd ]]; then
  echo "  /etc/nginx/.htpasswd already exists — leaving it alone"
else
  PASS=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 20 || true)
  htpasswd -bc /etc/nginx/.htpasswd analyst "$PASS" \
    || die "htpasswd could not write /etc/nginx/.htpasswd"
  echo
  echo "    user: analyst"
  echo "    pass: $PASS"
  echo
  echo "    ^ save this now. It is hashed into .htpasswd and stored nowhere else."
fi

# ------------------------------------------------------------- nginx config
log "Writing the nginx site"
cat > /etc/nginx/conf.d/redactor-limits.conf <<'NGX'
limit_req_zone $binary_remote_addr zone=redact:10m rate=6r/m;
limit_req_zone $binary_remote_addr zone=general:10m rate=60r/m;
limit_conn_zone $binary_remote_addr zone=conn:10m;
NGX

cat > /etc/nginx/sites-available/redactor <<'NGX'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    client_max_body_size 64M;
    client_body_timeout 300s;
    proxy_request_buffering off;
    proxy_http_version 1.1;

    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header Referrer-Policy no-referrer always;
    server_tokens off;

    # Scanners hit this host constantly looking for PHP, phpunit and the Docker
    # API. None of these paths exist; 444 closes the connection without a
    # response, which is cheaper than a 404 and slows the scanners down.
    location ~* \.(php|asp|aspx|jsp|cgi|env)$ { return 444; }
    location ~* /(vendor|phpunit|cgi-bin|containers|\.git|\.env|wp-admin|wp-includes|actuator) { return 444; }

    location = /api/health {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }

    location = /api/redact {
        limit_req zone=redact burst=3 nodelay;
        limit_conn conn 4;
        auth_basic "Redaction Bench";
        auth_basic_user_file /etc/nginx/.htpasswd;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }

    location / {
        limit_req zone=general burst=20 nodelay;
        auth_basic "Redaction Bench";
        auth_basic_user_file /etc/nginx/.htpasswd;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
    }
}
NGX
mkdir -p /etc/nginx/sites-enabled
ln -sf /etc/nginx/sites-available/redactor /etc/nginx/sites-enabled/redactor
rm -f /etc/nginx/sites-enabled/default
nginx -t || die "nginx config rejected"
systemctl enable nginx >/dev/null 2>&1 || true
systemctl restart nginx

# ---------------------------------------------------------------- verify
log "Verifying"
sleep 3
code=$(curl -s -o /dev/null -w '%{http_code}' localhost/ || echo 000)
[[ $code == 401 ]] && echo "  OK   / requires a password (401)" \
                   || echo "  WARN / returned $code, expected 401"
curl -fsS localhost/api/health >/dev/null 2>&1 \
  && echo "  OK   /api/health reachable" || echo "  WARN health check failed"
code=$(curl -s -o /dev/null -w '%{http_code}' localhost/vendor/phpunit/x.php || echo 000)
[[ $code == 000 ]] && echo "  OK   scanner paths dropped" || echo "  note scanner path returned $code"

IP=$(curl -fsS -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip 2>/dev/null || echo "<vm-ip>")
cat <<TXT

  Hardened. Open http://$IP/ and log in as 'analyst'.

  Still true, and worth deciding about before real documents:
    * Plain HTTP — the password and every uploaded document cross the wire in
      clear text. Basic auth over HTTP is barely better than none.
      Fix properly: point a domain here, then  sudo certbot --nginx -d your.domain
      Or avoid exposure entirely:
        gcloud compute ssh ai-mesh-firewall --zone asia-south1-c -- -L 8080:localhost:80

TXT
