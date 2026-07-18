#!/usr/bin/env bash
#
# Redaction Bench — one-shot installer for a fresh Ubuntu VM.
#
#   sudo bash deploy/install.sh
#
# Installs into /opt/redactor, creates a service account, registers a systemd
# unit and puts nginx in front on port 80. Idempotent: safe to re-run.
set -euo pipefail

APP_DIR=/opt/redactor
APP_USER=redactor
PY=python3
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log(){ printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }

[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }

# spaCy ships wheels for CPython 3.9-3.13. Ubuntu 26.04 defaults to 3.14, and the
# deadsnakes PPA does not publish for "resolute" yet, so neither the system
# interpreter nor a PPA can supply a usable Python. Standalone CPython builds
# solve this without depending on any distro repository: they are prebuilt,
# relocatable, and include venv and pip.
PYVER=$($PY -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || echo 0.0)
PYMAJ=${PYVER%%.*}; PYMIN=${PYVER#*.}

if (( PYMAJ != 3 || PYMIN > 13 || PYMIN < 9 )); then
  log "System Python is $PYVER; spaCy needs 3.9-3.13. Getting a supported one."

  # Clean up the deadsnakes PPA if an earlier run added it — it has no packages
  # for this release and leaves apt emitting 404s on every update.
  rm -f /etc/apt/sources.list.d/deadsnakes*.list \
        /etc/apt/sources.list.d/deadsnakes*.sources 2>/dev/null || true

  # (a) An already-installed supported interpreter?
  for cand in python3.13 python3.12 python3.11 python3.10; do
    if command -v $cand &>/dev/null; then PY=$(command -v $cand); break; fi
  done

  # (b) Otherwise fetch a standalone build via uv.
  if [[ $(basename "$PY") == python3 ]]; then
    if ! command -v uv &>/dev/null; then
      echo "  installing uv"
      curl -LsSf https://astral.sh/uv/install.sh | \
        env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh >/dev/null 2>&1 || true
      command -v uv &>/dev/null || export PATH="/root/.local/bin:$PATH"
    fi
    if command -v uv &>/dev/null; then
      echo "  downloading CPython 3.12 (standalone build, no distro packages involved)"
      uv python install 3.12 >/dev/null 2>&1 || true
      CAND=$(uv python find 3.12 2>/dev/null || true)
      [[ -x "$CAND" ]] && PY="$CAND"
    fi
  fi

  # (c) Last resort: pull the tarball directly.
  if [[ $(basename "$PY") == python3 ]]; then
    echo "  uv unavailable; downloading python-build-standalone directly"
    TARBALL=https://github.com/astral-sh/python-build-standalone/releases/download/20241016/cpython-3.12.7%2B20241016-x86_64-unknown-linux-gnu-install_only.tar.gz
    mkdir -p /opt/python312
    curl -fsSL "$TARBALL" | tar -xz -C /opt/python312 --strip-components=1
    [[ -x /opt/python312/bin/python3 ]] && PY=/opt/python312/bin/python3
  fi

  NEW=$($PY -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || echo 0.0)
  if [[ ${NEW%%.*} != 3 || ${NEW#*.} -gt 13 ]]; then
    echo
    echo "  Could not obtain a Python between 3.9 and 3.13."
    echo "  Use the container path instead, which pins its own interpreter:"
    echo "      sudo apt-get install -y docker.io"
    echo "      sudo docker build -t redaction-bench -f deploy/Dockerfile ."
    echo "      sudo docker run -d --restart=always -p 80:8000 \\"
    echo "           -e REDACTOR_WORKERS=8 -e REDACTOR_KEY_HEX=\$(head -c 32 /dev/urandom | xxd -p -c 64) \\"
    echo "           --name redactor redaction-bench"
    exit 1
  fi
  echo "  using $PY ($($PY -V 2>&1))"
fi

log "Creating service user and directories"
id -u "$APP_USER" &>/dev/null || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$APP_USER"
mkdir -p "$APP_DIR" /var/lib/redactor/jobs
if [[ "$SRC" != "$APP_DIR" ]]; then
  # -T treats the destination as the directory itself, so re-running replaces the
  # tree instead of nesting a copy inside it.
  for d in redactor server web policy tests gold deploy; do
    [[ -d "$SRC/$d" ]] && { rm -rf "${APP_DIR:?}/$d"; cp -rT "$SRC/$d" "$APP_DIR/$d"; }
  done
  for f in README.md EVALUATION_REPORT.md DEPLOY.md requirements.txt holdout.py; do
    [[ -f "$SRC/$f" ]] && cp "$SRC/$f" "$APP_DIR/$f"
  done
fi
chown -R "$APP_USER:$APP_USER" "$APP_DIR" /var/lib/redactor

log "Building virtualenv"
$PY -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip wheel
"$APP_DIR/venv/bin/pip" install --quiet \
  lxml pyyaml phonenumbers spacy \
  fastapi "uvicorn[standard]" python-multipart pytest

log "Installing the NER model (en_core_web_md — no fallback tier is used)"
"$APP_DIR/venv/bin/pip" install --quiet \
  https://github.com/explosion/spacy-models/releases/download/en_core_web_md-3.8.0/en_core_web_md-3.8.0-py3-none-any.whl
"$APP_DIR/venv/bin/python" -c "import spacy; spacy.load('en_core_web_md'); print('  model OK')"

log "Generating a persistent surrogate key"
KEY_FILE=/etc/redactor.key
if [[ ! -f $KEY_FILE ]]; then
  head -c 32 /dev/urandom | xxd -p -c 64 > $KEY_FILE
  chmod 600 $KEY_FILE; chown "$APP_USER:$APP_USER" $KEY_FILE
  echo "  wrote $KEY_FILE (keep it: it is what makes aliases reproducible)"
else
  echo "  reusing existing $KEY_FILE"
fi

log "Installing systemd unit"
CORES=$(nproc)
WORKERS=$(( CORES > 8 ? 8 : (CORES > 1 ? CORES - 1 : 1) ))
sed -e "s|@APP_DIR@|$APP_DIR|g" -e "s|@APP_USER@|$APP_USER|g" -e "s|@WORKERS@|$WORKERS|g" \
    "$SRC/deploy/redactor.service" > /etc/systemd/system/redactor.service
systemctl daemon-reload
systemctl enable redactor
systemctl restart redactor

log "Configuring nginx"
cp "$SRC/deploy/nginx.conf" /etc/nginx/sites-available/redactor
ln -sf /etc/nginx/sites-available/redactor /etc/nginx/sites-enabled/redactor
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl restart nginx

log "Waiting for the service"
for i in $(seq 1 40); do
  if curl -fsS localhost:8000/api/health >/dev/null 2>&1; then break; fi
  sleep 1
done

echo
curl -fsS localhost/api/health && echo
IP=$(curl -fsS -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip 2>/dev/null || echo "<vm-ip>")
cat <<EOF

  Redaction Bench is running.

    Open        http://$IP/
    Health      http://$IP/api/health
    Logs        journalctl -u redactor -f
    Restart     systemctl restart redactor
    Workers     $WORKERS concurrent documents (${CORES} vCPU detected)

  The surrogate key lives at $KEY_FILE. Same key means the same person gets the
  same alias across every document you process. Back it up; rotating it produces
  a fresh, unrelated set of aliases.

EOF
