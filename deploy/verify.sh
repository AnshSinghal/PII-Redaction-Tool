#!/usr/bin/env bash
# Post-install check. Run on the VM: sudo bash /opt/redactor/deploy/verify.sh
set -uo pipefail
ok(){ printf '  \033[0;32mOK\033[0m  %s\n' "$*"; }
bad(){ printf '  \033[0;31mFAIL\033[0m %s\n' "$*"; FAILED=1; }
FAILED=0
echo
echo "Redaction Bench — post-install check"
echo

systemctl is-active --quiet redactor && ok "redactor service running" || bad "redactor service not running (journalctl -u redactor -n 50)"
systemctl is-active --quiet nginx    && ok "nginx running"            || bad "nginx not running (nginx -t)"

H=$(curl -fsS localhost:8000/api/health 2>/dev/null) && ok "app responds on :8000" || bad "app not responding on :8000"
curl -fsS localhost/api/health >/dev/null 2>&1 && ok "nginx proxies :80 -> :8000" || bad "nginx not proxying"
curl -fsS -o /dev/null localhost/ && ok "frontend served at /" || bad "frontend not served"

if [[ -n "${H:-}" ]]; then
  MODEL=$(echo "$H" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("active_model") or "")' 2>/dev/null)
  WORKERS=$(echo "$H" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("workers"))' 2>/dev/null)
  [[ $MODEL == en_core_web_md ]] && ok "NER model: $MODEL (full accuracy tier)" \
                                 || bad "NER model is '$MODEL', expected en_core_web_md"
  ok "worker pool: $WORKERS concurrent documents"
fi

[[ -f /etc/redactor.key ]] && ok "surrogate key present ($(stat -c '%a %U' /etc/redactor.key))" \
                           || bad "no /etc/redactor.key — aliases will change on restart"

/opt/redactor/venv/bin/python -m pytest /opt/redactor/tests -q >/tmp/t.log 2>&1 \
  && ok "test suite: $(tail -1 /tmp/t.log)" || bad "tests failed (see /tmp/t.log)"

IP=$(curl -fsS -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip 2>/dev/null)
echo
if [[ $FAILED -eq 0 ]]; then
  echo "  All checks passed. Open:  http://${IP:-<vm-ip>}/"
else
  echo "  Some checks failed — see above."
fi
echo
exit $FAILED
