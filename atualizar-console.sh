#!/usr/bin/env bash
# =============================================================================
#  atualizar-console.sh — Atualiza o código da Zeek Console sem mexer na senha,
#  no certificado nem no /etc/zeek-console.env (o install-console.sh recria tudo isso).
#
#  Uso:  sudo ./atualizar-console.sh
# =============================================================================
set -euo pipefail
DEST=/opt/zeek-console
SRC="$(cd "$(dirname "$0")" && pwd)/console"
log() { echo -e "\e[1;32m[console]\e[0m $*"; }
[[ $EUID -eq 0 ]] || { echo "rode como root (sudo)." >&2; exit 1; }
[[ -d $DEST/venv ]] || { echo "console não instalada: rode o install-console.sh" >&2; exit 1; }
log "Copiando o código"
cp "$SRC"/app.py "$SRC"/ndr_api.py "$SRC"/ndr_inv.py "$SRC"/ndr_acesso.py "$SRC"/ndr_inventario.py "$SRC"/ndr_unidades.py $DEST/
cp -r "$SRC"/static $DEST/
find $DEST -name __pycache__ -prune -exec rm -rf {} +
log "Atualizando as bibliotecas"
$DEST/venv/bin/pip install -q "fastapi>=0.110" "uvicorn>=0.29" "maxminddb>=2.5" "scapy>=2.5" \
    "psycopg[binary,pool]>=3.2" "websockets>=12"
systemctl restart zeek-console
sleep 2
systemctl is-active --quiet zeek-console && log "Console atualizada e rodando." \
  || { echo "a console não subiu: journalctl -u zeek-console -n 50" >&2; exit 1; }
