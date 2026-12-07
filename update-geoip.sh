#!/usr/bin/env bash
# =============================================================================
#  update-geoip.sh — Baixa/atualiza as bases de geolocalização DB-IP Lite
#  (país/cidade e provedor/ASN), usadas pela aba "IPs e origens" da console.
#
#  Licença dos dados: CC BY 4.0 — "IP Geolocation by DB-IP" (https://db-ip.com)
#  Roda sozinho todo mês pelo timer zeek-geoip.timer. Para rodar na mão:
#     sudo /opt/zeek-console/update-geoip.sh
#
#  Servidor sem internet? Copie os arquivos dbip-city-lite.mmdb e
#  dbip-asn-lite.mmdb (ou GeoLite2-City.mmdb / GeoLite2-ASN.mmdb da MaxMind)
#  para /opt/zeek-console/geoip/ — a console recarrega sozinha.
# =============================================================================
set -euo pipefail
DEST=${GEOIP_DIR:-/opt/zeek-console/geoip}
PY=${PYTHON:-/opt/zeek-console/venv/bin/python}
[[ -x $PY ]] || PY=python3

mkdir -p "$DEST"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
this=$(date +%Y-%m)
prev=$(date -d "$(date +%Y-%m-15) -1 month" +%Y-%m)

for kind in city asn; do
  got=""
  for m in "$this" "$prev"; do   # a base do mês sai nos primeiros dias; senão usa a anterior
    url="https://download.db-ip.com/free/dbip-${kind}-lite-${m}.mmdb.gz"
    if curl -fsSL --retry 2 --max-time 600 -o "$tmp/$kind.gz" "$url"; then got=$m; break; fi
  done
  if [[ -z $got ]]; then
    echo "[geoip] falha ao baixar a base '$kind' (sem acesso a download.db-ip.com?)" >&2
    exit 1
  fi
  gunzip -c "$tmp/$kind.gz" > "$tmp/$kind.mmdb"
  # valida antes de trocar a base em uso
  "$PY" -c "import maxminddb,sys; r=maxminddb.open_database(sys.argv[1]); r.get('8.8.8.8')" "$tmp/$kind.mmdb" \
    || { echo "[geoip] arquivo '$kind' inválido" >&2; exit 1; }
  install -m 644 "$tmp/$kind.mmdb" "$DEST/.dbip-${kind}-lite.mmdb.new"
  mv -f "$DEST/.dbip-${kind}-lite.mmdb.new" "$DEST/dbip-${kind}-lite.mmdb"
  echo "[geoip] $kind atualizada (DB-IP Lite $got)"
done
