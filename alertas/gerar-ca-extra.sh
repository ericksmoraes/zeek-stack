#!/usr/bin/env bash
# =============================================================================
#  gerar-ca-extra.sh — Faz o Zeek confiar em CAs extras (ex.: a raiz do Cisco
#  Umbrella ou de um proxy de inspeção TLS).
#
#  Coloque os certificados (PEM) em /opt/zeek/etc/ca-extra/ e rode este script.
#  Ele gera /opt/zeek/share/zeek/site/ca-extra.zeek, que adiciona essas CAs à
#  lista de certificados confiáveis. Com isso, os certificados re-assinados pela
#  inspeção de TLS passam a validar e param de gerar SSL::Invalid_Server_Cert —
#  sem silenciar nada, e sem afetar os certificados internos.
#
#  Uso:
#     sudo ./gerar-ca-extra.sh && sudo /opt/zeek/bin/zeekctl deploy
#
#  Ligue uma vez no local.zeek (o script avisa se faltar):
#     @load ./ca-extra
# =============================================================================
set -euo pipefail
DIR=${1:-/opt/zeek/etc/ca-extra}
OUT=${2:-/opt/zeek/share/zeek/site/ca-extra.zeek}
LOCAL=${3:-/opt/zeek/share/zeek/site/local.zeek}

mkdir -p "$DIR"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
shopt -s nullglob
files=("$DIR"/*.pem "$DIR"/*.crt "$DIR"/*.cer)

if [[ ${#files[@]} -eq 0 ]]; then
  echo "Nenhum certificado em $DIR. Copie o PEM do Umbrella para lá e rode de novo." >&2
  echo "Ex.: sudo cp umbrella-root.pem $DIR/" >&2
  exit 1
fi

n=0
{
  echo "# Gerado por gerar-ca-extra.sh em $(date -Is). NÃO edite à mão."
  echo "# Origem dos certificados: $DIR"
  echo "@load base/protocols/ssl"
  echo ""
  echo "redef SSL::root_certs += {"
  for f in "${files[@]}"; do
    # um arquivo pode conter vários certificados (cadeia); separa cada um
    awk -v d="$tmp" '/-----BEGIN CERTIFICATE-----/{c++} {print > (d"/c"c".pem")}' "$f"
    for c in "$tmp"/c*.pem; do
      [[ -s "$c" ]] && grep -q "BEGIN CERTIFICATE" "$c" || continue
      der=$(openssl x509 -in "$c" -outform DER 2>/dev/null | od -An -v -tx1 | tr -d ' \n' | sed 's/../\\x&/g') || continue
      [[ -n "$der" ]] || continue
      subj=$(openssl x509 -in "$c" -noout -subject -nameopt RFC2253 2>/dev/null \
             | sed 's/^subject= *//; s/\\/\\\\/g; s/"/\\"/g')
      printf '\t["ca-extra %d: %s"] = "%s",\n' "$n" "$subj" "$der"
      n=$((n+1))
    done
    rm -f "$tmp"/c*.pem
  done
  echo "};"
} > "$OUT"

echo "ca-extra: $n certificado(s) confiável(is) gravado(s) em $OUT"
[[ $n -gt 0 ]] || { echo "Nenhum certificado válido lido — confira os arquivos em $DIR." >&2; exit 1; }

if [[ -f "$LOCAL" ]] && ! grep -q "^@load ./ca-extra" "$LOCAL"; then
  printf '\n# ---- CAs extras confiáveis (proxy de inspeção TLS) ----\n@load ./ca-extra\n' >> "$LOCAL"
  echo "adicionado '@load ./ca-extra' em $LOCAL"
fi
echo "Agora rode:  sudo /opt/zeek/bin/zeekctl check && sudo /opt/zeek/bin/zeekctl deploy"
