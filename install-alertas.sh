#!/usr/bin/env bash
# =============================================================================
#  install-alertas.sh — Instala o pacote de regras de alerta no Zeek
#
#  Uso:
#    sudo ./install-alertas.sh [--dominio-interno empresa.local[,outro.local]]
#
#  --dominio-interno  seus domínios internos do AD/DNS. Eles ficam fora do alerta
#                     DNS::External_Name (domínio externo resolvendo para IP da sua
#                     rede, sinal de DNS rebinding), evitando alarmes falsos.
#
#  O que faz: copia as regras para /opt/zeek/share/zeek/site/alertas, liga no
#  local.zeek, baixa as listas de ameaças, agenda a atualização a cada 6 horas,
#  valida (zeekctl check) e aplica (zeekctl deploy). Se a validação falhar,
#  desfaz a alteração no local.zeek e nada muda no Zeek em execução.
# =============================================================================
set -euo pipefail
PREFIX=/opt/zeek
SITE=$PREFIX/share/zeek/site
DEST=$SITE/alertas
SRC="$(cd "$(dirname "$0")" && pwd)/alertas"
ZONAS=""

log()  { echo -e "\e[1;32m[alertas]\e[0m $*"; }
warn() { echo -e "\e[1;33m[aviso]\e[0m $*"; }
die()  { echo -e "\e[1;31m[erro]\e[0m $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dominio-interno) ZONAS="$2"; shift 2;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    *) die "opção desconhecida: $1";;
  esac
done
[[ $EUID -eq 0 ]] || die "rode como root (sudo)."
[[ -x $PREFIX/bin/zeekctl ]] || die "Zeek não encontrado em $PREFIX."
[[ -f $SRC/__load__.zeek ]] || die "pasta alertas/ não encontrada ao lado deste script."
cd /   # o zeekctl recria /opt/zeek/logs/current; não rode de dentro dela
export PATH=$PREFIX/bin:$PATH

# ---------------------------------------------------------------- copiar
log "Copiando regras para $DEST"
# cópia da versão instalada: se a validação falhar, ela volta e nada muda
rm -rf "$DEST.anterior"
[[ -d $DEST ]] && cp -a "$DEST" "$DEST.anterior"
mkdir -p "$DEST/intel" "$DEST/estado"
# preserva a configuração e os indicadores manuais de quem já instalou antes
for f in "$SRC"/*.zeek "$SRC"/alertas.sig "$SRC"/atualizar-intel.sh "$SRC"/gerar-ca-extra.sh; do
  install -m 644 "$f" "$DEST/"
done
chmod 755 "$DEST/atualizar-intel.sh" "$DEST/gerar-ca-extra.sh"
mkdir -p /opt/zeek/etc/ca-extra
[[ -f $DEST/alertas.cfg ]] || install -m 644 "$SRC/alertas.cfg" "$DEST/alertas.cfg"
[[ -f $DEST/intel/manual.dat ]] || install -m 644 "$SRC/intel/manual.dat" "$DEST/intel/manual.dat"
[[ -f $DEST/intel/ameacas.dat ]] || install -m 644 "$SRC/intel/ameacas.dat" "$DEST/intel/ameacas.dat"

# console web pode editar a configuração dos alertas e a lista manual
if id zeekweb >/dev/null 2>&1 && command -v setfacl >/dev/null; then
  setfacl -m u:zeekweb:rw "$DEST/alertas.cfg" "$DEST/intel/manual.dat"
  setfacl -m u:zeekweb:rx "$DEST" "$DEST/intel"
fi

# ---------------------------------------------------------------- local.zeek
LOCAL=$SITE/local.zeek
cp -a "$LOCAL" "$LOCAL.antes-alertas"
if ! grep -q "^@load ./alertas" "$LOCAL"; then
  printf '\n# ---- Pacote de alertas da Zeek Console ----\n@load ./alertas\n' >> "$LOCAL"
fi
if [[ -n "$ZONAS" ]]; then
  sed -i '/^redef Site::local_zones/d' "$LOCAL"
  lista=$(echo "$ZONAS" | tr ',' '\n' | sed 's/^ *//;s/ *$//' | awk 'NF{printf "%s\"%s\"", (n++?", ":""), $0}')
  echo "redef Site::local_zones += { $lista };" >> "$LOCAL"
fi

# ---------------------------------------------------------------- listas de ameaças
log "Baixando listas de ameaças"
"$DEST/atualizar-intel.sh" || warn "não foi possível baixar as listas agora; o resto dos alertas funciona normalmente."

cat > /etc/systemd/system/zeek-intel.service <<EOF
[Unit]
Description=Atualiza as listas de ameaças do Zeek
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$DEST/atualizar-intel.sh
EOF
cat > /etc/systemd/system/zeek-intel.timer <<EOF
[Unit]
Description=Atualização das listas de ameaças a cada 6 horas

[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now zeek-intel.timer >/dev/null

# ---------------------------------------------------------------- validar e aplicar
log "Validando (zeekctl check)"
if ! out=$(zeekctl check 2>&1); then
  echo "$out"
  cp -a "$LOCAL.antes-alertas" "$LOCAL"
  if [[ -d $DEST.anterior ]]; then rm -rf "$DEST"; mv "$DEST.anterior" "$DEST"; fi
  die "a validação falhou — local.zeek restaurado, o Zeek em execução não foi alterado. Envie a mensagem acima."
fi
log "Aplicando (zeekctl deploy)"
zeekctl deploy
sleep 5
zeekctl status || true

cat <<EOF

=========================================================================
 Alertas instalados.
   Regras         : $DEST
   Configuração   : $DEST/alertas.cfg   (relida sozinha, sem reiniciar)
   Lista manual   : $DEST/intel/manual.dat
   Alertas gerados: /opt/zeek/logs/current/notice.log  (e no dashboard da console)

 Próximo passo: preencha as listas da sua rede no alertas.cfg (DNS internos,
 servidores de e-mail, DHCP, controladores de domínio, máquinas de administração).
 Isso reduz muito os alarmes falsos.
=========================================================================
EOF
