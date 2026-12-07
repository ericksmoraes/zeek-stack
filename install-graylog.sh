#!/usr/bin/env bash
# =============================================================================
#  install-graylog.sh — Envia os logs do Zeek para o Graylog (GELF)
#
#  Uso:
#    sudo ./install-graylog.sh --servidor 10.100.1.50 [--porta 12201]
#                              [--protocolo tcp|udp] [--tls] [--com-conn]
#
#  --servidor   IP ou nome do Graylog                                   (obrigatório)
#  --porta      porta do input GELF no Graylog                         (padrão 12201)
#  --protocolo  tcp (recomendado) ou udp                                (padrão tcp)
#  --tls        usa TLS no GELF TCP (o input precisa estar com TLS ativado)
#  --com-conn   envia também o conn.log (todas as conexões; volume alto)
#
#  Roda como o usuário sem privilégios "zeekgraylog", só com leitura dos logs.
# =============================================================================
set -euo pipefail
SERVIDOR=""; PORTA=12201; PROTO=tcp; TLS=nao; CONN=0
PREFIX=/opt/zeek; DEST=/opt/zeek-graylog; CONF=/etc/zeek-graylog.conf; U=zeekgraylog
SRC="$(cd "$(dirname "$0")" && pwd)/graylog"

log()  { echo -e "\e[1;32m[graylog]\e[0m $*"; }
warn() { echo -e "\e[1;33m[aviso]\e[0m $*"; }
die()  { echo -e "\e[1;31m[erro]\e[0m $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --servidor) SERVIDOR="$2"; shift 2;;
    --porta) PORTA="$2"; shift 2;;
    --protocolo) PROTO="$2"; shift 2;;
    --tls) TLS=sim; shift;;
    --com-conn) CONN=1; shift;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    *) die "opção desconhecida: $1";;
  esac
done
[[ $EUID -eq 0 ]] || die "rode como root (sudo)."
[[ -n "$SERVIDOR" ]] || die "informe o Graylog com --servidor IP"
[[ "$PROTO" == tcp || "$PROTO" == udp ]] || die "--protocolo deve ser tcp ou udp"
[[ -f "$SRC/zeek2graylog.py" ]] || die "pasta graylog/ não encontrada ao lado deste script."
command -v python3 >/dev/null || die "python3 não encontrado."
cd /

# ---------------------------------------------------------------- arquivos
log "Instalando em $DEST"
id $U >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $U
install -d -m 755 $DEST
install -m 755 "$SRC/zeek2graylog.py" $DEST/zeek2graylog.py
install -d -o $U -g $U -m 750 /var/lib/zeek-graylog

if [[ -f $CONF ]]; then
  log "Mantendo a configuração existente ($CONF); atualizando servidor/porta/protocolo"
else
  install -m 640 -g $U "$SRC/zeek-graylog.conf" $CONF
fi
sed -i -E "s|^servidor *=.*|servidor = $SERVIDOR|; s|^porta *=.*|porta = $PORTA|; s|^protocolo *=.*|protocolo = $PROTO|; s|^tls *=.*|tls = $TLS|" $CONF
if [[ $CONN -eq 1 ]] && ! grep -qE "^logs *=.*\bconn\b" $CONF; then
  sed -i -E "s|^(logs *= *)|\1conn,|" $CONF
fi
chgrp $U $CONF; chmod 640 $CONF

# ---------------------------------------------------------------- permissão de leitura dos logs
command -v setfacl >/dev/null || { apt-get install -y -qq acl >/dev/null 2>&1 || dnf install -y -q acl >/dev/null 2>&1 || true; }
for d in $PREFIX/logs $PREFIX/spool; do
  [[ -d $d ]] || continue
  setfacl -R -m u:$U:rX $d
  setfacl -R -d -m u:$U:rX $d
done

# ---------------------------------------------------------------- teste de conexão
log "Testando a conexão com o Graylog ($SERVIDOR:$PORTA/$PROTO)"
if sudo -u $U python3 $DEST/zeek2graylog.py -c $CONF --teste; then
  log "Mensagem de teste enviada — procure por \"Teste da Zeek Console\" no Graylog."
else
  warn "não foi possível conectar. Confira se o input GELF está ativo no Graylog e se o firewall libera a porta $PORTA."
  warn "O serviço será instalado mesmo assim e vai tentar reconectar sozinho."
fi

# ---------------------------------------------------------------- serviço
cat > /etc/systemd/system/zeek-graylog.service <<EOF
[Unit]
Description=Envio dos logs do Zeek para o Graylog (GELF)
After=network-online.target zeek.service
Wants=network-online.target

[Service]
User=$U
Group=$U
ExecStart=/usr/bin/python3 $DEST/zeek2graylog.py -c $CONF
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/zeek-graylog
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable zeek-graylog >/dev/null
systemctl restart zeek-graylog
sleep 2
systemctl is-active --quiet zeek-graylog || { journalctl -u zeek-graylog -n 20 --no-pager; die "o serviço não subiu."; }

cat <<EOF

=========================================================================
 Envio para o Graylog ativo.
   Destino      : $SERVIDOR:$PORTA ($PROTO$( [[ $TLS == sim ]] && echo " + TLS"))
   Configuração : $CONF
   Acompanhar   : journalctl -u zeek-graylog -f
                  (a cada minuto mostra quantas mensagens foram enviadas)

 No Graylog, os campos chegam prontos. Exemplos de busca:
   zeek_log:notice AND severidade:(critica OR alta)
   zeek_log:notice AND categoria:varredura-externa
   zeek_log:dns AND query:*duckdns*
=========================================================================
EOF
