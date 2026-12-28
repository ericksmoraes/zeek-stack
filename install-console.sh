#!/usr/bin/env bash
# =============================================================================
#  install-console.sh — Instala a Zeek Console (web) como serviço systemd
#
#  Uso:
#    sudo ./install-console.sh --iface eth1 [--user admin] [--port 8443]
#                              [--bind 0.0.0.0] [--password 'senha']
#
#  A console roda como usuário sem privilégios 'zeekweb', em HTTPS com
#  certificado autoassinado, e só pode chamar o zeekctl (via sudo restrito).
# =============================================================================
set -euo pipefail

IFACE=""; WEBUSER="admin"; PORT=8443; BIND="0.0.0.0"; PASSWORD=""
PREFIX=/opt/zeek; DEST=/opt/zeek-console; SVCUSER=zeekweb
SRC="$(cd "$(dirname "$0")" && pwd)/console"

log()  { echo -e "\e[1;32m[console]\e[0m $*"; }
die()  { echo -e "\e[1;31m[erro]\e[0m $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface) IFACE="$2"; shift 2;;
    --user) WEBUSER="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    --bind) BIND="$2"; shift 2;;
    --password) PASSWORD="$2"; shift 2;;
    -h|--help) sed -n '2,11p' "$0"; exit 0;;
    *) die "opção desconhecida: $1";;
  esac
done
[[ $EUID -eq 0 ]] || die "rode como root (sudo)."
[[ -x $PREFIX/bin/zeekctl ]] || die "Zeek não encontrado em $PREFIX. Rode antes o install-zeek.sh."
[[ -f $SRC/app.py ]] || die "pasta console/ não encontrada ao lado deste script."
if [[ -z "$IFACE" ]]; then  # tenta descobrir pelo node.cfg
  IFACE=$(grep -E '^\s*interface\s*=' $PREFIX/etc/node.cfg | head -1 | sed -E 's/.*=\s*(af_packet::)?//' | xargs || true)
fi

# ---------------------------------------------------------------- dependências
log "Instalando dependências"
. /etc/os-release
case "$ID" in
  ubuntu|debian) apt-get install -y -qq python3 python3-venv acl openssl sudo curl >/dev/null;;
  *) dnf install -y -q python3 acl openssl sudo curl >/dev/null;;
esac

# ---------------------------------------------------------------- usuário e arquivos
id $SVCUSER >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $SVCUSER
mkdir -p $DEST/data/backups $DEST/tls $DEST/geoip
cp -r "$SRC"/app.py "$SRC"/ndr_api.py "$SRC"/ndr_inv.py "$SRC"/ndr_acesso.py "$SRC"/ndr_inventario.py "$SRC"/ndr_unidades.py "$SRC"/static $DEST/
install -m 755 "$(dirname "$SRC")/update-geoip.sh" $DEST/update-geoip.sh
log "Criando ambiente Python"
[[ -d $DEST/venv ]] || python3 -m venv $DEST/venv
$DEST/venv/bin/pip install -q --upgrade pip
$DEST/venv/bin/pip install -q "fastapi>=0.110" "uvicorn>=0.29" "maxminddb>=2.5" "scapy>=2.5" "psycopg[binary,pool]>=3.2" "websockets>=12" "cryptography>=42"

# ---------------------------------------------------------------- permissões
log "Ajustando permissões (sudo restrito ao zeekctl, escrita só nos arquivos de config)"
Z=$PREFIX/bin/zeekctl
cat > /etc/sudoers.d/zeek-console <<EOF
# Zeek Console: só estes comandos do zeekctl, sem senha
$SVCUSER ALL=(root) NOPASSWD: $Z status, $Z netstats, $Z start, $Z stop, $Z restart, $Z deploy, $Z check
Defaults:$SVCUSER !requiretty
EOF
chmod 440 /etc/sudoers.d/zeek-console
visudo -cf /etc/sudoers.d/zeek-console >/dev/null || { rm -f /etc/sudoers.d/zeek-console; die "sudoers inválido"; }

for f in $PREFIX/etc/node.cfg $PREFIX/etc/networks.cfg $PREFIX/etc/zeekctl.cfg $PREFIX/share/zeek/site/*.zeek; do
  [[ -f "$f" ]] && setfacl -m u:$SVCUSER:rw "$f"
done
# leitura dos logs (inclusive os que forem criados depois)
for d in $PREFIX/logs $PREFIX/spool; do
  [[ -d $d ]] || continue
  setfacl -R -m u:$SVCUSER:rX $d
  setfacl -R -d -m u:$SVCUSER:rX $d
done
chown -R $SVCUSER:$SVCUSER $DEST/data $DEST/tls

# ---------------------------------------------------------------- senha e segredo
if [[ -z "$PASSWORD" ]]; then
  read -rsp "Senha para o usuário '$WEBUSER' da console: " PASSWORD; echo
  read -rsp "Repita a senha: " P2; echo
  [[ "$PASSWORD" == "$P2" ]] || die "as senhas não conferem."
fi
[[ ${#PASSWORD} -ge 10 ]] || die "use uma senha com pelo menos 10 caracteres."
HASH=$(cd $DEST && ./venv/bin/python app.py hash-password "$PASSWORD")
SECRET=$(openssl rand -hex 32)

cat > /etc/zeek-console.env <<EOF
ZEEK_PREFIX=$PREFIX
ZEEKCTL='sudo -n $PREFIX/bin/zeekctl'
SNIFF_IFACE=$IFACE
CONSOLE_USER=$WEBUSER
CONSOLE_PASSWORD_HASH=$HASH
CONSOLE_SECRET=$SECRET
CONSOLE_DATA=$DEST/data
GEOIP_DIR=$DEST/geoip
EOF
chown root:$SVCUSER /etc/zeek-console.env
chmod 640 /etc/zeek-console.env

# ---------------------------------------------------------------- HTTPS
if [[ ! -f $DEST/tls/cert.pem ]]; then
  log "Gerando certificado autoassinado"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$(hostname -f)" \
    -addext "subjectAltName=DNS:$(hostname -f),DNS:$(hostname),IP:$(hostname -I | awk '{print $1}')" \
    -keyout $DEST/tls/key.pem -out $DEST/tls/cert.pem 2>/dev/null
  chown $SVCUSER:$SVCUSER $DEST/tls/*.pem; chmod 600 $DEST/tls/key.pem
fi

# ---------------------------------------------------------------- geolocalização
log "Baixando base de geolocalização (DB-IP Lite) e agendando atualização mensal"
GEOIP_DIR=$DEST/geoip $DEST/update-geoip.sh \
  || echo -e "\e[1;33m[aviso]\e[0m não foi possível baixar a base agora; a aba de IPs fica sem país/cidade até rodar $DEST/update-geoip.sh"
cat > /etc/systemd/system/zeek-geoip.service <<EOF
[Unit]
Description=Atualiza a base de geolocalização da Zeek Console
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=GEOIP_DIR=$DEST/geoip
ExecStart=$DEST/update-geoip.sh
EOF
cat > /etc/systemd/system/zeek-geoip.timer <<EOF
[Unit]
Description=Atualização mensal da base de geolocalização

[Timer]
OnCalendar=*-*-05 04:17
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF

# ---------------------------------------------------------------- serviço
cat > /etc/systemd/system/zeek-console.service <<EOF
[Unit]
Description=Zeek Console (web)
After=network-online.target zeek.service

[Service]
User=$SVCUSER
Group=$SVCUSER
EnvironmentFile=/etc/zeek-console.env
WorkingDirectory=$DEST
ExecStart=$DEST/venv/bin/uvicorn app:app --host $BIND --port $PORT --ssl-keyfile $DEST/tls/key.pem --ssl-certfile $DEST/tls/cert.pem --no-server-header
Restart=on-failure
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now zeek-console.service zeek-geoip.timer
sleep 2
systemctl is-active --quiet zeek-console || { journalctl -u zeek-console -n 30 --no-pager; die "a console não subiu."; }

IP=$(hostname -I | awk '{print $1}')
cat <<EOF

=========================================================================
 Zeek Console no ar:  https://$IP:$PORT
   usuário: $WEBUSER
   (o navegador vai avisar sobre o certificado autoassinado — é esperado)

 Liberar no firewall só para a rede de gestão, por exemplo:
   ufw allow from 10.0.0.0/24 to any port $PORT proto tcp

 Logs da console:  journalctl -u zeek-console -f
 Trocar a senha:   sudo $DEST/venv/bin/python $DEST/app.py hash-password
                   (cole o resultado em CONSOLE_PASSWORD_HASH no /etc/zeek-console.env
                    e rode: systemctl restart zeek-console)
=========================================================================
EOF
