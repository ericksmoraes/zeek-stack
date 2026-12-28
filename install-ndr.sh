#!/usr/bin/env bash
# =============================================================================
#  install-ndr.sh — Plataforma NDR sobre o Zeek (PostgreSQL + ingestor + engine)
#
#  Uso:
#    sudo ./install-ndr.sh [--importar-dias 7] [--pg-memoria-mb 2048]
#
#  --importar-dias   carrega o histórico dos últimos N dias de logs do Zeek
#                    (usado pelo baseline; padrão 7; 0 = só daqui para frente)
#  --pg-memoria-mb   memória reservada ao PostgreSQL (padrão 2048)
#
#  Instala o PostgreSQL local (só escuta em 127.0.0.1), cria o banco "ndr", o usuário
#  de sistema "zeekndr" (só leitura nos logs do Zeek) e os serviços zeek-ndr-ingestor
#  (ingestão + detecção em fluxo) e zeek-ndr-motor (baseline, anomalias, risco).
#  Pode ser executado de novo para atualizar o código: banco e configuração são mantidos.
# =============================================================================
set -euo pipefail
IMPORTAR=7; PGMEM=2048
PREFIX=/opt/zeek; DEST=/opt/zeek-ndr; CONF=/etc/zeek-ndr.conf; U=zeekndr
SRC="$(cd "$(dirname "$0")" && pwd)/ndr"
log()  { echo -e "\e[1;32m[ndr]\e[0m $*"; }
warn() { echo -e "\e[1;33m[aviso]\e[0m $*"; }
die()  { echo -e "\e[1;31m[erro]\e[0m $*" >&2; exit 1; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --importar-dias) IMPORTAR="$2"; shift 2;;
    --pg-memoria-mb) PGMEM="$2"; shift 2;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    *) die "opção desconhecida: $1";;
  esac
done
[[ $EUID -eq 0 ]] || die "rode como root (sudo)."
[[ -d "$SRC/ndr" ]] || die "pasta ndr/ não encontrada ao lado deste script."
[[ -d $PREFIX/logs ]] || die "logs do Zeek não encontrados em $PREFIX/logs (instale o Zeek antes)."

# ---------------------------------------------------------------- pacotes
log "Instalando PostgreSQL e dependências"
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq postgresql python3-venv acl >/dev/null
systemctl enable --now postgresql >/dev/null 2>&1 || true
PGVER=$(ls /etc/postgresql | sort -V | tail -1)
PGCONF=/etc/postgresql/$PGVER/main

# ---------------------------------------------------------------- PostgreSQL (limitado para dividir a máquina com o Zeek)
SB=$((PGMEM / 4)); ECS=$((PGMEM / 2))
cat > $PGCONF/conf.d/zeek-ndr.conf <<EOF
# Gerado pelo install-ndr.sh — o PostgreSQL divide a máquina com o Zeek
listen_addresses = 'localhost'
max_connections = 40
shared_buffers = ${SB}MB
effective_cache_size = ${ECS}MB
work_mem = 16MB
maintenance_work_mem = 128MB
wal_compression = on
max_wal_size = 2GB
checkpoint_completion_target = 0.9
random_page_cost = 1.1
synchronous_commit = off
EOF
grep -q "^include_dir = 'conf.d'" $PGCONF/postgresql.conf || echo "include_dir = 'conf.d'" >> $PGCONF/postgresql.conf
systemctl restart postgresql

# ---------------------------------------------------------------- usuário, banco e senha
id $U >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $U
if [[ -f $CONF ]] && grep -q '^dsn' $CONF; then
  log "Configuração existente mantida ($CONF)"
else
  SENHA=$(openssl rand -hex 24)
  sudo -u postgres psql -qtAc "DO \$\$BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='ndr') THEN CREATE ROLE ndr LOGIN; END IF; END\$\$;"
  sudo -u postgres psql -qtAc "ALTER ROLE ndr PASSWORD '$SENHA'"
  sudo -u postgres psql -qtAc "SELECT 1 FROM pg_database WHERE datname='ndr'" | grep -q 1 || sudo -u postgres createdb -O ndr ndr
  sed "s|postgresql://ndr:SENHA@127.0.0.1/ndr|postgresql://ndr:$SENHA@127.0.0.1/ndr|" "$SRC/config/zeek-ndr.conf.exemplo" > $CONF
fi
# seção de inteligência (configurações criadas antes da fase 5 não têm)
if ! grep -q '^\[intel\]' $CONF; then
  cat >> $CONF <<'EOF'

[intel]
consulta_externa = "manual"   # desligada | manual | automatica
dominios_internos = []        # ex.: ["empresa.local"] — nunca enviados para fora
abuseipdb_chave = ""
abusech_chave = ""
EOF
fi
# reaproveita as chaves já cadastradas para as listas do Zeek
CHAVES=$PREFIX/share/zeek/site/alertas/intel/chaves.env
if [[ -f $CHAVES ]]; then
  K=$(grep -E '^ABUSEIPDB_KEY=' $CHAVES | tail -1 | cut -d= -f2- | tr -d "\"' \r")
  [[ -n "$K" ]] && sed -i "s|^abuseipdb_chave = \"\"|abuseipdb_chave = \"$K\"|" $CONF
  K=$(grep -E '^ABUSECH_KEY=' $CHAVES | tail -1 | cut -d= -f2- | tr -d "\"' \r")
  [[ -n "$K" ]] && sed -i "s|^abusech_chave = \"\"|abusech_chave = \"$K\"|" $CONF
fi
# seções da fase 8 (Wazuh, resposta, notificações)
grep -q '^\[wazuh\]' $CONF || cat "$SRC/config/integracoes.conf" >> $CONF
# seções novas que um /etc/zeek-ndr.conf antigo ainda não tem (os valores padrão já valem sem elas)
grep -q '^\[deteccao.inventario\]' $CONF || cat >> $CONF <<'EOF'

[deteccao.inventario]
# Inventário autorizado (aba Ativos > Inventário autorizado). Só vale quando a lista tem alguma máquina.
criterio = "qualquer"               # qualquer: basta o MAC ou o hostname bater | ambos: a linha precisa bater os dois
alertar_sem_identificacao = false   # true: IP sem MAC nem hostname conhecido também alerta
ignorar_redes = []                  # ex.: ["10.50.0.0/16"] (Wi-Fi de visitantes, celulares com MAC aleatório)
mac_gateway_minimo = 20             # MAC visto em tantos IPs é de roteador e não identifica máquina
dias_para_conhecido = 3             # fora do inventário, mas visto em tantos dias diferentes: vira "conhecido" e para de alertar
alertar_ate_conhecido = false       # true: alerta uma vez por dia enquanto ainda for novo; false: só quando aparece
EOF
chown root:$U $CONF; chmod 640 $CONF
# arquivo de alertas lido pelo agente Wazuh (envio = "arquivo")
install -d -o $U -g $U -m 755 /var/log/zeek-ndr
cat > /etc/logrotate.d/zeek-ndr <<'EOF'
/var/log/zeek-ndr/alertas.json {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF

# ---------------------------------------------------------------- código
log "Instalando o código em $DEST"
mkdir -p $DEST
rm -rf $DEST/ndr
cp -r "$SRC/ndr" "$SRC/requirements.txt" "$SRC/permissoes-console.sql" $DEST/
install -m 750 "$SRC/scripts/backup-ndr.sh" /usr/local/sbin/zeek-ndr-backup
install -m 750 "$SRC/scripts/restaurar-ndr.sh" /usr/local/sbin/zeek-ndr-restaurar
chmod 644 $DEST/permissoes-console.sql
find $DEST -name __pycache__ -prune -exec rm -rf {} +
[[ -d $DEST/venv ]] || python3 -m venv $DEST/venv
$DEST/venv/bin/pip install -q --upgrade pip
$DEST/venv/bin/pip install -q -r $DEST/requirements.txt
cat > /usr/local/bin/zeek-ndr <<EOF
#!/bin/sh
cd $DEST && exec sudo -u $U $DEST/venv/bin/python -m ndr "\$@"
EOF
chmod 755 /usr/local/bin/zeek-ndr

# ---------------------------------------------------------------- leitura dos logs do Zeek
# logs/current aponta para spool/<nó>: sem acesso ao spool o ingestor não lê os logs da hora atual
for d in $PREFIX/logs $PREFIX/spool $PREFIX/etc; do
  [[ -d $d ]] || continue
  setfacl -R -m u:$U:rX $d
  setfacl -R -d -m u:$U:rX $d 2>/dev/null || true
done

log "Criando as tabelas"
(cd $DEST && sudo -u $U $DEST/venv/bin/python -m ndr migrar)

# ---------------------------------------------------------------- serviço
cat > /etc/systemd/system/zeek-ndr-ingestor.service <<EOF
[Unit]
Description=NDR: ingestão dos logs do Zeek
After=postgresql.service zeek.service
Wants=postgresql.service

[Service]
User=$U
Group=$U
WorkingDirectory=$DEST
ExecStart=$DEST/venv/bin/python -m ndr ingestor
Restart=always
RestartSec=5
Nice=5
MemoryMax=1500M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/zeek-ndr-motor.service <<EOF
[Unit]
Description=NDR: baseline, anomalias, risco e correlação
After=postgresql.service zeek-ndr-ingestor.service
Wants=postgresql.service

[Service]
User=$U
Group=$U
WorkingDirectory=$DEST
ExecStart=$DEST/venv/bin/python -m ndr motor
Restart=always
RestartSec=10
Nice=10
MemoryMax=512M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/zeek-ndr-saida.service <<EOF
[Unit]
Description=NDR: envio de alertas (Wazuh, Teams, Telegram, e-mail, webhook)
After=postgresql.service
Wants=postgresql.service

[Service]
User=$U
Group=$U
WorkingDirectory=$DEST
ExecStart=$DEST/venv/bin/python -m ndr saida
Restart=always
RestartSec=10
MemoryMax=256M
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/log/zeek-ndr
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/zeek-ndr-backup.service <<EOF
[Unit]
Description=NDR: backup diário do banco e das configurações
After=postgresql.service

[Service]
Type=oneshot
Nice=15
IOSchedulingClass=idle
ExecStart=/usr/local/sbin/zeek-ndr-backup
EOF
cat > /etc/systemd/system/zeek-ndr-backup.timer <<EOF
[Unit]
Description=NDR: backup diário

[Timer]
OnCalendar=*-*-* 02:40
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF
[[ -f /etc/default/zeek-ndr-backup ]] || cat > /etc/default/zeek-ndr-backup <<'EOF'
# Backup da plataforma NDR (zeek-ndr-backup.timer)
BACKUP_DIR=/var/backups/zeek-ndr
BACKUP_DIAS=14
BACKUP_COMPLETO=0     # 1 = inclui os fluxos por hora (arquivo bem maior)
EOF
systemctl daemon-reload

if [[ "$IMPORTAR" -gt 0 ]] && [[ "$(sudo -u postgres psql -qtAc 'SELECT count(*) FROM checkpoints' ndr)" == "0" ]]; then
  log "Importando os últimos $IMPORTAR dia(s) de logs (pode levar alguns minutos)"
  systemctl stop zeek-ndr-ingestor 2>/dev/null || true
  (cd $DEST && sudo -u $U $DEST/venv/bin/python -m ndr importar --dias "$IMPORTAR") || warn "a importação falhou; o serviço segue só com os dados novos."
fi
systemctl enable zeek-ndr-ingestor zeek-ndr-motor zeek-ndr-saida >/dev/null 2>&1
systemctl enable --now zeek-ndr-backup.timer >/dev/null 2>&1
systemctl restart zeek-ndr-ingestor zeek-ndr-motor zeek-ndr-saida
sleep 3
systemctl is-active --quiet zeek-ndr-ingestor || die "o ingestor não subiu: journalctl -u zeek-ndr-ingestor -n 50"
systemctl is-active --quiet zeek-ndr-motor || die "o motor não subiu: journalctl -u zeek-ndr-motor -n 50"
systemctl is-active --quiet zeek-ndr-saida || warn "o serviço de saída não subiu: journalctl -u zeek-ndr-saida -n 50"

# ---------------------------------------------------------------- integração com a Zeek Console
CENV=/etc/zeek-console.env
if [[ -f $CENV ]] && id zeekweb >/dev/null 2>&1; then
  log "Ligando a console à plataforma (papel de banco restrito ndr_console)"
  if ! grep -q '^NDR_DSN=' $CENV; then
    CSENHA=$(openssl rand -hex 24)
    sudo -u postgres psql -qtAc "DO \$\$BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='ndr_console') THEN CREATE ROLE ndr_console LOGIN; END IF; END\$\$;"
    sudo -u postgres psql -qtAc "ALTER ROLE ndr_console PASSWORD '$CSENHA'"
    printf 'NDR_DSN=postgresql://ndr_console:%s@127.0.0.1/ndr\nNDR_HOME=%s\nNDR_CONF=%s\n' "$CSENHA" "$DEST" "$CONF" >> $CENV
  fi
  # a console lê tudo, mas só altera status/responsável dos alertas e grava histórico e consultas
  sudo -u postgres psql -q ndr -f $DEST/permissoes-console.sql
  # chaves das APIs de inteligência (consulta sob demanda pela console)
  setfacl -m u:zeekweb:r $CONF
  bash "$(dirname "$SRC")/atualizar-console.sh"
else
  warn "Zeek Console não encontrada: as telas da plataforma ficam disponíveis depois do install-console.sh + install-ndr.sh."
fi

cat <<EOF

=========================================================================
 Plataforma NDR: ingestão ativa.
   Configuração : $CONF
   Banco        : PostgreSQL local, banco "ndr" (só 127.0.0.1)
   Estado       : zeek-ndr estado
   Logs         : journalctl -u zeek-ndr-ingestor -u zeek-ndr-motor -u zeek-ndr-saida -f
   Console      : abas Visão geral, Detecções, Monitoramento, Investigações, Resposta, Administração
   Usuários     : zeek-ndr usuario criar NOME --perfil analista   (ou pela console, aba Administração)
   Wazuh        : preencha [wazuh] em $CONF; teste com  zeek-ndr wazuh testar
                  regras para o manager:  zeek-ndr wazuh regras
   Notificações : preencha [notificacoes] e teste com  zeek-ndr notificar-teste
                  depois: systemctl restart zeek-ndr-saida
   Backup       : diário 02:40 em /var/backups/zeek-ndr  (zeek-ndr-backup / zeek-ndr-restaurar)
=========================================================================
EOF
