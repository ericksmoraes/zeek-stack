#!/usr/bin/env bash
# =============================================================================
#  install-zeek.sh — Instala e configura o Zeek (nativo) para porta SPAN/TAP
#
#  Uso:
#    sudo ./install-zeek.sh --iface eth1 [--networks "10.0.0.0/8,192.168.0.0/16"]
#                           [--workers 1] [--pkg zeek-9.0] [--retention 30]
#
#  --iface      placa que recebe o espelhamento (SPAN/TAP)          (obrigatório)
#  --networks   redes internas, separadas por vírgula   (padrão: faixas RFC1918)
#  --workers    nº de processos de captura; >1 usa AF_PACKET em cluster (padrão 1)
#  --pkg        pacote: zeek-9.0 (LTS), zeek-8.0 (LTS antigo) ou zeek (última)
#  --retention  dias de logs guardados                                (padrão 30)
#
#  Suporta: Ubuntu 22.04/24.04, Debian 12/13, Rocky/Alma/RHEL 9 (via CentOS Stream 9)
# =============================================================================
set -euo pipefail

IFACE=""
NETWORKS="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
WORKERS=1
PKG="zeek-9.0"
RETENTION=30
PREFIX=/opt/zeek

log()  { echo -e "\e[1;32m[zeek]\e[0m $*"; }
warn() { echo -e "\e[1;33m[aviso]\e[0m $*"; }
die()  { echo -e "\e[1;31m[erro]\e[0m $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface)     IFACE="$2"; shift 2;;
    --networks)  NETWORKS="$2"; shift 2;;
    --workers)   WORKERS="$2"; shift 2;;
    --pkg)       PKG="$2"; shift 2;;
    --retention) RETENTION="$2"; shift 2;;
    -h|--help)   sed -n '2,17p' "$0"; exit 0;;
    *) die "opção desconhecida: $1";;
  esac
done

[[ $EUID -eq 0 ]] || die "rode como root (sudo)."
[[ -n "$IFACE" ]] || { ip -br link; die "informe a placa da SPAN com --iface (lista acima)."; }
ip link show "$IFACE" >/dev/null 2>&1 || die "placa '$IFACE' não existe."
[[ "$WORKERS" =~ ^[0-9]+$ && "$WORKERS" -ge 1 ]] || die "--workers deve ser >= 1"

# ----------------------------------------------------------------------------
# 1. Repositório oficial (openSUSE Build Service) + pacote
# ----------------------------------------------------------------------------
. /etc/os-release
OBS="https://download.opensuse.org/repositories/security:/zeek"

install_deb() {
  local repo="$1"
  log "Adicionando repositório $repo"
  apt-get update -qq
  apt-get install -y -qq curl gnupg ethtool ca-certificates >/dev/null
  echo "deb $OBS/$repo/ /" > /etc/apt/sources.list.d/security:zeek.list
  curl -fsSL "$OBS/$repo/Release.key" | gpg --dearmor --yes -o /etc/apt/trusted.gpg.d/security_zeek.gpg
  apt-get update -qq
  if ! DEBIAN_FRONTEND=noninteractive apt-get install -y "$PKG"; then
    warn "pacote $PKG indisponível; instalando 'zeek' (última versão)"
    DEBIAN_FRONTEND=noninteractive apt-get install -y zeek
  fi
}

install_rpm() {
  local repo="$1"
  log "Adicionando repositório $repo"
  dnf install -y -q curl ethtool >/dev/null
  curl -fsSL "$OBS/$repo/security:zeek.repo" -o /etc/yum.repos.d/security:zeek.repo
  if ! dnf install -y "$PKG"; then
    warn "pacote $PKG indisponível; instalando 'zeek' (última versão)"
    dnf install -y zeek
  fi
}

if [[ -x $PREFIX/bin/zeek ]]; then
  log "Zeek já instalado: $($PREFIX/bin/zeek --version) — pulando instalação do pacote"
else
  case "$ID" in
    ubuntu) install_deb "xUbuntu_${VERSION_ID}";;
    debian) install_deb "Debian_${VERSION_ID%%.*}";;
    rocky|almalinux|rhel|centos) install_rpm "CentOS_Stream_${VERSION_ID%%.*}";;
    fedora) install_rpm "Fedora_${VERSION_ID}";;
    *) die "distribuição '$ID' não suportada por este script.";;
  esac
fi
[[ -x $PREFIX/bin/zeek ]] || die "instalação falhou: $PREFIX/bin/zeek não encontrado."
log "Instalado: $($PREFIX/bin/zeek --version)"

echo "export PATH=$PREFIX/bin:\$PATH" > /etc/profile.d/zeek.sh
export PATH=$PREFIX/bin:$PATH

# ----------------------------------------------------------------------------
# 2. Placa de captura: up, modo promíscuo, sem offloading (persistente)
# ----------------------------------------------------------------------------
log "Preparando placa $IFACE (promíscuo, offloading desligado)"
cat > /usr/local/sbin/zeek-nic-setup <<EOF
#!/bin/sh
ip link set $IFACE up promisc on
for f in rx tx sg tso ufo gso gro lro rxvlan txvlan; do
  ethtool -K $IFACE \$f off 2>/dev/null || true
done
EOF
chmod 755 /usr/local/sbin/zeek-nic-setup

cat > /etc/systemd/system/zeek-nic.service <<EOF
[Unit]
Description=Prepara a placa $IFACE para captura do Zeek
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/zeek-nic-setup
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

# ----------------------------------------------------------------------------
# 3. Configuração do Zeek (backup dos originais em *.orig)
# ----------------------------------------------------------------------------
ETC=$PREFIX/etc
SITE=$PREFIX/share/zeek/site
for f in "$ETC/node.cfg" "$ETC/networks.cfg" "$ETC/zeekctl.cfg" "$SITE/local.zeek"; do
  [[ -f "$f" && ! -f "$f.orig" ]] && cp -a "$f" "$f.orig"
done

# Para o Zeek em execução ANTES de trocar o node.cfg: depois da troca o zeekctl
# não reconhece mais os processos antigos e eles ficam rodando (porta ocupada).
if [[ -x $PREFIX/bin/zeekctl && -f "$ETC/node.cfg" ]]; then
  log "Parando o Zeek atual"
  (cd / && $PREFIX/bin/zeekctl stop >/dev/null 2>&1) || true
fi

log "Gerando node.cfg ($WORKERS worker(s))"
if [[ "$WORKERS" -eq 1 ]]; then
  cat > "$ETC/node.cfg" <<EOF
# Gerado por install-zeek.sh — modo standalone
[zeek]
type=standalone
host=localhost
interface=$IFACE
EOF
else
  cat > "$ETC/node.cfg" <<EOF
# Gerado por install-zeek.sh — cluster local com AF_PACKET
[logger-1]
type=logger
host=localhost

[manager]
type=manager
host=localhost

[proxy-1]
type=proxy
host=localhost

[worker-1]
type=worker
host=localhost
interface=af_packet::$IFACE
lb_method=custom
lb_procs=$WORKERS
EOF
fi

log "Gerando networks.cfg"
{
  echo "# Redes internas (CIDR  descrição)"
  IFS=',' read -ra NETS <<< "$NETWORKS"
  for n in "${NETS[@]}"; do echo "$(echo "$n" | xargs)    Rede interna"; done
} > "$ETC/networks.cfg"

log "Ajustando zeekctl.cfg (retenção de ${RETENTION} dias, rotação a cada 1h)"
setcfg() { # chave valor
  if grep -qE "^\s*$1\s*=" "$ETC/zeekctl.cfg"; then
    sed -i -E "s|^\s*$1\s*=.*|$1 = $2|" "$ETC/zeekctl.cfg"
  else
    echo "$1 = $2" >> "$ETC/zeekctl.cfg"
  fi
}
setcfg LogRotationInterval 3600
setcfg LogExpireInterval "${RETENTION}day"
setcfg StatsLogEnable 1
setcfg MailTo root@localhost

log "Ativando logs em JSON e scripts úteis em local.zeek"
if ! grep -q "zeek-console" "$SITE/local.zeek"; then
  cat >> "$SITE/local.zeek" <<'EOF'

# ---- adicionado por install-zeek.sh (zeek-console) ----
# Logs em JSON (necessário para a console web)
@load policy/tuning/json-logs
# Registra MACs no conn.log
@load policy/protocols/conn/mac-logging
# Inventário de software e hosts conhecidos
@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
@load policy/frameworks/software/vulnerable
EOF
fi

# remove @load de scripts que não existem nesta versão (evita falha no check).
# Verifica SÓ os scripts que este instalador acrescenta; nunca mexe em outras
# linhas do local.zeek (pacotes do zkg, pacote de alertas etc.).
sed -i '/^@load policy\/misc\/scan$/d' "$SITE/local.zeek"
for s in policy/tuning/json-logs policy/protocols/conn/mac-logging policy/protocols/conn/known-hosts \
         policy/protocols/conn/known-services policy/frameworks/software/vulnerable; do
  [[ -f "$PREFIX/share/zeek/$s.zeek" || -d "$PREFIX/share/zeek/$s" ]] && continue
  warn "script '$s' não existe nesta versão do Zeek — removendo do local.zeek"
  sed -i "\|^@load $s\$|d" "$SITE/local.zeek"
done

# ----------------------------------------------------------------------------
# 4. Serviço systemd + cron do zeekctl
# ----------------------------------------------------------------------------
log "Criando serviço systemd 'zeek'"
cat > /etc/systemd/system/zeek.service <<EOF
[Unit]
Description=Zeek Network Security Monitor
After=network-online.target zeek-nic.service
Requires=zeek-nic.service

[Service]
Type=oneshot
ExecStart=$PREFIX/bin/zeekctl deploy
ExecStop=$PREFIX/bin/zeekctl stop
ExecReload=$PREFIX/bin/zeekctl deploy
RemainAfterExit=yes
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
EOF

# zeekctl cron: reinicia nós que caíram, rotaciona e expira logs
echo "*/5 * * * * root $PREFIX/bin/zeekctl cron >/dev/null 2>&1" > /etc/cron.d/zeek

systemctl daemon-reload
systemctl enable --now zeek-nic.service

log "Validando configuração (zeekctl check)"
zeekctl install >/dev/null
zeekctl check || die "zeekctl check falhou — revise $SITE/local.zeek"

log "Subindo o Zeek"
systemctl enable zeek.service
systemctl restart zeek.service
sleep 5
zeekctl status || true

cat <<EOF

=========================================================================
 Zeek no ar.
   Placa de captura : $IFACE
   Redes internas   : $NETWORKS
   Logs atuais      : $PREFIX/logs/current/
   Logs arquivados  : $PREFIX/logs/AAAA-MM-DD/

 Teste rápido (aguarde ~1 min de tráfego):
   tail -f $PREFIX/logs/current/conn.log
   zeekctl netstats        # pacotes recebidos/perdidos

 Próximo passo: sudo ./install-console.sh
=========================================================================
EOF
