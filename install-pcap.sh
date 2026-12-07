#!/usr/bin/env bash
# =============================================================================
#  install-pcap.sh — Gravação contínua de pacotes (pcap) com limpeza automática
#
#  Uso:
#    sudo ./install-pcap.sh --iface enp1s0 [--pasta /var/lib/zeek-pcap]
#                           [--limite-gb 0] [--horas 0] [--snaplen 0]
#                           [--filtro "not host 10.100.1.30"]
#
#  --iface      placa da porta espelhada (a mesma do Zeek)            (obrigatório)
#  --pasta      onde guardar os pcaps (de preferência um disco separado)
#  --limite-gb  espaço máximo dos pcaps em GB (0 = 50% do disco da pasta)
#  --horas      apagar o que tiver mais de N horas (0 = só pelo espaço)
#  --snaplen    bytes guardados por pacote (0 = inteiro; 256 = só cabeçalhos)
#  --filtro     filtro BPF do que NÃO gravar (backup, storage...)
#
#  Os arquivos mais antigos são apagados automaticamente a cada minuto quando
#  passam do limite, quando o disco fica com menos de 15% livre ou quando passam
#  de --horas. A console usa os pcaps para o botão "Pacotes" e a aba Pacotes.
# =============================================================================
set -euo pipefail
IFACE=""; PASTA=/var/lib/zeek-pcap; LIMITE=0; HORAS=0; SNAP=0; FILTRO=""; MUDAR_FILTRO=0
DEST=/opt/zeek-pcap; CONF=/etc/zeek-pcap.conf; U=zeekpcap
SRC="$(cd "$(dirname "$0")" && pwd)/pcap"

log()  { echo -e "\e[1;32m[pcap]\e[0m $*"; }
warn() { echo -e "\e[1;33m[aviso]\e[0m $*"; }
die()  { echo -e "\e[1;31m[erro]\e[0m $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface) IFACE="$2"; shift 2;;
    --pasta) PASTA="$2"; shift 2;;
    --limite-gb) LIMITE="$2"; shift 2;;
    --horas) HORAS="$2"; shift 2;;
    --snaplen) SNAP="$2"; shift 2;;
    --filtro) FILTRO="$2"; MUDAR_FILTRO=1; shift 2;;
    -h|--help) sed -n '2,21p' "$0"; exit 0;;
    *) die "opção desconhecida: $1";;
  esac
done
[[ $EUID -eq 0 ]] || die "rode como root (sudo)."
[[ -n "$IFACE" ]] || die "informe a placa com --iface"
[[ -e /sys/class/net/$IFACE ]] || die "placa '$IFACE' não existe."
[[ "$LIMITE$HORAS$SNAP" =~ ^[0-9]+$ ]] || die "--limite-gb, --horas e --snaplen devem ser números"
[[ -f "$SRC/capturar.sh" ]] || die "pasta pcap/ não encontrada ao lado deste script."
cd /

# ---------------------------------------------------------------- dependências e usuário
command -v tcpdump >/dev/null || { log "Instalando tcpdump"; apt-get install -y -qq tcpdump >/dev/null 2>&1 || dnf install -y -q tcpdump >/dev/null; }
command -v setfacl >/dev/null || { apt-get install -y -qq acl >/dev/null 2>&1 || dnf install -y -q acl >/dev/null 2>&1 || true; }
id $U >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $U

install -d -o $U -g $U -m 750 "$PASTA"
# a console (usuário zeekweb) lê os pcaps para recortar e analisar
if id zeekweb >/dev/null 2>&1; then
  setfacl -m u:zeekweb:rx "$PASTA"
  setfacl -d -m u:zeekweb:r "$PASTA"
fi

# ---------------------------------------------------------------- arquivos
install -d -m 755 $DEST
install -m 755 "$SRC/capturar.sh" "$SRC/limpar-pcap.sh" $DEST/
[[ -f $CONF ]] || install -m 644 "$SRC/zeek-pcap.conf" $CONF
setv() { sed -i -E "s|^$1=.*|$1=$2|" $CONF; }
setv INTERFACE "$IFACE"; setv PASTA "$PASTA"; setv LIMITE_GB "$LIMITE"; setv HORAS_MAX "$HORAS"; setv SNAPLEN "$SNAP"
[[ $MUDAR_FILTRO -eq 1 ]] && setv FILTRO "\"$FILTRO\""
# a console precisa saber onde estão os pcaps
if [[ -f /etc/zeek-console.env ]]; then
  sed -i '/^PCAP_DIR=/d;/^PCAP_ROTACAO=/d' /etc/zeek-console.env
  rot=$(. $CONF; echo "${ROTACAO:-60}")
  printf 'PCAP_DIR=%s\nPCAP_ROTACAO=%s\n' "$PASTA" "$rot" >> /etc/zeek-console.env
fi
# o analisador de pacotes da console usa a biblioteca scapy
if [[ -x /opt/zeek-console/venv/bin/pip ]]; then
  log "Instalando o scapy na console (analisador de pacotes)"
  /opt/zeek-console/venv/bin/pip install -q "scapy>=2.5" || warn "não foi possível instalar o scapy; o download funciona, a análise na tela não."
fi

# ---------------------------------------------------------------- serviços
cat > /etc/systemd/system/zeek-pcap.service <<EOF
[Unit]
Description=Gravação contínua de pacotes (pcap) para a Zeek Console
After=network-online.target zeek-nic.service

[Service]
ExecStart=$DEST/capturar.sh
Restart=always
RestartSec=5
Nice=-5

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/zeek-pcap-limpeza.service <<EOF
[Unit]
Description=Apaga os pcaps mais antigos (limite de espaço/tempo)

[Service]
Type=oneshot
ExecStart=$DEST/limpar-pcap.sh
EOF
cat > /etc/systemd/system/zeek-pcap-limpeza.timer <<EOF
[Unit]
Description=Limpeza dos pcaps a cada minuto

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now zeek-pcap-limpeza.timer >/dev/null
systemctl enable zeek-pcap >/dev/null
systemctl restart zeek-pcap

# ---------------------------------------------------------------- conferência e estimativa
log "Medindo o tráfego por 15 segundos para estimar quanto tempo cabe no disco"
b0=$(cat /sys/class/net/$IFACE/statistics/rx_bytes); sleep 15; b1=$(cat /sys/class/net/$IFACE/statistics/rx_bytes)
systemctl is-active --quiet zeek-pcap || { journalctl -u zeek-pcap -n 20 --no-pager; die "a gravação não subiu."; }
if ! ls "$PASTA"/[0-9]*.pcap >/dev/null 2>&1; then
  warn "nenhum arquivo gravado ainda. Se persistir, veja: journalctl -u zeek-pcap -n 30"
  dmesg 2>/dev/null | grep -i 'apparmor="DENIED".*tcpdump' | tail -2 && \
    warn "o AppArmor bloqueou o tcpdump. Rode: aa-complain /usr/bin/tcpdump  (ou ajuste /etc/apparmor.d/usr.bin.tcpdump)"
fi
. $CONF
fs=$(df -B1 --output=size "$PASTA" | tail -1)
if (( LIMITE_GB > 0 )); then lim=$((LIMITE_GB * 1073741824)); else lim=$((fs / 2)); fi
taxa=$(( (b1 - b0) / 15 ))
if (( SNAPLEN > 0 && SNAPLEN < 1500 )); then taxa=$(( taxa * SNAPLEN / 900 )); fi   # estimativa grosseira
python3 - "$taxa" "$lim" "$HORAS_MAX" <<'PY'
import sys
taxa, lim, horas = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
gbh = taxa * 3600 / 1024**3
print(f"[pcap] tráfego agora: {taxa*8/1e6:.0f} Mbit/s  ->  ~{gbh:.0f} GB por hora de pcap")
if taxa > 0:
    cabem = lim / (taxa * 3600)
    if horas and horas < cabem: cabem = horas
    print(f"[pcap] com o limite de {lim/1024**3:.0f} GB, ficam disponíveis ~{cabem:.1f} hora(s) de pacotes")
PY

cat <<EOF

=========================================================================
 Gravação de pacotes ativa.
   Pasta         : $PASTA   (arquivos de ${ROTACAO}s)
   Configuração  : $CONF
   Limpeza       : a cada minuto (zeek-pcap-limpeza.timer)
   Acompanhar    : journalctl -u zeek-pcap -u zeek-pcap-limpeza -f

 Reinicie a console para ela enxergar os pcaps:  systemctl restart zeek-console
=========================================================================
EOF
