#!/usr/bin/env bash
# Apaga os pcaps mais antigos quando passam do limite de espaço, quando o disco
# fica com pouco espaço livre ou quando ficam mais velhos que HORAS_MAX.
# Roda a cada minuto (zeek-pcap-limpeza.timer). Nunca apaga os 2 arquivos mais novos.
set -uo pipefail
. /etc/zeek-pcap.conf
cd "$PASTA" 2>/dev/null || exit 0

mapfile -t arqs < <(find . -maxdepth 1 -name '[0-9]*.pcap' -printf '%f\n' | sort -n)
n=${#arqs[@]}
(( n > 2 )) || exit 0

total=0
declare -A tam
for f in "${arqs[@]}"; do s=$(stat -c %s "$f" 2>/dev/null || echo 0); tam[$f]=$s; total=$((total + s)); done
fs=$(df -B1 --output=size "$PASTA" | tail -1)
livre=$(df -B1 --output=avail "$PASTA" | tail -1)
if (( LIMITE_GB > 0 )); then limite=$((LIMITE_GB * 1024 * 1024 * 1024)); else limite=$((fs / 2)); fi
min_livre=$((fs * LIVRE_MIN_PCT / 100))
corte=0; (( HORAS_MAX > 0 )) && corte=$(( $(date +%s) - HORAS_MAX * 3600 ))

apagados=0; liberado=0
for (( i = 0; i < n - 2; i++ )); do
  f=${arqs[$i]}; ts=${f%.pcap}
  if (( total > limite || livre < min_livre || ts < corte )); then
    rm -f -- "$f" && { total=$((total - tam[$f])); livre=$((livre + tam[$f])); liberado=$((liberado + tam[$f])); apagados=$((apagados + 1)); }
  else
    break
  fi
done
(( apagados > 0 )) && echo "limpeza: $apagados arquivo(s) apagado(s), $((liberado / 1024 / 1024)) MB liberados; pcaps ocupam $((total / 1024 / 1024 / 1024)) GB de limite $((limite / 1024 / 1024 / 1024)) GB"
exit 0
