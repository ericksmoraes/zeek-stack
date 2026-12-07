#!/usr/bin/env bash
# Grava o tráfego em arquivos de ROTACAO segundos, nomeados pela hora de início (época).
set -euo pipefail
. /etc/zeek-pcap.conf
args=(-i "$INTERFACE" -n -s "$SNAPLEN" -B $((BUFFER_MB * 1024)) -G "$ROTACAO" -w "$PASTA/%s.pcap" -Z zeekpcap)
[[ -n "${FILTRO:-}" ]] && args+=("$FILTRO")
exec /usr/bin/tcpdump "${args[@]}"
