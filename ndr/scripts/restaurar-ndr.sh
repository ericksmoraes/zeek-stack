#!/usr/bin/env bash
# Restaura um backup da plataforma NDR.
#   sudo restaurar-ndr.sh /var/backups/zeek-ndr/ndr-AAAAMMDD-HHMM.dump [--com-config]
# Para os serviços, recria o banco a partir do dump e sobe tudo de novo.
# --com-config também devolve /etc/zeek-ndr.conf, /etc/zeek-console.env e os arquivos do Zeek
# guardados no config-*.tar.gz do mesmo horário.
set -euo pipefail
D=${1:-}; [[ -f "$D" ]] || { echo "uso: $0 arquivo.dump [--com-config]"; exit 1; }
[[ $EUID -eq 0 ]] || { echo "rode como root"; exit 1; }
read -r -p "Isto SUBSTITUI o banco ndr atual pelo backup $(basename "$D"). Digite RESTAURAR: " R
[[ "$R" == "RESTAURAR" ]] || { echo "cancelado"; exit 1; }
SV="zeek-ndr-ingestor zeek-ndr-motor zeek-ndr-saida zeek-console"
systemctl stop $SV 2>/dev/null || true
OWNER=ndr
sudo -u postgres psql -qtAc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='ndr' AND pid <> pg_backend_pid()" >/dev/null
sudo -u postgres dropdb --if-exists ndr_antigo
sudo -u postgres psql -qtAc "ALTER DATABASE ndr RENAME TO ndr_antigo"
sudo -u postgres createdb -O $OWNER ndr
if ! sudo -u postgres pg_restore -d ndr --no-owner --role=$OWNER "$D"; then
  echo "pg_restore reportou erros (veja acima). O banco anterior foi guardado como ndr_antigo."
fi
if [[ "${2:-}" == "--com-config" ]]; then
  C="$(dirname "$D")/config-$(basename "$D" .dump | sed 's/^ndr-//').tar.gz"
  [[ -f "$C" ]] && tar -xzf "$C" -C / && echo "configuração restaurada de $(basename "$C")"
fi
# permissões da console (o papel ndr_console já existe no servidor)
if sudo -u postgres psql -qtAc "SELECT 1 FROM pg_roles WHERE rolname='ndr_console'" | grep -q 1; then
  sudo -u postgres psql -q ndr -f /opt/zeek-ndr/permissoes-console.sql
fi
systemctl start zeek-ndr-ingestor zeek-ndr-motor 2>/dev/null || true
systemctl start zeek-ndr-saida 2>/dev/null || true
systemctl start zeek-console 2>/dev/null || true
echo "restaurado. Depois de conferir, apague o banco anterior: sudo -u postgres dropdb ndr_antigo"
