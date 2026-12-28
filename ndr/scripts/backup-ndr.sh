#!/usr/bin/env bash
# Backup da plataforma NDR: banco (pg_dump -Fc) + configurações. Roda pelo timer zeek-ndr-backup.
#   BACKUP_DIR (padrão /var/backups/zeek-ndr)   BACKUP_DIAS (padrão 14)
#   BACKUP_COMPLETO=1 inclui os fluxos por hora (grandes; por padrão só a estrutura deles)
set -euo pipefail
DIR=${BACKUP_DIR:-/var/backups/zeek-ndr}; DIAS=${BACKUP_DIAS:-14}
[[ -f /etc/default/zeek-ndr-backup ]] && . /etc/default/zeek-ndr-backup
DIR=${BACKUP_DIR:-$DIR}; DIAS=${BACKUP_DIAS:-$DIAS}
umask 077
mkdir -p "$DIR"; chmod 700 "$DIR"
T=$(date +%Y%m%d-%H%M)
EXCL=()
[[ "${BACKUP_COMPLETO:-0}" == "1" ]] || EXCL=(--exclude-table-data='fluxos_hora*')
sudo -u postgres pg_dump -Fc -Z 6 --lock-wait-timeout=120s "${EXCL[@]}" ndr > "$DIR/ndr-$T.dump.tmp"
mv "$DIR/ndr-$T.dump.tmp" "$DIR/ndr-$T.dump"
tar -czf "$DIR/config-$T.tar.gz" --ignore-failed-read \
    /etc/zeek-ndr.conf /etc/zeek-console.env /etc/default/zeek-ndr-backup \
    /opt/zeek/etc/node.cfg /opt/zeek/etc/networks.cfg /opt/zeek/etc/zeekctl.cfg \
    /opt/zeek/share/zeek/site/local.zeek /opt/zeek/share/zeek/site/alertas 2>/dev/null || true
find "$DIR" -maxdepth 1 \( -name 'ndr-*.dump' -o -name 'config-*.tar.gz' \) -mtime +"$DIAS" -delete
B=$(stat -c %s "$DIR/ndr-$T.dump")
sudo -u postgres psql -qtA ndr -c "INSERT INTO servico_status (nome, ts, info) VALUES ('backup', now(),
  jsonb_build_object('arquivo', 'ndr-$T.dump', 'bytes', $B, 'dir', '$DIR'))
  ON CONFLICT (nome) DO UPDATE SET ts = now(), info = excluded.info" >/dev/null
echo "backup ok: $DIR/ndr-$T.dump ($((B / 1048576)) MB) e config-$T.tar.gz"
