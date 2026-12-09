"""conn.log -> fluxos_hora (resumo por hora de origem, destino, porta e protocolo)."""
from __future__ import annotations

from datetime import datetime, timezone

from ..db import garantir_particoes
from . import Processador

FALHAS = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}


class Fluxos(Processador):
    logs = ("conn",)

    def __init__(self, ctx):
        super().__init__(ctx)
        self.buf: dict[tuple, list] = {}

    def consumir(self, log, registros):
        buf = self.buf
        for r in registros:
            try:
                ts = float(r["ts"])
                src, dst = r["id.orig_h"], r["id.resp_h"]
                dport = int(r.get("id.resp_p") or 0)
            except (KeyError, TypeError, ValueError):
                continue
            hora = int(ts // 3600 * 3600)
            k = (hora, src, dst, dport, r.get("proto") or "?")
            a = buf.get(k)
            if a is None:
                a = buf[k] = [None, 0, 0, 0, 0, 0, 0.0]
            if r.get("service"):
                a[0] = r["service"]
            a[1] += 1
            if r.get("conn_state") in FALHAS:
                a[2] += 1
            a[3] += int(r.get("orig_bytes") or 0)
            a[4] += int(r.get("resp_bytes") or 0)
            a[5] += int(r.get("orig_pkts") or 0) + int(r.get("resp_pkts") or 0)
            a[6] += float(r.get("duration") or 0)

    def pendentes(self):
        return len(self.buf)

    def gravar(self, cur):
        if not self.buf:
            return
        dias = {datetime.fromtimestamp(k[0], timezone.utc).date() for k in self.buf}
        garantir_particoes(cur, "fluxos_hora", dias)
        cur.execute("CREATE TEMP TABLE IF NOT EXISTS _fluxos (LIKE fluxos_hora) ON COMMIT DELETE ROWS")
        with cur.copy("COPY _fluxos (hora, src, dst, dport, proto, servico, conexoes, falhas, "
                      "bytes_env, bytes_rec, pacotes, duracao) FROM STDIN") as cp:
            for (hora, src, dst, dport, proto), a in self.buf.items():
                cp.write_row((datetime.fromtimestamp(hora, timezone.utc), src, dst, dport, proto, *a))
        cur.execute("""
            INSERT INTO fluxos_hora SELECT * FROM _fluxos
            ON CONFLICT (hora, src, dst, dport, proto) DO UPDATE SET
                servico   = coalesce(excluded.servico, fluxos_hora.servico),
                conexoes  = fluxos_hora.conexoes + excluded.conexoes,
                falhas    = fluxos_hora.falhas + excluded.falhas,
                bytes_env = fluxos_hora.bytes_env + excluded.bytes_env,
                bytes_rec = fluxos_hora.bytes_rec + excluded.bytes_rec,
                pacotes   = fluxos_hora.pacotes + excluded.pacotes,
                duracao   = fluxos_hora.duracao + excluded.duracao""")

    def limpar(self):
        self.buf = {}
