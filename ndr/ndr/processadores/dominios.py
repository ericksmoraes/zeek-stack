"""dns.log -> dominios (primeira vez visto, volume, NXDOMAIN)."""
from __future__ import annotations

from datetime import datetime, timezone

from . import Processador


class Dominios(Processador):
    logs = ("dns",)

    def __init__(self, ctx):
        super().__init__(ctx)
        self.buf: dict[str, list] = {}
        self.novos: list[tuple[str, float]] = []

    def consumir(self, log, registros):
        buf = self.buf
        for r in registros:
            q = r.get("query")
            if not q or not isinstance(q, str):
                continue
            q = q.lower().rstrip(".")
            if not q or q.endswith(".arpa") or len(q) > 253:
                continue
            ts = float(r.get("ts") or 0)
            a = buf.get(q)
            if a is None:
                a = buf[q] = [ts, ts, 0, 0]
            elif ts < a[0]:
                a[0] = ts
            elif ts > a[1]:
                a[1] = ts
            a[2] += 1
            if r.get("rcode_name") == "NXDOMAIN":
                a[3] += 1

    def pendentes(self):
        return len(self.buf)

    def gravar(self, cur):
        self.novos = []
        if not self.buf:
            return
        cur.execute("CREATE TEMP TABLE IF NOT EXISTS _dominios (LIKE dominios) ON COMMIT DELETE ROWS")
        with cur.copy("COPY _dominios (nome, primeiro, ultimo, consultas, nxdomain) FROM STDIN") as cp:
            for nome, (p, u, c, nx) in self.buf.items():
                cp.write_row((nome, datetime.fromtimestamp(p, timezone.utc),
                              datetime.fromtimestamp(u, timezone.utc), c, nx))
        cur.execute("""
            INSERT INTO dominios AS t SELECT * FROM _dominios
            ON CONFLICT (nome) DO UPDATE SET
                primeiro  = least(t.primeiro, excluded.primeiro),
                ultimo    = greatest(t.ultimo, excluded.ultimo),
                consultas = t.consultas + excluded.consultas,
                nxdomain  = t.nxdomain + excluded.nxdomain
            RETURNING nome, (xmax = 0), extract(epoch FROM primeiro)""")
        self.novos = [(n, float(p)) for n, ins, p in cur.fetchall() if ins]

    def limpar(self):
        self.buf = {}
