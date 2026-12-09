"""notice.log (detecções do Zeek e do pacote de alertas) -> alertas da plataforma."""
from __future__ import annotations

from . import Processador

CAMPOS_EVIDENCIA = ("msg", "sub", "uid", "fuid", "file_desc", "file_mime_type", "n", "peer_descr")


class Notices(Processador):
    logs = ("notice",)

    def consumir(self, log, registros):
        g = self.ctx.alertas
        for r in registros:
            regra = r.get("note")
            if not regra:
                continue
            try:
                ts = float(r.get("ts"))
            except (TypeError, ValueError):
                continue
            src = r.get("src") or r.get("id.orig_h")
            dst = r.get("dst") or r.get("id.resp_h")
            porta = r.get("p") if r.get("p") is not None else r.get("id.resp_p")
            g.adicionar(
                regra=regra, origem="zeek", ts=ts, severidade=r.get("severidade"),
                src=src, dst=dst, porta=int(porta) if porta is not None else None,
                proto=r.get("proto"), descricao=r.get("msg"), categoria=r.get("categoria"),
                evidencia={k: r[k] for k in CAMPOS_EVIDENCIA if r.get(k) not in (None, "")},
                uid=r.get("uid"))

    def pendentes(self):
        return self.ctx.alertas.pendentes()
