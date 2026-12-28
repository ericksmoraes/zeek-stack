"""Comunicação interna nova: hosts que nunca tinham conversado entre si.

Grava todo par interno (origem, destino, porta) com conexão estabelecida. Depois do
período de aprendizado, um par novo gera alerta quando:
  * a porta é administrativa (SMB, RPC, RDP, WinRM, SSH, VNC, Telnet) e a origem não é
    uma máquina de administração  -> NDR::Lateral_Porta_Administrativa_Nova
  * origem e destino são servidores -> NDR::Lateral_Entre_Servidores_Nova
Servidor = destino com muitos clientes distintos (aprendido) ou listado na configuração.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

from ..processadores import Processador
from . import ListaRedes

ESTABELECIDA = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}
NOMES_PORTA = {22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS/SMB", 445: "SMB", 3389: "RDP",
               5900: "VNC", 5985: "WinRM", 5986: "WinRM (TLS)"}


class Lateral(Processador):
    logs = ("conn",)

    def __init__(self, ctx):
        super().__init__(ctx)
        d = ctx.cfg["deteccao"]
        self.c = d["lateral"]
        self.ativo = self.c["ativo"]
        self.aprendizado = d["aprendizado_dias"] * 86400
        self.admin = ListaRedes(d["hosts_admin"])
        self.servidores_cfg = ListaRedes(d["servidores"])
        self.ignorar = ListaRedes(d["ignorar"])
        self.portas_admin = set(self.c["portas_admin"])
        self.portas_ignoradas = set(self.c.get("portas_ignoradas", []))
        self.portas_servico = set(self.c.get("portas_servico_servidor", []))
        self.buf: dict[tuple, list] = {}
        self.inicio: float | None = None
        self._servidores: set[str] = set()
        self._servidores_em: float | None = None

    def consumir(self, log, registros):
        if not self.ativo:
            return
        interno = self.ctx.rede.interno
        for r in registros:
            src, dst = r.get("id.orig_h"), r.get("id.resp_h")
            if src == dst or not interno(src) or not interno(dst):
                continue
            if r.get("conn_state") not in ESTABELECIDA:
                continue
            try:
                dport = int(r.get("id.resp_p") or 0)
                ts = float(r["ts"])
            except (KeyError, TypeError, ValueError):
                continue
            if dport >= 49152:       # portas dinâmicas (RPC, FTP passivo...) não formam perfil estável
                continue
            if dport in self.portas_ignoradas:   # ex.: 7680 Delivery Optimization (P2P de updates)
                continue
            k = (src, dst, dport, r.get("proto") or "tcp")
            a = self.buf.get(k)
            if a is None:
                self.buf[k] = [ts, ts, 1]
            else:
                a[0] = min(a[0], ts)
                a[1] = max(a[1], ts)
                a[2] += 1

    def pendentes(self):
        return len(self.buf)

    def _eh_servidor(self, cur, ip: str) -> bool:
        if ip in self.servidores_cfg:
            return True
        if self._servidores_em is None or time.monotonic() - self._servidores_em > 3600:
            cur.execute("SELECT host(dst) FROM pares_internos GROUP BY dst HAVING count(DISTINCT src) >= %s",
                        (self.c["clientes_para_servidor"],))
            self._servidores = {r[0] for r in cur.fetchall()}
            self._servidores_em = time.monotonic()
        return ip in self._servidores

    def gravar(self, cur):
        if not self.buf:
            return
        if self.inicio is None:
            cur.execute("SELECT extract(epoch FROM min(primeiro)) FROM pares_internos")
            v = cur.fetchone()[0]
            self.inicio = float(v) if v is not None else min(a[0] for a in self.buf.values())
        cur.execute("CREATE TEMP TABLE IF NOT EXISTS _pares (LIKE pares_internos) ON COMMIT DELETE ROWS")
        with cur.copy("COPY _pares (src, dst, dport, proto, primeiro, ultimo, conexoes) FROM STDIN") as cp:
            for (s, d, p, pr), (a, b, n) in self.buf.items():
                cp.write_row((s, d, p, pr, datetime.fromtimestamp(a, timezone.utc),
                              datetime.fromtimestamp(b, timezone.utc), n))
        cur.execute("""
            INSERT INTO pares_internos AS t SELECT * FROM _pares
            ON CONFLICT (src, dst, dport, proto) DO UPDATE SET
                primeiro = least(t.primeiro, excluded.primeiro),
                ultimo = greatest(t.ultimo, excluded.ultimo),
                conexoes = t.conexoes + excluded.conexoes
            RETURNING host(src), host(dst), dport, proto, extract(epoch FROM primeiro), (xmax = 0)""")
        for src, dst, dport, proto, primeiro, inserido in cur.fetchall():
            primeiro = float(primeiro)
            if not inserido or primeiro - self.inicio < self.aprendizado or src in self.ignorar:
                continue
            n = self.buf.get((src, dst, dport, proto), [0, 0, 0])[2]
            # serviço de arquivo/AD (SMB/RPC) indo para um servidor é normal; para uma estação, não
            servico_para_servidor = dport in self.portas_servico and self._eh_servidor(cur, dst)
            if dport in self.portas_admin and src not in self.admin and not servico_para_servidor:
                servico = NOMES_PORTA.get(dport, str(dport))
                self.ctx.alertas.adicionar(
                    regra="NDR::Lateral_Porta_Administrativa_Nova", origem="ndr", ts=primeiro,
                    src=src, dst=dst, porta=dport, proto=proto,
                    severidade="alta" if dport in (3389, 5985, 5986, 5900, 23) else "media",
                    descricao=f"{src} acessou {servico} em {dst} pela primeira vez (nunca tinham se comunicado)",
                    evidencia={"servico": servico, "conexoes": n, "primeira_vez": primeiro})
            elif self._eh_servidor(cur, src) and self._eh_servidor(cur, dst):
                self.ctx.alertas.adicionar(
                    regra="NDR::Lateral_Entre_Servidores_Nova", origem="ndr", ts=primeiro,
                    src=src, dst=dst, porta=dport, proto=proto, severidade="baixa",
                    descricao=f"Servidor {src} passou a se comunicar com o servidor {dst} na porta {dport}/{proto}",
                    evidencia={"conexoes": n, "primeira_vez": primeiro})

    def limpar(self):
        self.buf = {}
