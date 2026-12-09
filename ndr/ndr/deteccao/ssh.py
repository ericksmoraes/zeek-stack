"""SSH suspeito (ssh.log):
  * força bruta: muitas autenticações falhas da mesma origem    -> NDR::SSH_Forca_Bruta (alta)
  * sucesso depois da força bruta                              -> NDR::SSH_Forca_Bruta_Sucesso (crítica)
  * login da internet aceito num servidor interno              -> NDR::SSH_Login_Externo (alta)
  * máquina interna abrindo sessão SSH na internet             -> NDR::SSH_Saida_Internet (baixa)
"""
from __future__ import annotations

from collections import defaultdict, deque

from ..processadores import Processador
from . import ListaRedes


class SSH(Processador):
    logs = ("ssh",)

    def __init__(self, ctx):
        super().__init__(ctx)
        d = ctx.cfg["deteccao"]
        self.c = d["ssh"]
        self.ativo = self.c["ativo"]
        self.admin = ListaRedes(d["hosts_admin"])
        self.ignorar = ListaRedes(d["ignorar"])
        self.falhas: dict[str, deque] = defaultdict(lambda: deque(maxlen=5000))
        self.forca_bruta: dict[str, float] = {}
        self.alertado: dict[tuple, float] = {}

    def _alertar(self, regra, ts, src, dst, porta, sev, desc, ev, uid, intervalo=3600):
        k = (regra, src, dst)
        if self.alertado.get(k, -1e18) > ts - intervalo:
            return
        self.alertado[k] = ts
        self.ctx.alertas.adicionar(regra=regra, origem="ndr", ts=ts, src=src, dst=dst, porta=porta,
                                   proto="tcp", severidade=sev, descricao=desc, evidencia=ev, uid=uid)

    def consumir(self, log, registros):
        if not self.ativo:
            return
        interno = self.ctx.rede.interno
        for r in registros:
            src, dst = r.get("id.orig_h"), r.get("id.resp_h")
            if not src or src in self.ignorar:
                continue
            try:
                ts = float(r["ts"])
                porta = int(r.get("id.resp_p") or 22)
            except (KeyError, TypeError, ValueError):
                continue
            ok = r.get("auth_success")
            tentativas = int(r.get("auth_attempts") or 0)
            ev = {"cliente": r.get("client"), "servidor": r.get("server"), "tentativas": tentativas}
            uid = r.get("uid")
            if ok is False or (ok is None and tentativas > 1):
                f = self.falhas[src]
                for _ in range(max(1, tentativas)):
                    f.append((ts, dst))
                while f and f[0][0] < ts - self.c["janela_s"]:
                    f.popleft()
                if len(f) >= self.c["falhas_limite"]:
                    alvos = sorted({x[1] for x in f})
                    self.forca_bruta[src] = ts
                    self._alertar("NDR::SSH_Forca_Bruta", ts, src, dst if len(alvos) == 1 else None, porta, "alta",
                                  f"{src} errou a senha SSH {len(f)} vezes em {self.c['janela_s'] // 60} min "
                                  f"({len(alvos)} servidor(es))", {**ev, "falhas": len(f), "alvos": alvos[:20]}, uid)
            elif ok is True:
                if self.forca_bruta.get(src, -1e18) > ts - 6 * 3600:
                    self._alertar("NDR::SSH_Forca_Bruta_Sucesso", ts, src, dst, porta, "critica",
                                  f"{src} conseguiu entrar por SSH em {dst} depois de uma força bruta", ev, uid)
                elif not interno(src) and interno(dst):
                    self._alertar("NDR::SSH_Login_Externo", ts, src, dst, porta, "alta",
                                  f"Login SSH vindo da internet ({src}) aceito em {dst}", ev, uid, 86400)
                elif interno(src) and not interno(dst) and self.c["alertar_saida_internet"] \
                        and src not in self.admin:
                    self._alertar("NDR::SSH_Saida_Internet", ts, src, dst, porta, "baixa",
                                  f"{src} abriu sessão SSH no servidor externo {dst}:{porta}", ev, uid, 86400)
