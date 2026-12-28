"""Beaconing: máquina interna contatando o mesmo destino externo em intervalos regulares
(típico de implante de C2). Pontuação inspirada no RITA:

  regularidade_tempo  = 1 - MAD(intervalos) / mediana(intervalos)
  regularidade_tamanho = 1 - MAD(bytes enviados) / mediana(bytes enviados)
  pontuação = 0,7 x tempo + 0,3 x tamanho        (1,0 = perfeitamente periódico)

Para reduzir falsos positivos: exige um mínimo de conexões e de duração, ignora portas e
destinos configurados e descarta destinos contatados de forma periódica por muitas
máquinas (prevalência alta = software legítimo, como antivírus e atualizações).
"""
from __future__ import annotations

from collections import OrderedDict, defaultdict

from ..processadores import Processador
from . import ListaRedes, mediana

REGRA = "NDR::Beaconing"


class Beaconing(Processador):
    logs = ("conn", "ssl", "http")

    def __init__(self, ctx):
        super().__init__(ctx)
        c = ctx.cfg["deteccao"]["beaconing"]
        self.c = c
        self.ativo = c["ativo"]
        self.portas_ign = set(c["portas_ignoradas"])
        self.dst_ign = ListaRedes(c["destinos_ignorados"])
        self.dom_ign = [d.lower().lstrip(".") for d in c.get("dominios_ignorados", [])]
        self.ignorar = ListaRedes(ctx.cfg["deteccao"]["ignorar"])
        self.estado: OrderedDict[tuple, list] = OrderedDict()   # chave -> [deque ts, deque bytes]
        self.nomes: dict[tuple, str] = {}                        # chave -> SNI / Host HTTP
        self.alertado: dict[tuple, float] = {}
        self.proxima = None
        self.agora = 0.0

    def _dom_ignorado(self, nome: str | None) -> bool:
        if not nome:
            return False
        n = nome.lower().rstrip(".")
        return any(n == d or n.endswith("." + d) for d in self.dom_ign)

    def consumir(self, log, registros):
        if not self.ativo:
            return
        interno = self.ctx.rede.interno
        for r in registros:
            src, dst = r.get("id.orig_h"), r.get("id.resp_h")
            if not interno(src) or interno(dst):
                continue
            try:
                ts = float(r["ts"])
                dport = int(r.get("id.resp_p") or 0)
            except (KeyError, TypeError, ValueError):
                continue
            k = (src, dst, dport)
            if log == "conn":
                if dport in self.portas_ign or dst in self.dst_ign or src in self.ignorar:
                    continue
                e = self.estado.get(k)
                if e is None:
                    # listas simples (bem mais leves que deque para as muitas chaves com 1 conexão)
                    e = self.estado[k] = [[], [], r.get("proto") or "tcp"]
                else:
                    self.estado.move_to_end(k)
                e[0].append(ts)
                e[1].append(int(r.get("orig_bytes") or 0))
                if len(e[0]) > 200:
                    del e[0][:-150], e[1][:-150]
                if ts > self.agora:
                    self.agora = ts
                    if self.proxima is None:
                        self.proxima = ts + self.c["avaliar_a_cada_s"]
                    elif ts >= self.proxima:
                        self.avaliar()
                        self.proxima = ts + self.c["avaliar_a_cada_s"]
            elif k in self.estado:
                nome = r.get("server_name") if log == "ssl" else r.get("host")
                if nome:
                    self.nomes[k] = str(nome)[:200]
        while len(self.estado) > self.c["max_chaves"]:
            k, _ = self.estado.popitem(last=False)
            self.nomes.pop(k, None)

    def gravar(self, cur):
        # o ssl/http.log pode chegar depois da avaliação: completa o nome e remove telemetria web/CDN
        for aid in [aid for aid, a in self.ctx.alertas.buf.items() if a["regra"] == REGRA
                    and self._dom_ignorado(self.nomes.get((a["src"], a["dst"], a["porta"])))]:
            del self.ctx.alertas.buf[aid]
        for a in self.ctx.alertas.buf.values():
            if a["regra"] != REGRA:
                continue
            nome = self.nomes.get((a["src"], a["dst"], a["porta"]))
            if nome:
                for ev in a["evidencias"]:
                    if not ev.get("destino_nome"):
                        ev["destino_nome"] = nome
                if a["descricao"] and nome not in a["descricao"]:
                    a["descricao"] = a["descricao"].replace(f" {a['dst']}:", f" {nome} ({a['dst']}):", 1)

    # ------------------------------------------------------------------ avaliação
    def pontuar(self, tss, tamanhos) -> tuple[float, float, int] | None:
        ts = sorted(tss)
        # conexões quase simultâneas (< 1 s) contam como uma só "chamada"
        chamadas = [ts[0]]
        for t in ts[1:]:
            if t - chamadas[-1] >= 1.0:
                chamadas.append(t)
        if len(chamadas) < self.c["min_conexoes"] or chamadas[-1] - chamadas[0] < self.c["duracao_min_s"]:
            return None
        deltas = [b - a for a, b in zip(chamadas, chamadas[1:])]
        med = mediana(deltas)
        if not (self.c["intervalo_min_s"] <= med <= self.c["intervalo_max_s"]):
            return None
        mad = mediana([abs(d - med) for d in deltas])
        reg_t = 1 - min(1.0, mad / med)
        tam = list(tamanhos)
        med_b = mediana(tam)
        reg_b = 1 - min(1.0, mediana([abs(b - med_b) for b in tam]) / max(med_b, 1))
        return 0.7 * reg_t + 0.3 * reg_b, med, len(chamadas)

    def avaliar(self):
        limite_inativo = self.agora - 2 * max(self.c["duracao_min_s"], self.c["intervalo_max_s"])
        for k in [k for k, e in self.estado.items() if e[0][-1] < limite_inativo]:
            del self.estado[k]
            self.nomes.pop(k, None)
        self.alertado = {k: t for k, t in self.alertado.items() if t > self.agora - 6 * 3600}
        candidatos = []
        por_destino: dict[str, set] = defaultdict(set)
        for k, (tss, tam, _) in self.estado.items():
            if len(tss) >= 3:
                por_destino[k[1]].add(k[0])      # prevalência: quantas máquinas falam com o destino
            if len(tss) < self.c["min_conexoes"]:
                continue
            p = self.pontuar(tss, tam)
            if p and p[0] >= self.c["pontuacao_min"]:
                candidatos.append((k, p, mediana(list(tam))))
        for (src, dst, dport), (score, intervalo, n), med_b in candidatos:
            k = (src, dst, dport)
            if len(por_destino[dst]) >= self.c["prevalencia_max"] or k in self.alertado:
                continue
            if self._dom_ignorado(self.nomes.get(k)):   # telemetria web/CDN conhecida
                self.alertado[k] = self.agora
                continue
            self.alertado[k] = self.agora
            nome = self.nomes.get(k)
            self.ctx.alertas.adicionar(
                regra=REGRA, origem="ndr", ts=self.agora, src=src, dst=dst, porta=dport, proto=self.estado[k][2],
                severidade="alta" if score >= 0.95 else "media",
                descricao=(f"{src} contata {nome or dst}:{dport} a cada ~{intervalo:.0f} s "
                           f"({n} conexões, regularidade {score:.2f})"),
                evidencia={"conexoes": n, "intervalo_mediano_s": round(intervalo, 1),
                           "pontuacao": round(score, 3), "bytes_enviados_mediano": med_b,
                           "destino_nome": nome, "maquinas_mesmo_padrao": len(por_destino[dst])})
