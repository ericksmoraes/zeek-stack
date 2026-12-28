"""Serviço de ingestão: lê os logs do Zeek, alimenta os processadores e grava em lote.

Garantia: os dados de um lote e os checkpoints dos logs são gravados na mesma
transação. Se o serviço cair, ele volta exatamente do último lote gravado (sem perder
nem duplicar eventos). Só um ingestor roda por vez (trava no PostgreSQL).
"""
from __future__ import annotations

import logging
import signal
import socket
import time
from collections import defaultdict
from datetime import date, datetime, timezone
from pathlib import Path

from . import __version__
from .alertas import GestorAlertas
from .coletor import Estado, Leitor
from .config import Rede, redes_internas
from .db import apagar_particoes_antigas, conectar, migrar
from .vigia import Vigia
from .processadores.ativos import Ativos
from .processadores.dominios import Dominios
from .processadores.fluxos import Fluxos
from .processadores.notices import Notices
from .deteccao.beaconing import Beaconing
from .deteccao.lateral import Lateral
from .deteccao.ransomware import Ransomware
from .deteccao.ssh import SSH

log = logging.getLogger("ndr.servico")
TRAVA_INGESTOR = 4242002


class Contexto:
    def __init__(self, cfg):
        self.cfg = cfg
        self.rede = Rede(redes_internas(cfg))
        self.alertas = GestorAlertas(cfg)


class Servico:
    def __init__(self, cfg: dict, processadores_extras=()):
        self.cfg = cfg
        self.ctx = Contexto(cfg)
        self.conn = conectar(cfg["banco"]["dsn"], autocommit=True, lock_timeout="2min")
        migrar(self.conn)
        if not self.conn.execute("SELECT pg_try_advisory_lock(%s)", (TRAVA_INGESTOR,)).fetchone()[0]:
            raise SystemExit("outro ingestor já está rodando (pare o zeek-ndr antes de importar)")
        self.procs = [Fluxos(self.ctx), Ativos(self.ctx), Dominios(self.ctx), Notices(self.ctx),
                      Beaconing(self.ctx), Lateral(self.ctx), Ransomware(self.ctx), SSH(self.ctx),
                      *[p(self.ctx) for p in processadores_extras]]
        self.rotas: dict[str, list] = defaultdict(list)
        for p in self.procs:
            for l in p.logs:
                self.rotas[l].append(p)
        ing = cfg["ingestao"]
        base = Path(cfg["zeek"]["logs"])
        cps = {r[0]: r[1:] for r in self.conn.execute(
            'SELECT log, inode, "offset", cabeca, arquivo, atualizado FROM checkpoints')}
        self.leitores: dict[str, Leitor] = {}
        for nome in ing["logs"]:
            e = Estado()
            if nome in cps:
                e = Estado(inode=cps[nome][0], offset=cps[nome][1], cabeca=cps[nome][2],
                           arquivo=cps[nome][3], atualizado=cps[nome][4])
            self.leitores[nome] = Leitor(nome, base, e, inicio=ing["inicio"])
        self.contagem: dict[tuple, list] = defaultdict(lambda: [0, 0])
        self.ultima_gravacao = time.monotonic()
        self.ultima_manutencao = float('-inf')
        self.eventos_total = 0
        self.parar = False

    # ------------------------------------------------------------------ ciclo
    def ciclo(self) -> int:
        lidos = 0
        lote = self.cfg["ingestao"]["lote"]
        for nome, leitor in self.leitores.items():
            antes = leitor.descartadas
            regs = leitor.ler(lote)
            if not regs and leitor.descartadas == antes:
                continue
            lidos += len(regs)
            hora = int(time.time() // 3600 * 3600)
            if regs:
                try:
                    hora = int(float(regs[-1].get("ts") or hora) // 3600 * 3600)
                except (TypeError, ValueError):
                    pass
            c = self.contagem[(hora, nome)]
            c[0] += len(regs)
            c[1] += leitor.descartadas - antes
            for p in self.rotas.get(nome, ()):
                p.consumir(nome, regs)
        self.eventos_total += lidos
        return lidos

    def precisa_gravar(self) -> bool:
        if time.monotonic() - self.ultima_gravacao >= self.cfg["ingestao"]["gravar_a_cada"]:
            return True
        return any(p.pendentes() > 200000 for p in self.procs)

    def gravar(self):
        t0 = time.monotonic()
        with self.conn.transaction():
            cur = self.conn.cursor()
            for p in self.procs:
                p.gravar(cur)
            self.ctx.alertas.gravar(cur)
            for nome, l in self.leitores.items():
                e = l.estado
                cur.execute(
                    'INSERT INTO checkpoints (log, inode, "offset", cabeca, arquivo, atualizado) '
                    'VALUES (%s,%s,%s,%s,%s, now()) ON CONFLICT (log) DO UPDATE SET inode = excluded.inode, '
                    '"offset" = excluded."offset", cabeca = excluded.cabeca, arquivo = excluded.arquivo, '
                    'atualizado = now()', (nome, e.inode, e.offset, e.cabeca, e.arquivo))
            for (hora, nome), (ev, desc) in self.contagem.items():
                cur.execute(
                    "INSERT INTO ingestao (hora, log, eventos, descartados) VALUES (%s,%s,%s,%s) "
                    "ON CONFLICT (hora, log) DO UPDATE SET eventos = ingestao.eventos + excluded.eventos, "
                    "descartados = ingestao.descartados + excluded.descartados",
                    (datetime.fromtimestamp(hora, timezone.utc), nome, ev, desc))
            cur.execute(
                "INSERT INTO servico_status (nome, ts, info) VALUES ('ingestor', now(), %s) "
                "ON CONFLICT (nome) DO UPDATE SET ts = now(), info = excluded.info",
                (self._info(time.monotonic() - t0),))
        if getattr(self, "vigia", None):
            self.vigia.batida()
        for p in self.procs:
            p.limpar()
        self.ctx.alertas.limpar()
        self.contagem.clear()
        self.ultima_gravacao = time.monotonic()

    def _info(self, dur: float) -> str:
        import json
        return json.dumps({
            "versao": __version__, "host": socket.gethostname(), "eventos_total": self.eventos_total,
            "gravacao_s": round(dur, 3),
            "logs": {n: {"atraso_bytes": l.atraso_bytes(), "descartadas": l.descartadas,
                         "arquivos_com_erro": l.arquivos_com_erro}
                     for n, l in self.leitores.items()},
        })

    def manutencao(self):
        """Retenção: apaga partições e registros antigos (1x por hora)."""
        if time.monotonic() - self.ultima_manutencao < 3600:
            return
        self.ultima_manutencao = time.monotonic()
        r = self.cfg["retencao"]
        try:
            apagadas = apagar_particoes_antigas(self.conn, "fluxos_hora", r["fluxos_dias"])
            self.conn.execute("DELETE FROM ingestao WHERE hora < now() - make_interval(days => %s)",
                              (r["estatisticas_dias"],))
            self.conn.execute("DELETE FROM dominios WHERE ultimo < now() - make_interval(days => %s)",
                              (r["dominios_dias"],))
            self.conn.execute("DELETE FROM alertas WHERE ultimo < now() - make_interval(days => %s) "
                              "AND incidente_id IS NULL", (r["alertas_dias"],))
            if apagadas:
                log.info("retenção: %d partição(ões) apagada(s)", len(apagadas))
        except Exception:
            log.exception("falha na manutenção")

    # ------------------------------------------------------------------ execução
    def rodar(self, ate_alcancar: bool = False):
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "parar", True))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "parar", True))
        log.info("ingestor %s iniciado: %d log(s), redes internas %s", __version__, len(self.leitores),
                 ", ".join(map(str, self.ctx.rede.v4 + self.ctx.rede.v6)))
        if not ate_alcancar:
            self.vigia = Vigia("ingestor", 1800)
        try:
            while not self.parar:
                lidos = self.ciclo()
                if self.precisa_gravar():
                    self.gravar()
                if not ate_alcancar:
                    self.manutencao()
                if lidos == 0:
                    if ate_alcancar:
                        break
                    time.sleep(self.cfg["ingestao"]["intervalo"])
        finally:
            self.gravar()
            for l in self.leitores.values():
                l.fechar()
            self.conn.close()       # libera a trava do ingestor
            log.info("ingestor parado (%d eventos nesta execução)", self.eventos_total)

    def importar(self, desde: date):
        for l in self.leitores.values():
            l.importar_desde(desde)
        self.rodar(ate_alcancar=True)
