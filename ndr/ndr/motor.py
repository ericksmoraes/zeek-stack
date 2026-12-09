"""Motor periódico (serviço zeek-ndr-motor): baseline por máquina, anomalias, risco e
correlação. Trabalha sobre o banco, hora a hora, sempre depois que a hora terminou.

Baseline: para cada máquina interna, o maior valor de cada métrica no período de
aprendizado. Uma hora é anômala quando passa de `multiplicador` x esse máximo E de um
mínimo absoluto (assim, variações pequenas em máquinas quietas não viram alerta).
Anomalia é sinal para investigar, nunca incidente confirmado: entra como alerta "novo".
"""
from __future__ import annotations

import json
import logging
import math
import signal
import time
from datetime import datetime, timedelta, timezone

from . import catalogo
from .alertas import GestorAlertas
from .intel import Inteligencia
from .config import redes_internas
from .db import conectar, migrar
from .deteccao import ListaRedes

log = logging.getLogger("ndr.motor")
TRAVA_MOTOR = 4242003
PESO = {"critica": 40.0, "alta": 20.0, "media": 8.0, "baixa": 2.0, "info": 0.0}
HORA = timedelta(hours=1)


def _fmt_bytes(n: float) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


class Motor:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.d = cfg["deteccao"]
        self.conn = conectar(cfg["banco"]["dsn"], autocommit=True, app="zeek-ndr-motor")
        migrar(self.conn)
        if not self.conn.execute("SELECT pg_try_advisory_lock(%s)", (TRAVA_MOTOR,)).fetchone()[0]:
            raise SystemExit("outro motor já está rodando")
        self.redes = [str(r) for r in redes_internas(cfg)]
        self.alertas = GestorAlertas(cfg)
        self.ignorar = ListaRedes(self.d["ignorar"])
        self.aprendizado = timedelta(days=self.d["aprendizado_dias"])
        self.intel = Inteligencia(cfg, self.conn, self.alertas)
        self.parar = False
        with self.conn.transaction():
            n = catalogo.sincronizar(self.conn.cursor())
        if n:
            log.info("catálogo de regras sincronizado (%d alertas atualizados com nome/MITRE)", n)

    # ------------------------------------------------------------------ estado
    def _estado(self, chave, padrao=None):
        r = self.conn.execute("SELECT valor FROM motor_estado WHERE chave = %s", (chave,)).fetchone()
        return r[0] if r else padrao

    def _salvar_estado(self, cur, chave, valor):
        cur.execute("INSERT INTO motor_estado VALUES (%s, %s) ON CONFLICT (chave) DO UPDATE SET valor = excluded.valor",
                    (chave, json.dumps(valor)))

    def horas_pendentes(self, chave: str = "ultima_hora") -> list[datetime]:
        mn, mx = self.conn.execute("SELECT min(hora), max(hora) FROM fluxos_hora").fetchone()
        if mx is None:
            return []
        ultima = self._estado(chave)
        h = datetime.fromtimestamp(ultima, timezone.utc) + HORA if ultima is not None else mn
        # a hora mais recente ainda está recebendo dados: só analisa até a anterior
        limite = mx - HORA
        out = []
        while h <= limite:
            out.append(h)
            h += HORA
        return out

    # ------------------------------------------------------------------ métricas e anomalias
    def calcular_host_hora(self, cur, h: datetime):
        cur.execute("""
            INSERT INTO host_hora (hora, ip, conexoes, falhas, destinos, destinos_ext, portas,
                                   bytes_env_ext, bytes_rec_ext, dns)
            SELECT %(h)s, src, sum(conexoes), sum(falhas), count(DISTINCT dst),
                   count(DISTINCT dst) FILTER (WHERE NOT dst <<= ANY(%(redes)s::cidr[])),
                   count(DISTINCT dport),
                   coalesce(sum(bytes_env) FILTER (WHERE NOT dst <<= ANY(%(redes)s::cidr[])), 0),
                   coalesce(sum(bytes_rec) FILTER (WHERE NOT dst <<= ANY(%(redes)s::cidr[])), 0),
                   coalesce(sum(conexoes) FILTER (WHERE dport = 53), 0)
            FROM fluxos_hora WHERE hora = %(h)s AND src <<= ANY(%(redes)s::cidr[])
            GROUP BY src
            ON CONFLICT (ip, hora) DO UPDATE SET conexoes = excluded.conexoes, falhas = excluded.falhas,
                destinos = excluded.destinos, destinos_ext = excluded.destinos_ext, portas = excluded.portas,
                bytes_env_ext = excluded.bytes_env_ext, bytes_rec_ext = excluded.bytes_rec_ext, dns = excluded.dns
        """, {"h": h, "redes": self.redes})

    def anomalias(self, cur, h: datetime):
        a = self.d["anomalias"]
        cur.execute("""
            WITH base AS (
                SELECT ip, count(*) AS horas, max(bytes_env_ext) AS m_bytes, max(destinos) AS m_dest,
                       max(dns) AS m_dns
                FROM host_hora WHERE hora >= %(ini)s AND hora < %(h)s GROUP BY ip)
            SELECT host(x.ip), x.bytes_env_ext, b.m_bytes, x.destinos, b.m_dest, x.dns, b.m_dns, b.horas,
                   x.destinos_ext, x.portas
            FROM host_hora x JOIN base b USING (ip)
            WHERE x.hora = %(h)s AND b.horas >= %(min_h)s AND (
                (x.bytes_env_ext >= %(mb)s AND x.bytes_env_ext > b.m_bytes * %(k)s) OR
                (x.destinos >= %(md)s AND x.destinos > b.m_dest * %(k)s) OR
                (x.dns >= %(mdns)s AND x.dns > b.m_dns * %(k)s))
        """, {"ini": h - self.aprendizado, "h": h, "min_h": a["min_horas_historico"], "k": a["multiplicador"],
              "mb": a["min_bytes_env_ext"], "md": a["min_destinos"], "mdns": a["min_dns"]})
        ts = (h + HORA).timestamp() - 1
        k = a["multiplicador"]
        for ip, b, mb, de, md, dns, mdns, horas, dext, portas in cur.fetchall():
            if ip in self.ignorar:
                continue
            base = {"hora": h.isoformat(), "horas_de_historico": horas}
            if b >= a["min_bytes_env_ext"] and b > mb * k:
                self.alertas.adicionar(
                    regra="NDR::Anomalia_Volume_Envio", origem="ndr", ts=ts, src=ip,
                    severidade="alta" if b > max(mb, 1) * 10 else "media",
                    descricao=f"{ip} enviou {_fmt_bytes(b)} para a internet em uma hora "
                              f"(o maior valor normal era {_fmt_bytes(mb)})",
                    evidencia={**base, "bytes_enviados": b, "maximo_normal": mb, "destinos_externos": dext},
                    chave_extra=h.date().isoformat())
            if de >= a["min_destinos"] and de > md * k:
                self.alertas.adicionar(
                    regra="NDR::Anomalia_Conexoes_Em_Massa", origem="ndr", ts=ts, src=ip, severidade="media",
                    descricao=f"{ip} contatou {de} máquinas diferentes em uma hora (normal: até {md})",
                    evidencia={**base, "destinos": de, "maximo_normal": md, "portas": portas},
                    chave_extra=h.date().isoformat())
            if dns >= a["min_dns"] and dns > mdns * k:
                self.alertas.adicionar(
                    regra="NDR::Anomalia_DNS_Excessivo", origem="ndr", ts=ts, src=ip, severidade="media",
                    descricao=f"{ip} fez {dns} consultas DNS em uma hora (normal: até {mdns})",
                    evidencia={**base, "consultas": dns, "maximo_normal": mdns},
                    chave_extra=h.date().isoformat())

    def servidores(self, cur) -> list[str]:
        cur.execute("SELECT host(dst) FROM pares_internos GROUP BY dst HAVING count(DISTINCT src) >= %s",
                    (self.d["lateral"]["clientes_para_servidor"],))
        s = {r[0] for r in cur.fetchall()}
        if self.d["servidores"]:
            cur.execute("SELECT host(ip) FROM ativos WHERE ip <<= ANY(%s::cidr[])", (self.d["servidores"],))
            s |= {r[0] for r in cur.fetchall()}
        return sorted(s)

    def perfis_hora(self, cur, h: datetime, servidores: list[str]):
        """Atualiza os perfis com a hora `h` (lida uma única vez) e alerta o que é inédito."""
        p = {"h": h, "redes": self.redes, "srv": servidores}
        cur.execute("""
            INSERT INTO ips_externos AS t (ip, primeiro, ultimo)
            SELECT ip, %(h)s, %(h)s FROM (
                SELECT dst AS ip FROM fluxos_hora WHERE hora = %(h)s AND NOT dst <<= ANY(%(redes)s::cidr[])
                UNION SELECT src FROM fluxos_hora WHERE hora = %(h)s AND NOT src <<= ANY(%(redes)s::cidr[])) x
            ON CONFLICT (ip) DO UPDATE SET primeiro = least(t.primeiro, excluded.primeiro),
                                           ultimo = greatest(t.ultimo, excluded.ultimo)""", p)
        if not servidores or not self.d["anomalias"]["ativo"]:
            return
        a = self.d["anomalias"]
        cur.execute("INSERT INTO perfil_servidor (ip, desde) SELECT unnest(%s::inet[]), %s ON CONFLICT DO NOTHING",
                    (servidores, h))
        cur.execute("SELECT host(ip) FROM perfil_servidor WHERE ip = ANY(%s::inet[]) AND desde <= %s",
                    (servidores, h - timedelta(hours=a["min_horas_historico"])))
        maduros = {r[0] for r in cur.fetchall()}
        ts = (h + HORA).timestamp() - 1
        # portas usadas como cliente
        cur.execute("""
            INSERT INTO perfil_portas AS t (ip, dport, proto, primeiro, ultimo, conexoes)
            SELECT src, dport, proto, %(h)s, %(h)s, sum(conexoes) FROM fluxos_hora
            WHERE hora = %(h)s AND src = ANY(%(srv)s::inet[]) AND dport < 49152 AND falhas < conexoes
            GROUP BY src, dport, proto
            ON CONFLICT (ip, dport, proto) DO UPDATE SET ultimo = greatest(t.ultimo, excluded.ultimo),
                                                       conexoes = t.conexoes + excluded.conexoes
            RETURNING host(ip), dport, proto, conexoes, (xmax = 0)""", p)
        novas = [r[:4] for r in cur.fetchall() if r[4] and r[0] in maduros and r[0] not in self.ignorar
                 and r[3] >= a["servidor_porta_nova_min_conexoes"]]
        for ip, porta, proto, n in novas:
            cur.execute("SELECT array_agg(DISTINCT host(dst)) FROM fluxos_hora WHERE hora = %s AND src = %s "
                        "AND dport = %s AND proto = %s", (h, ip, porta, proto))
            dsts = cur.fetchone()[0] or []
            self.alertas.adicionar(
                regra="NDR::Anomalia_Servidor_Porta_Nova", origem="ndr", ts=ts, src=ip,
                dst=dsts[0] if len(dsts) == 1 else None, porta=porta, proto=proto, severidade="media",
                descricao=f"Servidor {ip} passou a acessar a porta {porta}/{proto}, nunca usada antes "
                          f"({n} conexões, {len(dsts)} destino(s))",
                evidencia={"hora": h.isoformat(), "conexoes": n, "destinos": dsts[:20]})
        # destinos externos
        cur.execute("""
            INSERT INTO perfil_destinos AS t (ip, dst, primeiro, ultimo, conexoes, bytes_env)
            SELECT src, dst, %(h)s, %(h)s, sum(conexoes), sum(bytes_env) FROM fluxos_hora
            WHERE hora = %(h)s AND src = ANY(%(srv)s::inet[]) AND NOT dst <<= ANY(%(redes)s::cidr[])
              AND falhas < conexoes
            GROUP BY src, dst
            ON CONFLICT (ip, dst) DO UPDATE SET ultimo = greatest(t.ultimo, excluded.ultimo),
                conexoes = t.conexoes + excluded.conexoes, bytes_env = t.bytes_env + excluded.bytes_env
            RETURNING host(ip), host(dst), bytes_env, (xmax = 0)""", p)
        novos: dict[str, list] = {}
        for ip, dst, b, ins in cur.fetchall():
            if ins and ip in maduros and ip not in self.ignorar:
                novos.setdefault(ip, []).append((dst, b))
        for ip, lst in novos.items():
            if len(lst) >= a["servidor_destinos_novos"]:
                b = sum(x[1] for x in lst)
                self.alertas.adicionar(
                    regra="NDR::Anomalia_Servidor_Destinos_Novos", origem="ndr", ts=ts, src=ip, severidade="media",
                    descricao=f"Servidor {ip} contatou {len(lst)} destinos na internet que nunca tinha acessado "
                              f"({_fmt_bytes(b)} enviados)",
                    evidencia={"hora": h.isoformat(), "destinos_novos": len(lst), "bytes_enviados": b,
                               "exemplos": [x[0] for x in sorted(lst, key=lambda x: -x[1])[:15]]},
                    chave_extra=h.date().isoformat())

    def limpar_perfis(self):
        with self.conn.transaction():
            self.conn.execute("DELETE FROM perfil_portas WHERE ultimo < now() - interval '30 days'")
            self.conn.execute("DELETE FROM perfil_destinos WHERE ultimo < now() - interval '30 days'")
            self.conn.execute("DELETE FROM ips_externos WHERE ultimo < now() - make_interval(days => %s)",
                              (max(self.cfg["retencao"]["fluxos_dias"], self.cfg["intel"]["retro_dias"]),))

    def intel_hora(self, cur, h: datetime):
        """Indicadores que o Zeek não conhece (MISP) contra as conexões da hora."""
        cur.execute("""
            SELECT host(f.src), host(f.dst), f.dport, f.proto, sum(f.conexoes), sum(f.bytes_env),
                   i.valor, i.descricao, i.confianca
            FROM fluxos_hora f
            JOIN indicadores i ON i.rede IS NOT NULL AND i.fonte = 'misp' AND i.expira > now()
                 AND (f.dst <<= i.rede OR f.src <<= i.rede)
                 AND i.primeiro < %s     -- contatos de antes da publicação ficam com a busca retroativa
            WHERE f.hora = %s AND (f.src <<= ANY(%s::cidr[]) OR f.dst <<= ANY(%s::cidr[]))
            GROUP BY 1, 2, 3, 4, 7, 8, 9""", (h + HORA, h, self.redes, self.redes))
        for src, dst, porta, proto, n, env, ind, desc, conf in cur.fetchall():
            self.alertas.adicionar(
                regra="NDR::Intel_Contato", origem="ndr", ts=(h + HORA).timestamp() - 1, src=src, dst=dst,
                porta=porta, proto=proto, severidade="alta" if conf >= 80 else "media",
                descricao=f"{src} -> {dst}:{porta}: indicador do MISP ({desc})",
                evidencia={"indicador": ind, "descricao": desc, "confianca": conf, "conexoes": n, "bytes_enviados": env})

    # ------------------------------------------------------------------ risco e correlação
    def risco_e_correlacao(self, referencia: datetime):
        cc = self.d["correlacao"]
        janela = timedelta(hours=cc["janela_horas"])
        with self.conn.transaction():
            cur = self.conn.cursor()
            cur.execute("""
                SELECT host(ip), regra, severidade, contagem, extract(epoch FROM %(ref)s - ultimo), id, nome
                FROM (SELECT src AS ip, * FROM alertas UNION ALL
                      SELECT dst AS ip, * FROM alertas WHERE dst IS NOT NULL AND src IS NOT NULL
                        AND regra NOT LIKE 'NDR::Correlacao%%') a
                WHERE ip <<= ANY(%(redes)s::cidr[]) AND ultimo > %(ref)s - %(jan)s AND ultimo <= %(ref)s
                  AND status NOT IN ('falso_positivo', 'encerrado')
            """, {"ref": referencia, "redes": self.redes, "jan": janela})
            por_host: dict[str, list] = {}
            for ip, regra, sev, n, idade, aid, nome in cur.fetchall():
                por_host.setdefault(ip, []).append((regra, sev, n, max(0.0, float(idade)), aid, nome))
            riscos = {}
            for ip, als in por_host.items():
                pontos = sum(PESO[s] * min(math.sqrt(n), 3) * math.exp(-idade / (12 * 3600))
                             for _, s, n, idade, _, _ in als)
                regras = {r for r, *_ in als}
                pontos += 10 * (len(regras) - 1)
                riscos[ip] = min(100.0, round(pontos, 1))
            cur.execute("UPDATE ativos SET risco = 0 WHERE risco > 0 AND NOT (host(ip) = ANY(%s))", (list(riscos),))
            if riscos:
                cur.executemany("UPDATE ativos SET risco = %s WHERE ip = %s", [(v, k) for k, v in riscos.items()])
            if cc["ativo"]:
                ts = referencia.timestamp()
                for ip, als in por_host.items():
                    proprios = [x for x in als if not x[0].startswith("NDR::Correlacao")]
                    regras = sorted({x[0] for x in proprios})
                    sevs = {x[1] for x in proprios}
                    if len(regras) >= cc["regras_distintas"] and sevs & {"alta", "critica"} and ip not in self.ignorar:
                        # só realerta quando aparece uma detecção nova para a máquina (não a cada ciclo)
                        cur.execute("SELECT evidencias -> -1 -> 'regras' FROM alertas WHERE regra = "
                                    "'NDR::Correlacao_Multiplas_Deteccoes' AND src = %s AND ultimo > %s "
                                    "ORDER BY ultimo DESC LIMIT 1", (ip, referencia - janela))
                        ant = cur.fetchone()
                        if ant and ant[0] and set(regras) <= set(ant[0]):
                            continue
                        self.alertas.adicionar(
                            regra="NDR::Correlacao_Multiplas_Deteccoes", origem="ndr", ts=ts, src=ip,
                            severidade="critica" if "critica" in sevs else "alta",
                            descricao=f"{ip} aparece em {len(regras)} detecções diferentes nas últimas "
                                      f"{cc['janela_horas']} h (risco {riscos.get(ip, 0)})",
                            evidencia={"regras": regras, "alertas": sorted({x[4] for x in proprios})[:50],
                                       "risco": riscos.get(ip, 0)})
            self.alertas.gravar(cur)
        self.alertas.limpar()

    # ------------------------------------------------------------------ execução
    def executar_uma_vez(self, max_horas: int = 24) -> int:
        """Analisa até `max_horas` horas pendentes (em blocos, para as outras tarefas não esperarem
        a carga histórica inteira). Devolve quantas horas analisou."""
        self._tarefas_intel()
        horas = self.horas_pendentes()[:max_horas]
        servidores = None
        for h in horas:
            if self.parar:
                break
            with self.conn.transaction():
                cur = self.conn.cursor()
                self.calcular_host_hora(cur, h)
                if self.d["anomalias"]["ativo"]:
                    self.anomalias(cur, h)
                if self.cfg["intel"]["misp"]["ativo"]:
                    self.intel_hora(cur, h)
                self.alertas.gravar(cur)
                self._salvar_estado(cur, "ultima_hora", h.timestamp())
            self.alertas.limpar()
        # perfis: ponteiro próprio (assim também cobrem as horas analisadas por versões anteriores)
        perfis = self.horas_pendentes("ultima_hora_perfil")[:max_horas]
        for h in perfis:
            if self.parar:
                break
            with self.conn.transaction():
                cur = self.conn.cursor()
                if servidores is None:
                    servidores = self.servidores(cur)
                self.perfis_hora(cur, h, servidores)
                self.alertas.gravar(cur)
                self._salvar_estado(cur, "ultima_hora_perfil", h.timestamp())
            self.alertas.limpar()
        if horas or perfis:
            self._tarefas_intel()
        mx = self.conn.execute("SELECT max(hora) FROM fluxos_hora").fetchone()[0]
        if mx is not None:
            self.risco_e_correlacao(min(datetime.now(timezone.utc), mx + HORA))
        if time.monotonic() - getattr(self, "_limpeza", float("-inf")) > 6 * 3600:
            self.limpar_perfis()
            self._limpeza = time.monotonic()
        pendentes = len(self.horas_pendentes())
        self.conn.execute(
            "INSERT INTO servico_status (nome, ts, info) VALUES ('motor', now(), %s) "
            "ON CONFLICT (nome) DO UPDATE SET ts = now(), info = excluded.info",
            (json.dumps({"horas_analisadas": len(horas), "horas_pendentes": pendentes,
                         "ultima_hora": self._estado("ultima_hora")}),))
        return max(len(horas), len(perfis))

    def _tarefas_intel(self):
        for tarefa in (self.intel.sincronizar_listas, self.intel.importar_misp, self.intel.enriquecer_alertas):
            try:
                tarefa()
            except Exception:
                log.exception("falha em %s", tarefa.__name__)

    def rodar(self, intervalo: float = 300):
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "parar", True))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "parar", True))
        log.info("motor iniciado")
        while not self.parar:
            try:
                n = self.executar_uma_vez()
                if n:
                    log.info("%d hora(s) analisada(s)", n)
                    if self.horas_pendentes() or self.horas_pendentes("ultima_hora_perfil"):
                        continue          # carga histórica: segue para o próximo bloco
            except Exception:
                log.exception("falha no ciclo do motor")
            for _ in range(int(intervalo)):
                if self.parar:
                    break
                time.sleep(1)
        self.conn.close()
