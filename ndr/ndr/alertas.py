"""Gestão de alertas: normalização, deduplicação, agrupamento e notificação.

Um alerta é identificado pela chave (regra + origem + destino + porta). Ocorrências
da mesma chave dentro da janela de deduplicação viram um único alerta com contador,
primeira/última ocorrência e as evidências mais recentes. Alertas encerrados ou
mitigados não absorvem novas ocorrências: uma recorrência abre um alerta novo.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import psycopg

from . import catalogo

ORDEM_SEV = {"info": 0, "baixa": 1, "media": 2, "alta": 3, "critica": 4}
SEV_ZEEK = {"critica": "critica", "alta": "alta", "media": "media", "baixa": "baixa",
            "critical": "critica", "high": "alta", "medium": "media", "low": "baixa"}


def chave_alerta(regra: str, src, dst, porta, extra: str = "") -> str:
    base = f"{regra}|{src or ''}|{dst or ''}|{porta if porta is not None else ''}|{extra}"
    return hashlib.sha1(base.encode()).hexdigest()


def _dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, timezone.utc)


CAMPOS_NOME = ("query", "host", "server_name", "sni", "dominio", "hostname", "sub")


def _glob_sql(g: str) -> str:
    return g.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%").replace("?", "_")


class Supressor:
    """Lista de exceções (tabela supressoes), recarregada a cada minuto.

    tipo ip: IP ou rede; tipo hostname: compara com o nome do ativo (inventário) dono do IP
    e com nomes de domínio nas evidências (DNS, HTTP host, SNI). Direção: origem, destino ou qualquer.
    """

    def __init__(self, recarga: float = 60, protegidas_extra=()):
        self.recarga = recarga
        self.protegidas = catalogo.padroes_protegidos(protegidas_extra)
        self.regras: list[dict] = []
        self.carregado = -1e18
        self.acertos: Counter = Counter()

    def carregar(self, cur, forcar=False):
        if not forcar and time.monotonic() - self.carregado < self.recarga:
            return
        self.carregado = time.monotonic()
        try:
            with cur.connection.transaction():      # savepoint: um erro aqui não derruba a gravação
                cur.execute("SELECT id, tipo, valor, regra, direcao FROM supressoes "
                            "WHERE ativo AND (expira IS NULL OR expira > now())")
                linhas = cur.fetchall()
                regras = []
                for i, tipo, valor, regra, direcao in linhas:
                    r = {"id": i, "regra": regra, "direcao": direcao, "redes": [], "ips": set(), "nome": None}
                    if tipo == "ip":
                        try:
                            r["redes"].append(ipaddress.ip_network(valor, strict=False))
                        except ValueError:
                            continue
                    else:
                        r["nome"] = valor.lower()
                        cur.execute("SELECT host(ip) FROM ativos WHERE lower(hostname) LIKE %s",
                                    (_glob_sql(valor.lower()),))
                        r["ips"] = {x[0] for x in cur.fetchall()}
                    regras.append(r)
            self.regras = regras
        except psycopg.errors.UndefinedTable:      # banco ainda sem a migração 007
            self.regras = []

    @staticmethod
    def _ip_em(ip, r) -> bool:
        if not ip:
            return False
        ip = str(ip)
        if ip in r["ips"]:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in r["redes"] if n.version == a.version)

    def suprime(self, a: dict) -> int | None:
        prot = catalogo.protegida(a["regra"], self.protegidas)
        for r in self.regras:
            if prot and catalogo.generica(r["regra"]):
                continue           # regra crítica: só uma exceção com o nome exato dela silencia
            if r["regra"] and not fnmatch.fnmatchcase(a["regra"].lower(), r["regra"].lower()):
                continue
            lados = {"origem": [a["src"]], "destino": [a["dst"]]}.get(r["direcao"], [a["src"], a["dst"]])
            if any(self._ip_em(ip, r) for ip in lados):
                return r["id"]
            if r["nome"] and r["direcao"] != "origem":
                for ev in a.get("evidencias") or []:
                    for k in CAMPOS_NOME:
                        v = ev.get(k) if isinstance(ev, dict) else None
                        if isinstance(v, str) and fnmatch.fnmatchcase(v.lower().rstrip("."), r["nome"]):
                            return r["id"]
        return None

    def gravar_acertos(self, cur):
        for i, n in self.acertos.items():
            cur.execute("UPDATE supressoes SET acertos = acertos + %s, ultimo_acerto = now() WHERE id = %s", (n, i))
        self.acertos.clear()


class GestorAlertas:
    def __init__(self, cfg: dict):
        self.janela = timedelta(hours=cfg["alertas"]["janela_dedup_horas"])
        self.max_ev = cfg["alertas"]["evidencias_max"]
        self.buf: dict[str, dict] = {}
        self.gravados: list[tuple[int, bool, dict]] = []   # (id, novo, dados) do último gravar
        self.supressor = Supressor(protegidas_extra=cfg["alertas"].get("protegidas_extra") or ())

    def adicionar(self, *, regra: str, origem: str, ts: float, severidade: str | None = None,
                  src=None, dst=None, porta=None, proto=None, nome=None, descricao=None,
                  categoria=None, evidencia: dict | None = None, uid: str | None = None,
                  mitre=None, recomendacao=None, chave_extra: str = "") -> None:
        info = catalogo.info(regra)
        sev = SEV_ZEEK.get((severidade or "").lower()) or info.get("severidade") or "baixa"
        k = chave_alerta(regra, src, dst, porta, chave_extra)
        a = self.buf.get(k)
        if a is None:
            a = self.buf[k] = {
                "chave": k, "origem": origem, "regra": regra,
                "nome": nome or info.get("nome") or regra.split("::")[-1].replace("_", " "),
                "descricao": descricao or info.get("descricao"), "categoria": categoria or info.get("categoria"),
                "severidade": sev, "src": src, "dst": dst, "porta": porta, "proto": proto,
                "primeiro": ts, "ultimo": ts, "contagem": 0, "evidencias": [], "uids": [],
                "mitre": mitre if mitre is not None else info.get("mitre", []),
                "recomendacao": recomendacao or info.get("recomendacao"),
            }
        a["contagem"] += 1
        a["primeiro"] = min(a["primeiro"], ts)
        if ts >= a["ultimo"]:
            a["ultimo"] = ts
            if descricao:
                a["descricao"] = descricao
        if ORDEM_SEV[sev] > ORDEM_SEV[a["severidade"]]:
            a["severidade"] = sev
        if evidencia is not None:
            a["evidencias"].append({"ts": ts, **evidencia})
            del a["evidencias"][:-self.max_ev]
        if uid and uid not in a["uids"]:
            a["uids"].append(uid)
            del a["uids"][:-50]

    def pendentes(self):
        return len(self.buf)

    def gravar(self, cur):
        self.gravados = []
        if self.buf:
            self.supressor.carregar(cur)
        for a in sorted(self.buf.values(), key=lambda x: x["primeiro"]):
            sid = self.supressor.suprime(a)
            if sid is not None:
                self.supressor.acertos[sid] += a["contagem"]
                continue
            ini, fim = _dt(a["primeiro"]), _dt(a["ultimo"])
            cur.execute(
                "SELECT id, evidencias, uids, severidade FROM alertas WHERE chave = %s AND ultimo >= %s "
                "AND primeiro <= %s AND status NOT IN ('encerrado', 'mitigado') "
                "ORDER BY ultimo DESC LIMIT 1 FOR UPDATE",
                (a["chave"], ini - self.janela, fim + self.janela))
            linha = cur.fetchone()
            if linha:
                aid, ev, uids, sev = linha
                ev = (ev + a["evidencias"])[-self.max_ev:]
                uids = list(dict.fromkeys(list(uids) + a["uids"]))[-50:]
                nova_sev = a["severidade"] if ORDEM_SEV[a["severidade"]] > ORDEM_SEV[sev] else sev
                cur.execute(
                    "UPDATE alertas SET contagem = contagem + %s, primeiro = least(primeiro, %s), "
                    "ultimo = greatest(ultimo, %s), evidencias = %s, uids = %s, severidade = %s, "
                    "descricao = coalesce(%s, descricao), atualizado = now() WHERE id = %s",
                    (a["contagem"], ini, fim, json.dumps(ev, default=str), uids, nova_sev,
                     a["descricao"], aid))
                self.gravados.append((aid, False, a))
            else:
                cur.execute(
                    "INSERT INTO alertas (chave, origem, regra, nome, descricao, categoria, severidade, src, dst, "
                    "porta, proto, primeiro, ultimo, contagem, evidencias, uids, mitre, recomendacao) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                    (a["chave"], a["origem"], a["regra"], a["nome"], a["descricao"], a["categoria"],
                     a["severidade"], a["src"], a["dst"], a["porta"], a["proto"], ini, fim, a["contagem"],
                     json.dumps(a["evidencias"], default=str), a["uids"], json.dumps(a["mitre"]),
                     a["recomendacao"]))
                aid = cur.fetchone()[0]
                cur.execute("SELECT pg_notify('ndr_alertas', %s)",
                            (json.dumps({"id": aid, "severidade": a["severidade"], "nome": a["nome"],
                                         "src": a["src"], "dst": a["dst"]}),))
                self.gravados.append((aid, True, a))
        if self.supressor.acertos:
            self.supressor.gravar_acertos(cur)

    def limpar(self):
        self.buf = {}
