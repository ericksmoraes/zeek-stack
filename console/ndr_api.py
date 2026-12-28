"""API da plataforma NDR na console (lê o PostgreSQL alimentado pelo zeek-ndr).

Registrado pelo app.py com `registrar(app, require_user, audit, read_session, geo)`.
Conexão: NDR_DSN (papel ndr_console, com permissões restritas). Sem NDR_DSN, as rotas
respondem 503 e a console segue funcionando só com os logs.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import sys
import threading
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

log = logging.getLogger("console.ndr")
NDR_DSN = os.environ.get("NDR_DSN", "")
NDR_HOME = os.environ.get("NDR_HOME", "/opt/zeek-ndr")
NDR_CONF = os.environ.get("NDR_CONF", "/etc/zeek-ndr.conf")
SEVERIDADES = ("critica", "alta", "media", "baixa", "info")
STATUS = ("novo", "em_investigacao", "confirmado", "falso_positivo", "mitigado", "encerrado")
ABERTOS = ("novo", "em_investigacao", "confirmado")

try:
    import psycopg
    from psycopg.rows import dict_row
    from psycopg_pool import ConnectionPool
except ImportError:          # console sem a plataforma NDR instalada
    psycopg = None

if NDR_HOME not in sys.path and os.path.isdir(NDR_HOME):
    sys.path.append(NDR_HOME)

alterar_alerta = None        # preenchido por registrar(); usado pela API externa (/api/v1)
_pool = None
_pool_lock = threading.Lock()


def _db():
    global _pool
    if not NDR_DSN or psycopg is None:
        raise HTTPException(503, "plataforma NDR não configurada nesta console (rode o install-ndr.sh)")
    with _pool_lock:
        if _pool is None:
            _pool = ConnectionPool(NDR_DSN, min_size=1, max_size=8, open=True, timeout=10,
                                   kwargs={"row_factory": dict_row, "autocommit": True,
                                           "application_name": "zeek-console"})
    return _pool


def _q(sql: str, args=None, one=False, timeout_ms: int = 20000):
    try:
        with _db().connection() as c:
            c.execute(f"SET statement_timeout = {int(timeout_ms)}")
            cur = c.execute(sql, args or ())
            if cur.description is None:
                return None
            return cur.fetchone() if one else cur.fetchall()
    except HTTPException:
        raise
    except psycopg.errors.QueryCanceled:
        raise HTTPException(504, "a consulta demorou demais; reduza o período ou use filtros")
    except psycopg.OperationalError as e:
        raise HTTPException(503, f"banco da plataforma indisponível: {str(e).splitlines()[0][:200]}")


CFG_ERRO: dict = {"msg": None}


def verificar_chave_api(request):
    """Valida uma chave de API vinda em Authorization: Bearer ndr_... .
    Devolve {"id","nome","perfil"} ou None. Usada pelo proxy entre unidades e
    pela API externa — por isso fica aqui, com acesso ao banco."""
    import hashlib, re as _re
    h = request.headers.get("authorization", "")
    if not h.lower().startswith("bearer "):
        return None
    chave = h[7:].strip()
    m = _re.match(r"^ndr_([0-9a-f]{8})_", chave)
    if not m:
        return None
    try:
        k = _q("SELECT id, nome, hash, perfil, ativo, expira FROM chaves_api WHERE prefixo = %s",
               (m.group(1),), one=True, timeout_ms=3000)
    except Exception:
        return None
    if not k or not k["ativo"]:
        return None
    import hmac as _hmac
    if not _hmac.compare_digest(k["hash"], hashlib.sha256(chave.encode()).hexdigest()):
        return None
    if k["expira"] and k["expira"] < datetime.now(timezone.utc):
        return None
    return {"id": k["id"], "nome": k["nome"], "perfil": k["perfil"]}


def _cfg():
    """Configuração do NDR. Se o arquivo estiver inválido, usa os padrões, mas registra o erro
    (aparece no quadro Saúde e nas consultas de inteligência) em vez de falhar em silêncio."""
    try:
        from ndr.config import carregar
        cfg = carregar(NDR_CONF)
        CFG_ERRO["msg"] = None
        return cfg
    except Exception as e:
        msg = f"{NDR_CONF or '/etc/zeek-ndr.conf'} inválido ({e}); usando valores padrão"
        if CFG_ERRO["msg"] != msg:
            log.error(msg)
        CFG_ERRO["msg"] = msg
        from ndr.config import PADRAO
        return PADRAO


def _redes() -> list[str]:
    try:
        from ndr.config import redes_internas
        return [str(r) for r in redes_internas(_cfg())]
    except Exception:
        return ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def _rede_ou_ip(v: str | None, campo: str):
    if not v:
        return None
    try:
        return str(ipaddress.ip_network(v.strip(), strict=False))
    except ValueError:
        raise HTTPException(400, f"{campo}: informe um IP ou rede (ex.: 10.0.0.5 ou 10.0.0.0/24)")


def _janela(horas: int) -> datetime:
    if not 1 <= horas <= 24 * 90:
        raise HTTPException(400, "período entre 1 hora e 90 dias")
    return datetime.now(timezone.utc) - timedelta(hours=horas)


def _ts(v):
    return v.timestamp() if isinstance(v, datetime) else v


def _limpar(linhas):
    """datetime -> epoch, inet -> str (JSON)."""
    out = []
    for r in linhas or []:
        out.append({k: (_ts(v) if isinstance(v, datetime) else (str(v) if v is not None and k in
                    ("src", "dst", "ip") else v)) for k, v in r.items()})
    return out


class AlteracaoAlerta(BaseModel):
    status: str | None = None
    responsavel: str | None = None
    nota: str | None = None


class AlteracaoLote(AlteracaoAlerta):
    ids: list[int]


def registrar(app, require_user, audit, read_session, geo):

    # ------------------------------------------------------------------ estado
    @app.get("/api/ndr/estado")
    def ndr_estado(user: str = Depends(require_user)):
        if not NDR_DSN or psycopg is None:
            return {"disponivel": False, "motivo": "plataforma NDR não instalada/configurada"}
        try:
            srv = _q("SELECT nome, ts, info FROM servico_status")
        except HTTPException as e:
            return {"disponivel": False, "motivo": e.detail}
        agora = datetime.now(timezone.utc)
        out = {"disponivel": True, "servicos": {}}
        # só os serviços contínuos; o backup é diário e aparece no quadro Saúde
        servicos = {"ingestor": ("ingestão", 180), "motor": ("motor de detecção", 900), "saida": ("notificações", 120)}
        for s in srv:
            if s["nome"] not in servicos:
                continue
            info = s["info"] or {}
            if s["nome"] == "saida" and not info.get("canais"):
                continue        # nenhum canal configurado: nada a enviar
            rotulo, limite = servicos[s["nome"]]
            seg = (agora - s["ts"]).total_seconds()
            atraso = sum(v.get("atraso_bytes", 0) for v in (info.get("logs") or {}).values())
            out["servicos"][s["nome"]] = {"ts": _ts(s["ts"]), "segundos": seg, "rotulo": rotulo,
                                          "ok": seg < limite and not info.get("erros"),
                                          "atraso_bytes": atraso, "horas_pendentes": info.get("horas_pendentes")}
        return out

    # ------------------------------------------------------------------ visão geral (dashboard executivo)
    @app.get("/api/ndr/resumo")
    def ndr_resumo(horas: int = 24, user: str = Depends(require_user)):
        desde = _janela(horas)
        redes = _redes()
        r = {"horas": horas, "gerado": datetime.now(timezone.utc).timestamp()}
        ev = _q("SELECT coalesce(sum(eventos), 0) AS eventos FROM ingestao WHERE hora >= date_trunc('hour', %s)",
                (desde,), one=True)
        r["eventos"] = int(ev["eventos"])
        sev = _q("SELECT severidade, count(*) AS n, count(*) FILTER (WHERE status IN ('novo','em_investigacao',"
                 "'confirmado')) AS abertos FROM alertas WHERE ultimo >= %s GROUP BY 1", (desde,))
        r["alertas"] = {s["severidade"]: {"total": s["n"], "abertos": s["abertos"]} for s in sev}
        r["criticos_abertos"] = _limpar(_q(
            "SELECT id, nome, host(src) AS src, host(dst) AS dst, ultimo, contagem, status FROM alertas "
            "WHERE severidade = 'critica' AND status IN ('novo','em_investigacao','confirmado') "
            "ORDER BY ultimo DESC LIMIT 10"))
        r["hosts_investigacao"] = _q(
            "SELECT count(DISTINCT ip) AS n FROM (SELECT src AS ip FROM alertas WHERE status = 'em_investigacao' "
            "UNION SELECT dst FROM alertas WHERE status = 'em_investigacao') x WHERE ip IS NOT NULL", one=True)["n"]
        ips = _q("""
            SELECT host(ip) AS ip, count(*) AS alertas, sum(contagem) AS ocorrencias, max(ultimo) AS ultimo,
                   (array_agg(nome ORDER BY ultimo DESC))[1] AS ultimo_alerta,
                   max(CASE severidade WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2 ELSE 1 END) AS sev,
                   EXISTS (SELECT 1 FROM indicadores i WHERE i.rede >>= ip AND i.expira > now()) AS em_lista
            FROM (SELECT src AS ip, * FROM alertas UNION ALL SELECT dst AS ip, * FROM alertas) a
            WHERE ip IS NOT NULL AND NOT ip <<= ANY(%s::cidr[]) AND ultimo >= %s
              AND severidade IN ('critica', 'alta') AND status NOT IN ('falso_positivo')
            GROUP BY ip ORDER BY sev DESC, alertas DESC LIMIT 12""", (redes, desde))
        for i in ips:
            g = geo.lookup(i["ip"])
            i["pais"], i["org"] = g.get("country"), g.get("org")
        r["ips_suspeitos"] = _limpar(ips)
        r["dominios_suspeitos"] = _limpar(_q("""
            SELECT d.nome, d.consultas, d.ultimo, max(i.confianca) AS confianca,
                   string_agg(DISTINCT i.fonte, ', ') AS fontes, max(i.descricao) AS descricao
            FROM dominios d JOIN indicadores i ON i.tipo = 'DOMAIN' AND i.valor = d.nome AND i.expira > now()
            WHERE d.ultimo >= %s GROUP BY d.nome, d.consultas, d.ultimo ORDER BY confianca DESC, d.consultas DESC
            LIMIT 12""", (desde,)))
        r["principais"] = _limpar(_q("""
            SELECT a.regra, coalesce(rg.nome, a.regra) AS nome, count(*) AS alertas, sum(a.contagem) AS ocorrencias,
                   max(CASE a.severidade WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2 ELSE 1 END) AS sev,
                   count(DISTINCT a.src) AS origens
            FROM alertas a LEFT JOIN regras rg USING (regra)
            WHERE a.ultimo >= %s AND a.status <> 'falso_positivo'
            GROUP BY 1, 2 ORDER BY sev DESC, alertas DESC LIMIT 10""", (desde,)))
        passo = "hour" if horas <= 72 else "day"
        r["passo"] = 3600 if passo == "hour" else 86400
        r["evolucao"] = _limpar(_q(f"""
            SELECT date_trunc('{passo}', primeiro) AS t, severidade, count(*) AS n FROM alertas
            WHERE primeiro >= %s GROUP BY 1, 2 ORDER BY 1""", (desde,)))
        r["risco"] = _limpar(_q("""
            SELECT host(a.ip) AS ip, a.hostname, a.so, a.risco, a.ultimo,
                   (SELECT count(*) FROM alertas x WHERE (x.src = a.ip OR x.dst = a.ip) AND x.ultimo >= %s
                    AND x.status <> 'falso_positivo') AS alertas
            FROM ativos a WHERE a.risco > 0 ORDER BY a.risco DESC LIMIT 10""", (desde,)))
        r["mitre"] = _limpar(_q("""
            SELECT tatica, tatica_id, coalesce(subtecnica_id, tecnica_id) AS tecnica_id,
                   coalesce(subtecnica, tecnica) AS tecnica, count(DISTINCT alerta_id) AS alertas
            FROM vw_mitre_alertas WHERE ultimo >= %s AND status <> 'falso_positivo'
            GROUP BY 1, 2, 3, 4 ORDER BY 2, 5 DESC""", (desde,)))
        # mapa de comunicações: máquinas internas -> países de destino (por volume)
        pares = _q("""
            SELECT host(src) AS src, host(dst) AS dst, sum(bytes_env + bytes_rec) AS bytes, sum(conexoes) AS conexoes
            FROM fluxos_hora WHERE hora >= date_trunc('hour', %s) AND src <<= ANY(%s::cidr[])
              AND NOT dst <<= ANY(%s::cidr[])
            GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 400""", (desde, redes, redes), timeout_ms=30000)
        links: dict[tuple, list] = {}
        for p in pares:
            pais = geo.lookup(p["dst"]).get("country") or "??"
            k = (p["src"], pais)
            a = links.setdefault(k, [0, 0, 0])
            a[0] += int(p["bytes"] or 0)
            a[1] += int(p["conexoes"] or 0)
            a[2] += 1
        r["mapa"] = [{"src": s, "pais": c, "bytes": v[0], "conexoes": v[1], "destinos": v[2]}
                     for (s, c), v in sorted(links.items(), key=lambda x: -x[1][0])]
        abertos_crit = sum(1 for _ in r["criticos_abertos"])
        abertos_alta = (r["alertas"].get("alta") or {}).get("abertos", 0)
        r["status_geral"] = "critico" if abertos_crit else "atencao" if abertos_alta else "normal"
        return r

    # ------------------------------------------------------------------ monitoramento de rede
    @app.get("/api/ndr/monitoramento")
    def ndr_monitoramento(horas: int = 24, src: str | None = None, dst: str | None = None,
                          porta: int | None = None, proto: str | None = None, servico: str | None = None,
                          hostname: str | None = None, severidade: str | None = None,
                          user: str = Depends(require_user)):
        if horas > 24 * 7:
            raise HTTPException(400, "o monitoramento detalhado vai até 7 dias")
        desde = _janela(horas)
        redes = _redes()
        cond = ["hora >= date_trunc('hour', %(desde)s)"]
        p = {"desde": desde, "redes": redes}
        if src:
            cond.append("src <<= %(src)s::cidr")
            p["src"] = _rede_ou_ip(src, "origem")
        if dst:
            cond.append("dst <<= %(dst)s::cidr")
            p["dst"] = _rede_ou_ip(dst, "destino")
        if porta is not None:
            if not 0 <= porta <= 65535:
                raise HTTPException(400, "porta inválida")
            cond.append("dport = %(porta)s")
            p["porta"] = porta
        if proto:
            if proto not in ("tcp", "udp", "icmp"):
                raise HTTPException(400, "protocolo: tcp, udp ou icmp")
            cond.append("proto = %(proto)s")
            p["proto"] = proto
        if servico:
            cond.append("servico ILIKE %(servico)s")
            p["servico"] = f"%{servico.strip()[:40]}%"
        if hostname:
            ips = [r["ip"] for r in _q("SELECT host(ip) AS ip FROM ativos WHERE hostname ILIKE %s LIMIT 200",
                                       (f"%{hostname.strip()[:80]}%",))]
            if not ips:
                return {"vazio": True, "motivo": f"nenhum ativo com nome parecido com '{hostname}'"}
            cond.append("(src = ANY(%(hips)s::inet[]) OR dst = ANY(%(hips)s::inet[]))")
            p["hips"] = ips
        sevs = [s for s in (severidade or "").split(",") if s in SEVERIDADES] or list(SEVERIDADES)
        p["sevs"] = sevs
        where = " AND ".join(cond)
        try:
            with _db().connection() as c, c.transaction():
                c.execute("SET LOCAL statement_timeout = 30000")
                c.execute(f"CREATE TEMP TABLE _f ON COMMIT DROP AS SELECT * FROM fluxos_hora WHERE {where}", p)
                c.execute("ALTER TABLE _f ADD COLUMN si boolean, ADD COLUMN di boolean")
                c.execute("UPDATE _f SET si = src <<= ANY(%(redes)s::cidr[]), di = dst <<= ANY(%(redes)s::cidr[])", p)
                q = lambda sql, a=None: c.execute(sql, a or {}).fetchall()
                tot = q("""SELECT coalesce(sum(conexoes),0) AS conexoes, coalesce(sum(falhas),0) AS falhas,
                           coalesce(sum(bytes_env + bytes_rec),0) AS bytes,
                           coalesce(sum(bytes_env) FILTER (WHERE si AND NOT di),0) AS saida,
                           coalesce(sum(bytes_rec) FILTER (WHERE si AND NOT di),0)
                           + coalesce(sum(bytes_env) FILTER (WHERE NOT si AND di),0) AS entrada,
                           coalesce(sum(bytes_env + bytes_rec) FILTER (WHERE si AND di),0) AS interno,
                           (SELECT count(*) FROM (SELECT src FROM _f WHERE si UNION SELECT dst FROM _f WHERE di) x) AS ips_internos,
                           (SELECT count(*) FROM (SELECT src FROM _f WHERE NOT si UNION SELECT dst FROM _f WHERE NOT di) x) AS ips_externos
                           FROM _f""")[0]
                serie = q("""SELECT hora AS t, sum(conexoes) AS conexoes, sum(falhas) AS falhas,
                             coalesce(sum(bytes_env) FILTER (WHERE si AND NOT di),0) AS saida,
                             coalesce(sum(bytes_rec) FILTER (WHERE si AND NOT di),0)
                             + coalesce(sum(bytes_env) FILTER (WHERE NOT si AND di),0) AS entrada
                             FROM _f GROUP BY 1 ORDER BY 1""")
                protos = q("""SELECT coalesce(servico, proto || ' (sem protocolo identificado)') AS chave,
                              sum(conexoes) AS conexoes, sum(bytes_env + bytes_rec) AS bytes
                              FROM _f GROUP BY 1 ORDER BY 2 DESC LIMIT 12""")
                portas = q("""SELECT dport || '/' || proto AS chave, max(servico) AS servico, sum(conexoes) AS conexoes,
                              sum(bytes_env + bytes_rec) AS bytes, count(DISTINCT src) AS origens
                              FROM _f GROUP BY dport, proto ORDER BY 3 DESC LIMIT 12""")
                hosts = q("""SELECT host(ip) AS chave, sum(b) AS bytes, sum(c) AS conexoes FROM (
                               SELECT src AS ip, bytes_env + bytes_rec AS b, conexoes AS c FROM _f WHERE si
                               UNION ALL SELECT dst, bytes_env + bytes_rec, conexoes FROM _f WHERE di AND NOT si) x
                             GROUP BY ip ORDER BY 2 DESC LIMIT 12""")
                suspeitas = q("""
                    WITH al AS (SELECT src, dst, count(*) AS n, max(CASE severidade WHEN 'critica' THEN 4
                                  WHEN 'alta' THEN 3 WHEN 'media' THEN 2 ELSE 1 END) AS sev,
                                  (array_agg(nome ORDER BY ultimo DESC))[1] AS nome
                                FROM alertas WHERE ultimo >= %(desde)s AND severidade = ANY(%(sevs)s)
                                  AND status <> 'falso_positivo' GROUP BY 1, 2)
                    SELECT host(f.src) AS src, host(f.dst) AS dst, f.dport, f.proto, sum(f.conexoes) AS conexoes,
                           sum(f.bytes_env + f.bytes_rec) AS bytes, max(al.n) AS alertas, max(al.sev) AS sev,
                           max(al.nome) AS alerta
                    FROM _f f JOIN al ON (al.src = f.src AND (al.dst IS NULL OR al.dst = f.dst))
                                      OR (al.dst = f.dst AND al.src IS NULL)
                    GROUP BY 1, 2, 3, 4 ORDER BY sev DESC, alertas DESC, bytes DESC LIMIT 25""", p)
        except psycopg.errors.QueryCanceled:
            raise HTTPException(504, "a consulta demorou demais; reduza o período ou use filtros")
        anormais = _q("""
            SELECT host(a.ip) AS ip, a.hostname, a.risco,
                   array_agg(DISTINCT coalesce(rg.nome, x.regra)) AS deteccoes, max(x.ultimo) AS ultimo
            FROM alertas x JOIN ativos a ON a.ip = x.src LEFT JOIN regras rg ON rg.regra = x.regra
            WHERE x.ultimo >= %s AND (x.regra LIKE 'NDR::Anomalia%%' OR x.regra LIKE 'NDR::Beaconing%%'
                  OR x.regra LIKE 'NDR::Correlacao%%' OR x.regra LIKE 'NDR::Lateral%%')
              AND x.status <> 'falso_positivo'
            GROUP BY a.ip, a.hostname, a.risco ORDER BY a.risco DESC, ultimo DESC LIMIT 20""", (desde,))
        nomes = {r["ip"]: r["hostname"] for r in _q(
            "SELECT host(ip) AS ip, hostname FROM ativos WHERE hostname IS NOT NULL AND host(ip) = ANY(%s)",
            ([h["chave"] for h in hosts] + [s["src"] for s in suspeitas] + [s["dst"] for s in suspeitas],))}
        return {"totais": tot, "serie": _limpar(serie), "protocolos": protos, "portas": portas,
                "hosts": [{**h, "hostname": nomes.get(h["chave"])} for h in hosts],
                "suspeitas": [{**s, "src_nome": nomes.get(s["src"]), "dst_nome": nomes.get(s["dst"])}
                              for s in suspeitas],
                "anormais": _limpar(anormais), "horas": horas}

    # ------------------------------------------------------------------ alertas (gestão)
    def _filtro_alertas(horas, severidade, status, regra, categoria, q, responsavel, tatica, origem):
        cond, p = ["a.ultimo >= %(desde)s"], {"desde": _janela(horas)}
        sevs = [s for s in (severidade or "").split(",") if s in SEVERIDADES]
        if sevs:
            cond.append("a.severidade = ANY(%(sevs)s)")
            p["sevs"] = sevs
        sts = [s for s in (status or "").split(",") if s in STATUS]
        if status == "abertos":
            sts = list(ABERTOS)
        if sts:
            cond.append("a.status = ANY(%(sts)s)")
            p["sts"] = sts
        if regra:
            cond.append("a.regra = %(regra)s")
            p["regra"] = regra
        if categoria:
            cond.append("a.categoria = %(cat)s")
            p["cat"] = categoria
        if origem in ("zeek", "ndr"):
            cond.append("a.origem = %(origem)s")
            p["origem"] = origem
        if responsavel:
            cond.append("a.responsavel = %(resp)s")
            p["resp"] = responsavel
        if tatica:
            cond.append("a.mitre @> %(tat)s::jsonb")
            p["tat"] = json.dumps([{"tatica_id": tatica}])
        if q:
            q = q.strip()[:200]
            try:
                p["qnet"] = str(ipaddress.ip_network(q, strict=False))
                cond.append("(a.src <<= %(qnet)s::cidr OR a.dst <<= %(qnet)s::cidr)")
            except ValueError:
                cond.append("(a.nome ILIKE %(qt)s OR a.descricao ILIKE %(qt)s OR a.regra ILIKE %(qt)s "
                            "OR a.mitre::text ILIKE %(qt)s)")
                p["qt"] = f"%{q}%"
        return " AND ".join(cond), p

    @app.get("/api/ndr/alertas")
    def ndr_alertas(horas: int = 24, severidade: str | None = None, status: str | None = None,
                    regra: str | None = None, categoria: str | None = None, q: str | None = None,
                    responsavel: str | None = None, tatica: str | None = None, origem: str | None = None,
                    agrupar: str | None = None, offset: int = 0, limit: int = 100,
                    user: str = Depends(require_user)):
        where, p = _filtro_alertas(horas, severidade, status, regra, categoria, q, responsavel, tatica, origem)
        limit = max(1, min(limit, 500))
        facetas = {
            "severidade": {r["k"]: r["n"] for r in _q(f"SELECT severidade AS k, count(*) AS n FROM alertas a "
                                                       f"WHERE {where} GROUP BY 1", p)},
            "status": {r["k"]: r["n"] for r in _q(f"SELECT status AS k, count(*) AS n FROM alertas a "
                                                   f"WHERE {where} GROUP BY 1", p)},
        }
        ordem_sev = "CASE a.severidade WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2 WHEN 'baixa' THEN 1 ELSE 0 END"
        if agrupar in ("regra", "src"):
            chave = "a.regra" if agrupar == "regra" else "host(a.src)"
            grupos = _q(f"""
                SELECT {chave} AS chave, max(coalesce(rg.nome, a.regra)) AS nome, count(*) AS alertas,
                       sum(a.contagem) AS ocorrencias, max({ordem_sev}) AS sev, max(a.ultimo) AS ultimo,
                       count(DISTINCT a.src) AS origens, count(DISTINCT a.dst) AS destinos,
                       count(*) FILTER (WHERE a.status IN ('novo','em_investigacao','confirmado')) AS abertos
                FROM alertas a LEFT JOIN regras rg USING (regra) WHERE {where}
                GROUP BY 1 ORDER BY sev DESC, alertas DESC LIMIT %(lim)s OFFSET %(off)s""",
                        {**p, "lim": limit, "off": max(0, offset)})
            return {"agrupar": agrupar, "grupos": _limpar(grupos), "facetas": facetas}
        total = _q(f"SELECT count(*) AS n FROM alertas a WHERE {where}", p, one=True)["n"]
        linhas = _q(f"""
            SELECT a.id, a.regra, a.nome, a.categoria, a.severidade, a.status, a.responsavel, a.origem,
                   host(a.src) AS src, host(a.dst) AS dst, a.porta, a.proto, a.primeiro, a.ultimo, a.contagem,
                   left(a.descricao, 300) AS descricao,
                   (SELECT jsonb_agg(DISTINCT coalesce(m->>'subtecnica_id', m->>'tecnica_id'))
                    FROM jsonb_array_elements(a.mitre) m) AS tecnicas,
                   (a.enriquecimento IS NOT NULL) AS enriquecido
            FROM alertas a WHERE {where}
            ORDER BY {ordem_sev} DESC, a.ultimo DESC LIMIT %(lim)s OFFSET %(off)s""",
                    {**p, "lim": limit, "off": max(0, offset)})
        return {"total": total, "linhas": _limpar(linhas), "facetas": facetas}

    @app.get("/api/ndr/alertas/{aid}")
    def ndr_alerta(aid: int, user: str = Depends(require_user)):
        a = _q("""SELECT a.*, host(a.src) AS src, host(a.dst) AS dst, rg.descricao AS regra_descricao,
                         rg.nome AS regra_nome FROM alertas a LEFT JOIN regras rg USING (regra) WHERE a.id = %s""",
               (aid,), one=True)
        if not a:
            raise HTTPException(404, "alerta não encontrado")
        hist = _q("SELECT ts, usuario, campo, de, para FROM alertas_historico WHERE alerta_id = %s ORDER BY ts",
                  (aid,))
        rel = _q("""
            SELECT id, nome, severidade, status, host(src) AS src, host(dst) AS dst, ultimo, contagem FROM alertas
            WHERE id <> %(id)s AND ultimo BETWEEN %(ini)s AND %(fim)s
              AND ((%(src)s::inet IS NOT NULL AND (src = %(src)s::inet OR dst = %(src)s::inet))
                OR (%(dst)s::inet IS NOT NULL AND (src = %(dst)s::inet OR dst = %(dst)s::inet)))
            ORDER BY ultimo DESC LIMIT 30""",
                  {"id": aid, "ini": a["primeiro"] - timedelta(hours=24), "fim": a["ultimo"] + timedelta(hours=24),
                   "src": a["src"], "dst": a["dst"]})
        ativos = _q("SELECT host(ip) AS ip, hostname, hostname_fonte, mac::text AS mac, so, so_fonte, so_confianca, risco, "
                    "primeiro, ultimo, usuarios FROM ativos WHERE host(ip) = ANY(%s)",
                    ([x for x in (a["src"], a["dst"]) if x],))
        geo_ext = {}
        for ip in (a["src"], a["dst"]):
            if ip:
                g = geo.lookup(ip)
                if g.get("country") or g.get("org"):
                    geo_ext[ip] = {"pais": g.get("country"), "cidade": g.get("city"), "org": g.get("org")}
        a.pop("chave", None)
        return {"alerta": _limpar([a])[0], "historico": _limpar(hist), "relacionados": _limpar(rel),
                "ativos": _limpar(ativos), "geo": geo_ext}

    def _alterar(c, aid: int, b: AlteracaoAlerta, user: str) -> list[str]:
        atual = c.execute("SELECT status, responsavel FROM alertas WHERE id = %s FOR UPDATE", (aid,)).fetchone()
        if not atual:
            raise HTTPException(404, f"alerta {aid} não encontrado")
        mud, campos = [], []
        if b.status is not None:
            if b.status not in STATUS:
                raise HTTPException(400, "status inválido")
            if b.status != atual["status"]:
                mud.append(("status", atual["status"], b.status))
                campos.append(("status", b.status))
        if b.responsavel is not None:
            resp = b.responsavel.strip()[:80] or None
            if resp != atual["responsavel"]:
                mud.append(("responsavel", atual["responsavel"], resp))
                campos.append(("responsavel", resp))
        if b.nota and b.nota.strip():
            mud.append(("nota", None, b.nota.strip()[:2000]))
        if campos:
            sets = ", ".join(f"{k} = %s" for k, _ in campos)
            c.execute(f"UPDATE alertas SET {sets}, atualizado = now() WHERE id = %s", [v for _, v in campos] + [aid])
        for campo, de, para in mud:
            c.execute("INSERT INTO alertas_historico (alerta_id, usuario, campo, de, para) VALUES (%s,%s,%s,%s,%s)",
                      (aid, user, campo, de, para))
        return [f"{campo}: {de or '—'} → {para or '—'}" if campo != "nota" else "nota" for campo, de, para in mud]

    global alterar_alerta
    alterar_alerta = _alterar

    @app.patch("/api/ndr/alertas/{aid}")
    def ndr_alterar(aid: int, b: AlteracaoAlerta, user: str = Depends(require_user)):
        with _db().connection() as c, c.transaction():
            mud = _alterar(c, aid, b, user)
        if mud:
            audit(user, "ndr_alerta", f"#{aid} " + "; ".join(mud))
        return {"ok": True, "mudancas": mud}

    @app.post("/api/ndr/alertas/lote")
    def ndr_alterar_lote(b: AlteracaoLote, user: str = Depends(require_user)):
        if not b.ids or len(b.ids) > 500:
            raise HTTPException(400, "selecione de 1 a 500 alertas")
        n = 0
        with _db().connection() as c, c.transaction():
            for aid in b.ids:
                if _alterar(c, aid, b, user):
                    n += 1
        audit(user, "ndr_alerta_lote", f"{n} alerta(s): status={b.status} responsavel={b.responsavel}")
        return {"ok": True, "alterados": n}

    @app.get("/api/ndr/regras")
    def ndr_regras(user: str = Depends(require_user)):
        return {"regras": _q("SELECT regra, nome, categoria, severidade FROM regras ORDER BY nome")}

    # ------------------------------------------------------------------ inteligência
    @app.get("/api/ndr/intel")
    def ndr_intel(valor: str, externa: bool = False, user: str = Depends(require_user)):
        from ndr.intel import ConsultaNegada, Inteligencia
        cfg = _cfg()
        if not NDR_DSN or psycopg is None:
            raise HTTPException(503, "plataforma NDR não configurada nesta console")
        try:
            with psycopg.connect(NDR_DSN, autocommit=True, application_name="zeek-console-intel") as c:
                r = Inteligencia(cfg, c).consultar(valor, motivo="consulta manual na console", usuario=user,
                                                   externa=externa)
        except ConsultaNegada as e:
            raise HTTPException(400, str(e))
        if externa and r.get("externos"):
            audit(user, "intel_consulta", f"{r['valor']} -> {', '.join(r['externos'])}")
        if CFG_ERRO["msg"]:
            r.setdefault("avisos", []).insert(0, "ATENÇÃO: " + CFG_ERRO["msg"])
        return r

    # ------------------------------------------------------------------ alertas em tempo real (WebSocket)
    clientes: set = set()
    ouvinte = {"tarefa": None}

    async def _ouvir():
        while True:
            try:
                ac = await psycopg.AsyncConnection.connect(NDR_DSN, autocommit=True,
                                                          application_name="zeek-console-ws")
                async with ac:
                    await ac.execute("LISTEN ndr_alertas")
                    async for n in ac.notifies():
                        for ws in list(clientes):
                            try:
                                await ws.send_text(n.payload)
                            except Exception:
                                clientes.discard(ws)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.warning("ouvinte de alertas: %s; reconectando em 10 s", e)
                await asyncio.sleep(10)

    @app.websocket("/api/ndr/eventos")
    async def ndr_eventos(ws: WebSocket):
        user = read_session(ws.cookies.get("zc_session"))
        origem = ws.headers.get("origin", "")
        host = ws.headers.get("host", "")
        if not user or (origem and origem.split("://", 1)[-1] != host):
            await ws.close(code=4401)
            return
        if not NDR_DSN or psycopg is None:
            await ws.close(code=4503)
            return
        await ws.accept()
        clientes.add(ws)
        if ouvinte["tarefa"] is None or ouvinte["tarefa"].done():
            ouvinte["tarefa"] = asyncio.create_task(_ouvir())
        try:
            while True:
                await ws.receive_text()          # mantém a conexão; o navegador manda "ping"
        except WebSocketDisconnect:
            pass
        finally:
            clientes.discard(ws)
