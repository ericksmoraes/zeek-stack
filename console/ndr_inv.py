"""Investigação de incidentes, inventário de ativos e threat hunting (fase 7).

Registrado pelo app.py com `registrar(app, require_user, audit, geo, logs)`, onde `logs` traz
as funções de leitura dos logs do Zeek da console (files_between, iter_file, parse_line).
"""
from __future__ import annotations

import html
import ipaddress
import json
import re
import time
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Response
from pydantic import BaseModel

from ndr_api import ABERTOS, SEVERIDADES, STATUS, _db, _janela, _limpar, _q, _redes

ORD_SEV = {"critica": 4, "alta": 3, "media": 2, "baixa": 1, "info": 0}
SEV_NOME = {"critica": "Crítica", "alta": "Alta", "media": "Média", "baixa": "Baixa", "info": "Info"}
STT_NOME = {"novo": "Novo", "em_investigacao": "Em investigação", "confirmado": "Confirmado",
            "falso_positivo": "Falso positivo", "mitigado": "Mitigado", "encerrado": "Encerrado"}
# logs pesquisados no threat hunting e os campos de cada tipo de busca
LOGS_HUNT = ["conn", "dns", "http", "ssl", "x509", "files", "notice", "smb_files", "smb_mapping", "ssh", "ntlm",
             "kerberos", "dhcp", "weird", "intel", "software"]
CAMPOS_IP = ("id.orig_h", "id.resp_h", "src", "dst", "host", "assigned_addr", "client_addr", "tx_hosts", "rx_hosts")
CAMPOS_DOMINIO = ("query", "host", "server_name", "certificate.subject", "san.dns", "sub", "msg")
CAMPOS_HASH = ("md5", "sha1", "sha256")


class NovoIncidente(BaseModel):
    titulo: str
    descricao: str | None = None
    severidade: str | None = None
    alertas: list[int] = []


class AlteraIncidente(BaseModel):
    titulo: str | None = None
    descricao: str | None = None
    severidade: str | None = None
    status: str | None = None
    responsavel: str | None = None
    conclusao: str | None = None
    propagar: bool = False          # aplica o novo status aos alertas do incidente


class Nota(BaseModel):
    texto: str


class VinculoAlertas(BaseModel):
    adicionar: list[int] = []
    remover: list[int] = []


class AlteraAtivo(BaseModel):
    hostname: str | None = None
    so: str | None = None           # "" = volta para o SO identificado automaticamente
    tags: list[str] | None = None
    notas: str | None = None


class Busca(BaseModel):
    tipo: str                       # ip | dominio | porta | hash | ioc | texto | host
    valor: str
    horas: int = 24
    logs: list[str] = []
    protocolo: str | None = None
    limite: int = 300


class ConsultaSalva(BaseModel):
    nome: str
    descricao: str | None = None
    consulta: dict


def _ip(v: str) -> str:
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        raise HTTPException(400, "IP inválido")


def registrar(app, require_user, audit, geo, logs):

    # ================================================================ investigações (incidentes)
    @app.get("/api/ndr/incidentes")
    def inc_lista(status: str | None = None, q: str | None = None, user: str = Depends(require_user)):
        cond, p = ["true"], {}
        if status == "abertos":
            cond.append("i.status = ANY(%(st)s)")
            p["st"] = list(ABERTOS)
        elif status in STATUS:
            cond.append("i.status = %(st1)s")
            p["st1"] = status
        if q:
            cond.append("(i.titulo ILIKE %(q)s OR i.descricao ILIKE %(q)s OR EXISTS (SELECT 1 FROM alertas a "
                        "WHERE a.incidente_id = i.id AND (host(a.src) = %(qr)s OR host(a.dst) = %(qr)s)))")
            p["q"], p["qr"] = f"%{q.strip()[:100]}%", q.strip()
        linhas = _q(f"""
            SELECT i.id, i.titulo, i.severidade, i.status, i.responsavel, i.criado, i.atualizado, i.criado_por,
                   count(a.id) AS alertas, count(DISTINCT a.src) + count(DISTINCT a.dst) AS ips,
                   min(a.primeiro) AS inicio, max(a.ultimo) AS fim
            FROM incidentes i LEFT JOIN alertas a ON a.incidente_id = i.id
            WHERE {' AND '.join(cond)} GROUP BY i.id
            ORDER BY (i.status IN ('novo','em_investigacao','confirmado')) DESC,
                     CASE i.severidade WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2 ELSE 1 END DESC,
                     i.atualizado DESC LIMIT 300""", p)
        return {"incidentes": _limpar(linhas)}

    def _hist(c, iid, user, campo, de, para):
        c.execute("INSERT INTO incidente_historico (incidente_id, usuario, campo, de, para) VALUES (%s,%s,%s,%s,%s)",
                  (iid, user, campo, de, para))

    def _vincular(c, iid, ids, user):
        n = 0
        for aid in ids:
            r = c.execute("SELECT incidente_id FROM alertas WHERE id = %s FOR UPDATE", (aid,)).fetchone()
            if r is None:
                raise HTTPException(404, f"alerta {aid} não encontrado")
            if r["incidente_id"] == iid:
                continue
            c.execute("UPDATE alertas SET incidente_id = %s, atualizado = now() WHERE id = %s", (iid, aid))
            c.execute("INSERT INTO alertas_historico (alerta_id, usuario, campo, de, para) VALUES (%s,%s,%s,%s,%s)",
                      (aid, user, "incidente", str(r["incidente_id"]) if r["incidente_id"] else None, str(iid)))
            n += 1
        if n:
            _hist(c, iid, user, "alertas", None, f"+{n} alerta(s)")
        return n

    @app.post("/api/ndr/incidentes")
    def inc_criar(b: NovoIncidente, user: str = Depends(require_user)):
        titulo = b.titulo.strip()[:200]
        if not titulo:
            raise HTTPException(400, "informe o título")
        with _db().connection() as c, c.transaction():
            sev = b.severidade
            if sev not in SEVERIDADES:
                r = c.execute("SELECT max(CASE severidade WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2 "
                              "WHEN 'baixa' THEN 1 ELSE 0 END) AS s FROM alertas WHERE id = ANY(%s)",
                              (b.alertas,)).fetchone()
                sev = {4: "critica", 3: "alta", 2: "media", 1: "baixa"}.get(r["s"] if r else None, "media")
            iid = c.execute("INSERT INTO incidentes (titulo, descricao, severidade, status, responsavel, criado_por) "
                            "VALUES (%s,%s,%s,'em_investigacao',%s,%s) RETURNING id",
                            (titulo, (b.descricao or "").strip()[:5000] or None, sev, user, user)).fetchone()["id"]
            _hist(c, iid, user, "criado", None, titulo)
            _vincular(c, iid, b.alertas[:500], user)
            if b.alertas:   # alertas novos passam para "em investigação"
                c.execute("UPDATE alertas SET status = 'em_investigacao', responsavel = coalesce(responsavel, %s) "
                          "WHERE id = ANY(%s) AND status = 'novo'", (user, b.alertas))
        audit(user, "incidente_criado", f"#{iid} {titulo} ({len(b.alertas)} alertas)")
        return {"id": iid}

    @app.get("/api/ndr/incidentes/{iid}")
    def inc_detalhe(iid: int, user: str = Depends(require_user)):
        inc = _q("SELECT * FROM incidentes WHERE id = %s", (iid,), one=True)
        if not inc:
            raise HTTPException(404, "investigação não encontrada")
        alertas = _q("""SELECT id, regra, nome, severidade, status, host(src) AS src, host(dst) AS dst, porta, proto,
                               primeiro, ultimo, contagem, descricao, mitre, evidencias, uids
                        FROM alertas WHERE incidente_id = %s ORDER BY primeiro""", (iid,))
        notas = _q("SELECT id, ts, usuario, texto FROM incidente_notas WHERE incidente_id = %s ORDER BY ts", (iid,))
        hist = _q("SELECT ts, usuario, campo, de, para FROM incidente_historico WHERE incidente_id = %s ORDER BY ts",
                  (iid,))
        redes = _redes()
        ips = sorted({x for a in alertas for x in (a["src"], a["dst"]) if x})
        internos = [r["ip"] for r in _q("SELECT host(ip) AS ip FROM unnest(%s::inet[]) ip WHERE ip <<= ANY(%s::cidr[])",
                                        (ips, redes))] if ips else []
        externos = [i for i in ips if i not in internos]
        hosts = _limpar(_q("""SELECT host(ip) AS ip, hostname, so, so_confianca, mac::text AS mac, risco, primeiro, ultimo, usuarios
                              FROM ativos WHERE host(ip) = ANY(%s)""", (internos,))) if internos else []
        conhecidos = {h["ip"] for h in hosts}
        hosts += [{"ip": i} for i in internos if i not in conhecidos]
        ext = []
        for ip in externos:
            g = geo.lookup(ip)
            ind = _q("SELECT fonte, confianca, descricao FROM indicadores WHERE rede >>= %s::inet AND expira > now() "
                     "ORDER BY confianca DESC LIMIT 3", (ip,))
            ext.append({"ip": ip, "pais": g.get("country"), "org": g.get("org"), "indicadores": ind})
        # domínios: evidências dos alertas + respostas DNS que apontaram para os IPs externos
        dominios: dict[str, str] = {}
        for a in alertas:
            for e in a["evidencias"] or []:
                for k in ("destino_nome", "indicador", "query", "server_name"):
                    v = e.get(k)
                    if isinstance(v, str) and re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", v.lower()) and not \
                            re.match(r"^[\d.]+$", v):
                        dominios.setdefault(v.lower(), "evidência do alerta")
        ini = min((a["primeiro"] for a in alertas), default=None)
        fim = max((a["ultimo"] for a in alertas), default=None)
        if ini and externos:
            alvo = set(externos)
            limite = time.monotonic() + 8
            for p in logs["files_between"]("dns", ini.timestamp() - 3600, fim.timestamp() + 600):
                for linha, tsv in logs["iter_file"](p):
                    if time.monotonic() > limite or len(dominios) > 40:
                        break
                    if not any(ip in linha for ip in alvo):
                        continue
                    r = logs["parse_line"](linha, tsv)
                    if r and alvo & set(map(str, r.get("answers") or [])) and r.get("query"):
                        dominios.setdefault(str(r["query"]).lower(), "resposta DNS para " +
                                            ", ".join(sorted(alvo & set(map(str, r["answers"])))))
        conexoes = []
        if ips and ini:
            conexoes = _limpar(_q("""
                SELECT host(src) AS src, host(dst) AS dst, dport, proto, max(servico) AS servico, sum(conexoes) AS conexoes,
                       sum(bytes_env) AS bytes_env, sum(bytes_rec) AS bytes_rec, min(hora) AS inicio, max(hora) AS fim
                FROM fluxos_hora WHERE hora BETWEEN %s AND %s AND src = ANY(%s::inet[]) AND dst = ANY(%s::inet[])
                GROUP BY 1, 2, 3, 4 ORDER BY sum(bytes_env + bytes_rec) DESC LIMIT 100""",
                (ini - timedelta(hours=1), fim + timedelta(hours=1), ips, ips)))
        # linha do tempo: alertas, notas e mudanças, em ordem
        tl = []
        for a in alertas:
            tl.append({"ts": a["primeiro"], "tipo": "alerta", "severidade": a["severidade"], "id": a["id"],
                       "texto": a["nome"], "detalhe": a["descricao"], "src": a["src"], "dst": a["dst"]})
            if a["contagem"] > 1 and a["ultimo"] > a["primeiro"]:
                tl.append({"ts": a["ultimo"], "tipo": "recorrencia", "severidade": a["severidade"], "id": a["id"],
                           "texto": f"{a['nome']}: última de {a['contagem']} ocorrências"})
        for n in notas:
            tl.append({"ts": n["ts"], "tipo": "nota", "texto": n["texto"], "usuario": n["usuario"]})
        for h in hist:
            tl.append({"ts": h["ts"], "tipo": "mudanca", "usuario": h["usuario"],
                       "texto": f"{h['campo']}: {h['de'] or '—'} → {h['para'] or '—'}" if h["campo"] != "criado"
                       else f"investigação aberta: {h['para']}"})
        tl.sort(key=lambda x: x["ts"])
        for a in alertas:
            a.pop("evidencias", None)
        mitre = {}
        for a in alertas:
            for m in a["mitre"] or []:
                k = m.get("subtecnica_id") or m["tecnica_id"]
                mitre[k] = {**m, "alertas": mitre.get(k, {}).get("alertas", 0) + 1}
        return {"incidente": _limpar([inc])[0], "alertas": _limpar(alertas), "linha_do_tempo": _limpar(tl),
                "hosts": hosts, "ips_externos": ext, "dominios": [{"nome": k, "origem": v} for k, v in dominios.items()],
                "conexoes": conexoes, "mitre": list(mitre.values()),
                "periodo": {"inicio": ini.timestamp() if ini else None, "fim": fim.timestamp() if fim else None}}

    @app.patch("/api/ndr/incidentes/{iid}")
    def inc_alterar(iid: int, b: AlteraIncidente, user: str = Depends(require_user)):
        mud = []
        with _db().connection() as c, c.transaction():
            atual = c.execute("SELECT * FROM incidentes WHERE id = %s FOR UPDATE", (iid,)).fetchone()
            if not atual:
                raise HTTPException(404, "investigação não encontrada")
            novos = {}
            if b.titulo is not None and b.titulo.strip():
                novos["titulo"] = b.titulo.strip()[:200]
            if b.descricao is not None:
                novos["descricao"] = b.descricao.strip()[:5000] or None
            if b.severidade is not None:
                if b.severidade not in SEVERIDADES:
                    raise HTTPException(400, "severidade inválida")
                novos["severidade"] = b.severidade
            if b.status is not None:
                if b.status not in STATUS:
                    raise HTTPException(400, "status inválido")
                novos["status"] = b.status
            if b.responsavel is not None:
                novos["responsavel"] = b.responsavel.strip()[:80] or None
            if b.conclusao is not None:
                novos["conclusao"] = b.conclusao.strip()[:10000] or None
            novos = {k: v for k, v in novos.items() if v != atual[k]}
            if novos:
                if "status" in novos:
                    novos["encerrado_em"] = datetime.now(timezone.utc) if novos["status"] in \
                        ("encerrado", "falso_positivo", "mitigado") else None
                sets = ", ".join(f"{k} = %s" for k in novos)
                c.execute(f"UPDATE incidentes SET {sets}, atualizado = now() WHERE id = %s", [*novos.values(), iid])
                for k, v in novos.items():
                    if k in ("encerrado_em",):
                        continue
                    de, para = atual[k], v
                    if k in ("descricao", "conclusao"):
                        de, para = None, "(texto atualizado)"
                    _hist(c, iid, user, k, None if de is None else str(de), None if para is None else str(para))
                    mud.append(k)
            if b.propagar and b.status:
                ids = [r["id"] for r in c.execute("SELECT id FROM alertas WHERE incidente_id = %s AND status <> %s",
                                                  (iid, b.status)).fetchall()]
                for aid in ids:
                    c.execute("INSERT INTO alertas_historico (alerta_id, usuario, campo, de, para) "
                              "SELECT id, %s, 'status', status, %s FROM alertas WHERE id = %s", (user, b.status, aid))
                c.execute("UPDATE alertas SET status = %s, atualizado = now() WHERE incidente_id = %s", (b.status, iid))
                if ids:
                    _hist(c, iid, user, "alertas", None, f"{len(ids)} alerta(s) → {STT_NOME[b.status]}")
        if mud:
            audit(user, "incidente_alterado", f"#{iid}: {', '.join(mud)}")
        return {"ok": True, "mudancas": mud}

    @app.post("/api/ndr/incidentes/{iid}/notas")
    def inc_nota(iid: int, b: Nota, user: str = Depends(require_user)):
        t = b.texto.strip()
        if not t:
            raise HTTPException(400, "nota vazia")
        with _db().connection() as c, c.transaction():
            if not c.execute("SELECT 1 FROM incidentes WHERE id = %s", (iid,)).fetchone():
                raise HTTPException(404, "investigação não encontrada")
            c.execute("INSERT INTO incidente_notas (incidente_id, usuario, texto) VALUES (%s,%s,%s)", (iid, user, t[:10000]))
            c.execute("UPDATE incidentes SET atualizado = now() WHERE id = %s", (iid,))
        return {"ok": True}

    @app.post("/api/ndr/incidentes/{iid}/alertas")
    def inc_alertas(iid: int, b: VinculoAlertas, user: str = Depends(require_user)):
        with _db().connection() as c, c.transaction():
            if not c.execute("SELECT 1 FROM incidentes WHERE id = %s", (iid,)).fetchone():
                raise HTTPException(404, "investigação não encontrada")
            n = _vincular(c, iid, b.adicionar[:500], user)
            r = 0
            for aid in b.remover[:500]:
                cur = c.execute("UPDATE alertas SET incidente_id = NULL, atualizado = now() WHERE id = %s AND "
                                "incidente_id = %s", (aid, iid))
                if cur.rowcount:
                    c.execute("INSERT INTO alertas_historico (alerta_id, usuario, campo, de, para) VALUES "
                              "(%s,%s,'incidente',%s,NULL)", (aid, user, str(iid)))
                    r += 1
            if r:
                _hist(c, iid, user, "alertas", None, f"-{r} alerta(s)")
            c.execute("UPDATE incidentes SET atualizado = now() WHERE id = %s", (iid,))
        audit(user, "incidente_alertas", f"#{iid}: +{n} -{r}")
        return {"adicionados": n, "removidos": r}

    @app.get("/api/ndr/incidentes/{iid}/relatorio")
    def inc_relatorio(iid: int, formato: str = "html", user: str = Depends(require_user)):
        d = inc_detalhe(iid, user)
        audit(user, "incidente_relatorio", f"#{iid} ({formato})")
        nome = f"investigacao-{iid}-{datetime.now():%Y%m%d-%H%M}"
        if formato == "json":
            return Response(json.dumps(d, ensure_ascii=False, indent=2, default=str), media_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{nome}.json"'})
        return Response(_relatorio_html(d, user), media_type="text/html; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{nome}.html"'})

    # ================================================================ inventário de ativos
    @app.get("/api/ndr/ativos")
    def ativos_lista(q: str | None = None, ordem: str = "risco", novos_dias: int | None = None,
                     so: str | None = None, servico: str | None = None, ativos_dias: int = 30,
                     fora_inventario: bool = False, com_alertas: bool = False, inv_estado: str | None = None,
                     offset: int = 0, limit: int = 200, user: str = Depends(require_user)):
        cond, p = ["ultimo >= now() - make_interval(days => %(ad)s)"], {"ad": max(1, min(ativos_dias, 365))}
        if q:
            q = q.strip()[:100]
            try:
                p["net"] = str(ipaddress.ip_network(q, strict=False))
                cond.append("ativos.ip <<= %(net)s::cidr")
            except ValueError:
                cond.append("(hostname ILIKE %(q)s OR mac::text ILIKE %(q)s OR so ILIKE %(q)s OR usuarios::text ILIKE %(q)s "
                            "OR %(qt)s = ANY(tags))")
                p["q"], p["qt"] = f"%{q}%", q
        if novos_dias:
            cond.append("primeiro >= now() - make_interval(days => %(nd)s)")
            p["nd"] = novos_dias
        if so:
            cond.append("so ILIKE %(so)s")
            p["so"] = f"%{so}%"
        if servico:
            cond.append("servicos::text ILIKE %(sv)s")
            p["sv"] = f"%{servico}%"
        from ndr_inventario import config_inventario, expr_autorizado, inventario_ligado, join_vistos
        inv_on = inventario_ligado()
        ci = config_inventario()
        p["gw"], p["crit"] = ci["gw"], ci["criterio"]
        if com_alertas:
            cond.append("ab.n > 0")
        if (fora_inventario or inv_estado) and inv_on:
            cond.append(f"(mac IS NOT NULL OR ndr_host_curto(hostname) IS NOT NULL) AND NOT {expr_autorizado()}")
            if inv_estado == "novo":
                cond.append("coalesce(dv.dv_estado, 'novo') = 'novo'")
            elif inv_estado == "conhecido":
                cond.append("dv.dv_estado = 'conhecido'")
        ord_sql = {"risco": "risco DESC, ultimo DESC", "volume": "(bytes_env + bytes_rec) DESC",
                   "recentes": "primeiro DESC", "ultimo": "ultimo DESC", "ip": "ativos.ip",
                   "alertas": "coalesce(ab.grav, 0) DESC, coalesce(ab.n, 0) DESC"}.get(ordem, "risco DESC")
        # alertas abertos por IP (origem ou destino), calculado uma vez
        ab_sql = """LEFT JOIN (SELECT ip, count(*) AS n, max(g) AS grav FROM (
                        SELECT src AS ip, CASE severidade WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2
                                                         WHEN 'baixa' THEN 1 ELSE 0 END AS g
                        FROM alertas WHERE status IN ('novo','em_investigacao','confirmado') AND src IS NOT NULL
                        UNION ALL
                        SELECT dst, CASE severidade WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 WHEN 'media' THEN 2
                                                    WHEN 'baixa' THEN 1 ELSE 0 END
                        FROM alertas WHERE status IN ('novo','em_investigacao','confirmado') AND dst IS NOT NULL
                          AND dst IS DISTINCT FROM src) x GROUP BY ip) ab ON ab.ip = ativos.ip"""
        where = " AND ".join(cond)
        jv = join_vistos() if inv_on else ""
        total = _q(f"SELECT count(*) AS n FROM ativos {ab_sql} {jv} WHERE {where}", p, one=True)["n"]
        linhas = _q(f"""
            SELECT host(ativos.ip) AS ip, mac::text AS mac, mac_fonte, hostname, hostname_fonte, so, so_fonte, so_confianca, primeiro, ultimo,
                   bytes_env, bytes_rec, conexoes, risco, tags,
                   (SELECT count(*) FROM jsonb_object_keys(servicos)) AS n_servicos,
                   (SELECT string_agg(k, ', ' ORDER BY k) FROM (SELECT k FROM jsonb_object_keys(servicos) k LIMIT 6) x) AS servicos,
                   (SELECT count(*) FROM pares_internos pi WHERE pi.dst = ativos.ip) AS clientes,
                   {expr_autorizado() if inv_on else "NULL::boolean"} AS autorizado,
                   {"dv.dv_estado AS inv_estado, dv.dv_dias AS inv_dias," if inv_on else ""}
                   coalesce(ab.n, 0) AS alertas_abertos,
                   (ARRAY['info','baixa','media','alta','critica'])[coalesce(ab.grav, 0) + 1] AS alerta_max
            FROM ativos {ab_sql} {jv} WHERE {where} ORDER BY {ord_sql} LIMIT %(lim)s OFFSET %(off)s""",
                    {**p, "lim": max(1, min(limit, 1000)), "off": max(0, offset)})
        resumo = _q("""SELECT count(*) AS total,
                              count(*) FILTER (WHERE primeiro >= now() - interval '7 days') AS novos_7d,
                              count(*) FILTER (WHERE ultimo >= now() - interval '1 day') AS ativos_24h,
                              count(*) FILTER (WHERE risco > 0) AS com_risco,
                              count(*) FILTER (WHERE hostname IS NULL) AS sem_nome
                       FROM ativos WHERE ultimo >= now() - make_interval(days => %s)""", (p["ad"],), one=True)
        return {"total": total, "linhas": _limpar(linhas), "resumo": resumo, "inventario": inv_on}

    @app.get("/api/ndr/ativos/{ip}")
    def ativo_detalhe(ip: str, user: str = Depends(require_user)):
        ip = _ip(ip)
        from ndr_inventario import config_inventario, expr_autorizado, inventario_ligado
        ci = config_inventario()
        a = _q(f"SELECT *, host(ip) AS ip, mac::text AS mac, {expr_autorizado()} AS autorizado, "
               "ndr_host_curto(hostname) AS host_curto, "
               "(mac IN (SELECT g.mac FROM ativos g WHERE g.mac IS NOT NULL GROUP BY g.mac HAVING count(*) >= %(gw)s)) AS mac_gateway "
               "FROM ativos WHERE ip = %(ip)s::inet", {"ip": ip, "gw": ci["gw"], "crit": ci["criterio"]}, one=True)
        if not a:
            raise HTTPException(404, "ativo não encontrado")
        a["inventario_ligado"] = inventario_ligado()
        from ndr_inventario import join_vistos
        dv = _q(f"SELECT dv.dv_estado AS estado, dv.dv_dias AS dias, dv.dv_primeiro AS primeiro, "
                f"dv.dv_conhecido_em AS conhecido_em, dv.dv_alertado AS alertado FROM ativos {join_vistos()} "
                "WHERE ativos.ip = %(ip)s::inet", {"ip": ip, "gw": ci["gw"]}, one=True)
        a["inv_vistos"] = _limpar([dv])[0] if dv and dv["estado"] else None
        perfil = _q("""SELECT count(*) AS horas_ativas, round(avg(conexoes)) AS conexoes_media, max(conexoes) AS conexoes_max,
                              round(avg(destinos)) AS destinos_media, max(destinos) AS destinos_max,
                              round(avg(bytes_env_ext)) AS envio_medio, max(bytes_env_ext) AS envio_max,
                              round(avg(dns)) AS dns_media, max(dns) AS dns_max,
                              array_agg(DISTINCT extract(hour FROM hora AT TIME ZONE 'America/Sao_Paulo')::int) AS horas_do_dia
                       FROM host_hora WHERE ip = %s::inet AND hora >= now() - interval '7 days'""", (ip,), one=True)
        clientes = _q("SELECT count(DISTINCT src) AS n FROM pares_internos WHERE dst = %s::inet", (ip,), one=True)["n"]
        portas_cliente = _q("""SELECT dport, proto, max(servico) AS servico, sum(conexoes) AS conexoes FROM fluxos_hora
                               WHERE src = %s::inet AND hora >= now() - interval '7 days'
                               GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 12""", (ip,), timeout_ms=15000)
        pares = _q("""SELECT host(CASE WHEN src = %(ip)s::inet THEN dst ELSE src END) AS par,
                             (src = %(ip)s::inet) AS saida, sum(conexoes) AS conexoes,
                             sum(bytes_env + bytes_rec) AS bytes, array_agg(DISTINCT dport) AS portas
                      FROM fluxos_hora WHERE (src = %(ip)s::inet OR dst = %(ip)s::inet) AND hora >= now() - interval '24 hours'
                      GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 20""", {"ip": ip}, timeout_ms=15000)
        for x in pares:
            g = geo.lookup(x["par"])
            x["pais"], x["org"] = g.get("country"), g.get("org")
            x["portas"] = sorted(x["portas"])[:8]
        atividade = _q("""SELECT hora AS t, conexoes, bytes_env_ext, destinos FROM host_hora
                          WHERE ip = %s::inet AND hora >= now() - interval '7 days' ORDER BY hora""", (ip,))
        alertas = _q("""SELECT id, nome, severidade, status, host(src) AS src, host(dst) AS dst, ultimo, contagem
                        FROM alertas WHERE (src = %s::inet OR dst = %s::inet) ORDER BY ultimo DESC LIMIT 50""", (ip, ip))
        sev = {}
        for x in alertas:
            if x["status"] not in ("falso_positivo", "encerrado"):
                sev[x["severidade"]] = sev.get(x["severidade"], 0) + 1
        tipo = ("servidor" if clientes >= 10 else "estação/cliente")
        return {"ativo": _limpar([a])[0], "perfil": {**(perfil or {}), "tipo": tipo, "clientes": clientes},
                "portas_cliente": portas_cliente, "pares": pares, "atividade": _limpar(atividade),
                "alertas": _limpar(alertas), "risco_por_severidade": sev}

    @app.patch("/api/ndr/ativos/{ip}")
    def ativo_alterar(ip: str, b: AlteraAtivo, user: str = Depends(require_user)):
        ip = _ip(ip)
        sets, vals = [], []
        if b.hostname is not None:
            h = b.hostname.strip()[:120]
            if h and not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", h):
                raise HTTPException(400, "nome inválido")
            sets += ["hostname = %s", "hostname_fonte = %s"]
            vals += [h or None, "manual" if h else None]
        recalcular = False
        if b.so is not None:
            so = b.so.strip()[:80]
            if so:
                sets += ["so = %s", "so_fonte = 'manual'", "so_confianca = 'manual'"]
                vals.append(so)
            else:
                sets.append("so_fonte = NULL")
                recalcular = True
        if b.tags is not None:
            sets.append("tags = %s")
            vals.append([t.strip()[:40] for t in b.tags if t.strip()][:20])
        if b.notas is not None:
            sets.append("notas = %s")
            vals.append(b.notas.strip()[:5000] or None)
        if not sets:
            return {"ok": True}
        with _db().connection() as c, c.transaction():
            cur = c.execute(f"UPDATE ativos SET {', '.join(sets)}, atualizado = now() WHERE ip = %s::inet", vals + [ip])
            if not cur.rowcount:
                raise HTTPException(404, "ativo não encontrado")
            if recalcular:
                c.execute("""UPDATE ativos t SET (so, so_fonte, so_confianca) =
                                 (SELECT d.so, d.fonte, d.confianca FROM ndr_decidir_so(t.so_votos) d)
                             WHERE ip = %s::inet""", (ip,))
        audit(user, "ativo_alterado", f"{ip}: {', '.join(s.split(' ')[0] for s in sets)}")
        return {"ok": True}

    # ================================================================ threat hunting
    def _preparar(b: Busca):
        v = b.valor.strip()
        if not v:
            raise HTTPException(400, "informe o valor a procurar")
        if not 1 <= b.horas <= 24 * 30:
            raise HTTPException(400, "período de 1 hora a 30 dias")
        tipo = b.tipo
        if tipo == "ioc":   # descobre o tipo pelo formato
            if re.match(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$", v):
                tipo = "hash"
            else:
                try:
                    ipaddress.ip_address(v)
                    tipo = "ip"
                except ValueError:
                    tipo = "dominio"
        if tipo == "host":   # nome da máquina -> IPs do inventário
            ips = [r["ip"] for r in _q("SELECT host(ip) AS ip FROM ativos WHERE hostname ILIKE %s LIMIT 20",
                                       (f"%{v[:80]}%",))]
            if not ips:
                raise HTTPException(404, f"nenhuma máquina com nome parecido com '{v}' no inventário")
            return "ip", ips
        if tipo == "ip":
            try:
                return "ip", [str(ipaddress.ip_address(v))]
            except ValueError:
                raise HTTPException(400, "IP inválido")
        if tipo == "porta":
            if not v.isdigit() or not 0 <= int(v) <= 65535:
                raise HTTPException(400, "porta inválida")
            return "porta", [int(v)]
        if tipo == "dominio":
            return "dominio", [v.lower().rstrip(".")]
        if tipo == "hash":
            return "hash", [v.lower()]
        if tipo == "texto":
            if len(v) < 3:
                raise HTTPException(400, "texto com pelo menos 3 caracteres")
            return "texto", [v]
        raise HTTPException(400, "tipo de busca inválido")

    def _casa(tipo, valores, proto):
        def campo_igual(r, campos, alvo):
            for c in campos:
                x = r.get(c)
                if isinstance(x, list):
                    if any(str(i) in alvo for i in x):
                        return True
                elif x is not None and str(x) in alvo:
                    return True
            return False
        alvo = set(map(str, valores))
        if tipo == "ip":
            f = lambda r: campo_igual(r, CAMPOS_IP, alvo) or any(a in alvo for a in map(str, r.get("answers") or []))
        elif tipo == "porta":
            f = lambda r: str(r.get("id.resp_p")) in alvo or str(r.get("p")) in alvo
        elif tipo == "dominio":
            d = valores[0]
            f = lambda r: any(isinstance(r.get(c), str) and (r[c].lower().rstrip(".") == d or r[c].lower().endswith("." + d)
                                                             or (c in ("sub", "msg") and d in r[c].lower()))
                              for c in CAMPOS_DOMINIO) or any(isinstance(x, str) and (x == d or x.endswith("." + d))
                                                               for x in (r.get("san.dns") or []))
        elif tipo == "hash":
            f = lambda r: campo_igual(r, CAMPOS_HASH, alvo) or r.get("certificate.serial") in alvo or \
                r.get("fingerprint") in alvo
        else:
            t = valores[0].lower()
            f = lambda r: t in json.dumps(r, ensure_ascii=False).lower()
        if proto:
            return lambda r: f(r) and (r.get("proto") in (None, proto))
        return f

    def _hunt_logs(tipo, valores, horas, nomes, proto, limite, prazo_s=25.0):
        fim = time.time()
        ini = fim - horas * 3600
        pre = [str(v) for v in valores] if tipo != "texto" else [valores[0]]
        casa = _casa(tipo, valores, proto)
        prazo = time.monotonic() + prazo_s
        out, parcial = {}, False
        for nome in nomes:
            achados, n = [], 0
            for p in logs["files_between"](nome, ini, fim):
                if time.monotonic() > prazo:
                    parcial = True
                    break
                for linha, tsv in logs["iter_file"](p):
                    if not any(x in linha for x in pre) and not (tipo == "texto" and pre[0].lower() in linha.lower()):
                        continue
                    r = logs["parse_line"](linha, tsv)
                    if not r or not isinstance(r.get("ts"), (int, float)) or not ini <= r["ts"] <= fim:
                        continue
                    if casa(r):
                        n += 1
                        if len(achados) < limite:
                            achados.append(r)
                    n_ok = time.monotonic() <= prazo
                    if not n_ok:
                        parcial = True
                        break
            if n:
                achados.sort(key=lambda r: r.get("ts") or 0, reverse=True)
                out[nome] = {"total": n, "registros": achados}
        return out, parcial

    @app.post("/api/ndr/hunting/buscar")
    def hunt_buscar(b: Busca, user: str = Depends(require_user)):
        tipo, valores = _preparar(b)
        nomes = [l for l in (b.logs or LOGS_HUNT) if l in LOGS_HUNT]
        proto = b.protocolo if b.protocolo in ("tcp", "udp", "icmp") else None
        horas_brutas = min(b.horas, 72)
        resultado, parcial = _hunt_logs(tipo, valores, horas_brutas, nomes, proto, max(10, min(b.limite, 1000)))
        resumo = {}
        desde = _janela(b.horas)
        if tipo == "ip":   # resumo das conexões no banco (rápido, período longo)
            resumo["conexoes"] = _q("""
                SELECT host(src) AS src, host(dst) AS dst, dport, proto, max(servico) AS servico, sum(conexoes) AS conexoes,
                       sum(falhas) AS falhas, sum(bytes_env) AS bytes_env, sum(bytes_rec) AS bytes_rec,
                       min(hora) AS inicio, max(hora) AS fim
                FROM fluxos_hora WHERE hora >= %(d)s AND (src = ANY(%(ips)s::inet[]) OR dst = ANY(%(ips)s::inet[]))
                GROUP BY 1, 2, 3, 4 ORDER BY sum(bytes_env + bytes_rec) DESC LIMIT 200""",
                                    {"d": desde, "ips": valores}, timeout_ms=30000)
            resumo["conexoes"] = _limpar(resumo["conexoes"])
        elif tipo == "porta":
            resumo["conexoes"] = _limpar(_q("""
                SELECT host(src) AS src, host(dst) AS dst, dport, proto, max(servico) AS servico, sum(conexoes) AS conexoes,
                       sum(falhas) AS falhas, sum(bytes_env) AS bytes_env, sum(bytes_rec) AS bytes_rec,
                       min(hora) AS inicio, max(hora) AS fim
                FROM fluxos_hora WHERE hora >= %s AND dport = %s GROUP BY 1, 2, 3, 4
                ORDER BY sum(conexoes) DESC LIMIT 200""", (desde, valores[0]), timeout_ms=30000))
        elif tipo == "dominio":
            resumo["dominio"] = _limpar(_q("SELECT nome, primeiro, ultimo, consultas, nxdomain FROM dominios "
                                           "WHERE nome = %s OR nome LIKE %s ORDER BY consultas DESC LIMIT 50",
                                           (valores[0], "%." + valores[0])))
        if tipo in ("ip", "dominio", "hash"):
            resumo["indicadores"] = _limpar(_q(
                "SELECT valor, tipo, fonte, confianca, descricao, expira > now() AS valido FROM indicadores "
                + ("WHERE rede >>= %s::inet" if tipo == "ip" else "WHERE valor = %s") + " ORDER BY confianca DESC LIMIT 10",
                (valores[0],)))
        resumo["alertas"] = _limpar(_q(
            "SELECT id, nome, severidade, status, host(src) AS src, host(dst) AS dst, ultimo, contagem FROM alertas "
            "WHERE ultimo >= %s AND " + (
                "(host(src) = ANY(%s) OR host(dst) = ANY(%s))" if tipo == "ip" else
                "porta = %s" if tipo == "porta" else "(descricao ILIKE %s OR evidencias::text ILIKE %s)")
            + " ORDER BY ultimo DESC LIMIT 50",
            (desde, valores, valores) if tipo == "ip" else (desde, valores[0]) if tipo == "porta"
            else (desde, f"%{valores[0]}%", f"%{valores[0]}%")))
        audit(user, "hunting", f"{b.tipo}={b.valor[:80]} {b.horas}h")
        return {"tipo": tipo, "valores": valores, "horas_logs": horas_brutas, "parcial": parcial,
                "logs": resultado, "resumo": resumo}

    @app.get("/api/ndr/hunting/sequencia")
    def hunt_sequencia(a: str, b: str | None = None, horas: int = 24, user: str = Depends(require_user)):
        """Reconstrói, em ordem, tudo o que os logs registraram entre duas máquinas (ou de uma só)."""
        ips = [_ip(a)] + ([_ip(b)] if b else [])
        horas = max(1, min(horas, 72))
        res, parcial = _hunt_logs("ip", ips, horas, LOGS_HUNT, None, 2000)
        eventos = []
        for nome, r in res.items():
            for x in r["registros"]:
                o = x.get("id.orig_h") or x.get("src") or x.get("host")
                d = x.get("id.resp_h") or x.get("dst")
                if b and not ({o, d} >= set(ips) or (nome == "dns" and o in ips and b in map(str, x.get("answers") or []))):
                    continue
                eventos.append({"ts": x.get("ts"), "log": nome, "uid": x.get("uid"), "src": o, "dst": d,
                                "porta": x.get("id.resp_p"), "resumo": _resumo_evento(nome, x)})
        eventos.sort(key=lambda e: e["ts"] or 0)
        return {"ips": ips, "horas": horas, "parcial": parcial, "eventos": eventos[-1500:]}

    @app.get("/api/ndr/hunting/grafo")
    def hunt_grafo(ip: str, horas: int = 24, saltos: int = 1, user: str = Depends(require_user)):
        """Quem fala com quem a partir de uma máquina: nós (IPs) e arestas (serviço/porta, volume)."""
        ip = _ip(ip)
        desde = _janela(min(horas, 24 * 30))
        redes = _redes()
        arestas = _q("""
            SELECT host(src) AS src, host(dst) AS dst, dport, proto, max(servico) AS servico, sum(conexoes) AS conexoes,
                   sum(bytes_env + bytes_rec) AS bytes, sum(falhas) AS falhas
            FROM fluxos_hora WHERE hora >= %s AND (src = %s::inet OR dst = %s::inet)
            GROUP BY 1, 2, 3, 4 ORDER BY 7 DESC LIMIT 60""", (desde, ip, ip), timeout_ms=20000)
        if saltos > 1:
            vizinhos = list({x["dst"] if x["src"] == ip else x["src"] for x in arestas})[:15]
            mais = _q("""
                SELECT host(src) AS src, host(dst) AS dst, dport, proto, max(servico) AS servico, sum(conexoes) AS conexoes,
                       sum(bytes_env + bytes_rec) AS bytes, sum(falhas) AS falhas
                FROM fluxos_hora WHERE hora >= %s AND src = ANY(%s::inet[]) AND dst <> %s::inet
                  AND dst <<= ANY(%s::cidr[])
                GROUP BY 1, 2, 3, 4 ORDER BY 7 DESC LIMIT 60""", (desde, vizinhos, ip, redes), timeout_ms=20000)
            arestas += mais
        nos = {}
        for x in arestas:
            for k in (x["src"], x["dst"]):
                nos.setdefault(k, {"ip": k})
        if nos:
            internos = {r["ip"] for r in _q("SELECT host(i) AS ip FROM unnest(%s::inet[]) i WHERE i <<= ANY(%s::cidr[])",
                                            (list(nos), redes))}
            nomes = {r["ip"]: r for r in _q("SELECT host(ip) AS ip, hostname, risco FROM ativos WHERE host(ip) = ANY(%s)",
                                            (list(nos),))}
            alert = {r["ip"]: r["n"] for r in _q("""SELECT ip, count(*) AS n FROM (SELECT host(src) AS ip FROM alertas
                         WHERE ultimo >= %s UNION ALL SELECT host(dst) FROM alertas WHERE ultimo >= %s) x
                         WHERE ip = ANY(%s) GROUP BY ip""", (desde, desde, list(nos)))}
            for k, n in nos.items():
                n["interno"] = k in internos
                n["hostname"] = (nomes.get(k) or {}).get("hostname")
                n["risco"] = (nomes.get(k) or {}).get("risco") or 0
                n["alertas"] = alert.get(k, 0)
                if not n["interno"]:
                    g = geo.lookup(k)
                    n["pais"], n["org"] = g.get("country"), g.get("org")
        return {"centro": ip, "nos": list(nos.values()), "arestas": arestas}

    @app.get("/api/ndr/hunting/consultas")
    def hunt_consultas(user: str = Depends(require_user)):
        return {"consultas": _limpar(_q("SELECT id, nome, descricao, consulta, criado_por, criado FROM consultas_salvas "
                                         "ORDER BY nome"))}

    @app.post("/api/ndr/hunting/consultas")
    def hunt_salvar(b: ConsultaSalva, user: str = Depends(require_user)):
        if not b.nome.strip():
            raise HTTPException(400, "dê um nome à consulta")
        Busca(**b.consulta)   # valida o formato
        r = _q("INSERT INTO consultas_salvas (nome, descricao, consulta, criado_por) VALUES (%s,%s,%s,%s) RETURNING id",
               (b.nome.strip()[:120], (b.descricao or "").strip()[:500] or None, json.dumps(b.consulta), user), one=True)
        return {"id": r["id"]}

    @app.delete("/api/ndr/hunting/consultas/{cid}")
    def hunt_apagar(cid: int, user: str = Depends(require_user)):
        _q("DELETE FROM consultas_salvas WHERE id = %s", (cid,))
        return {"ok": True}


def _resumo_evento(log: str, r: dict) -> str:
    g = r.get
    if log == "conn":
        return f"{g('proto')} {g('service') or ''} {g('conn_state') or ''} env {g('orig_bytes') or 0} B / rec {g('resp_bytes') or 0} B".strip()
    if log == "dns":
        return f"consulta {g('query')} ({g('qtype_name')}) → {', '.join(map(str, g('answers') or [])) or g('rcode_name') or ''}"
    if log == "http":
        return f"{g('method')} {g('host') or ''}{g('uri') or ''} → {g('status_code') or ''} {g('user_agent') or ''}"[:300]
    if log == "ssl":
        return f"TLS {g('version') or ''} {g('server_name') or ''} {'estabelecido' if g('established') else ''}"
    if log == "files":
        return f"arquivo {g('mime_type') or ''} {g('filename') or ''} {g('total_bytes') or g('seen_bytes') or ''} B {g('sha256') or g('md5') or ''}"
    if log == "notice":
        return f"ALERTA {g('note')}: {g('msg')}"
    if log in ("smb_files", "smb_mapping"):
        return f"SMB {g('action') or g('share_type') or ''} {g('path') or ''} {g('name') or ''}"
    if log == "ssh":
        return f"SSH {g('client') or ''} → {g('server') or ''} sucesso={g('auth_success')} tentativas={g('auth_attempts')}"
    if log == "ntlm":
        return f"NTLM {g('domainname') or ''}\\{g('username') or ''} ({g('hostname') or ''}) sucesso={g('success')}"
    if log == "kerberos":
        return f"Kerberos {g('request_type')} {g('client') or ''} → {g('service') or ''} sucesso={g('success')}"
    if log == "dhcp":
        return f"DHCP {g('host_name') or ''} {g('mac') or ''} → {g('assigned_addr') or ''}"
    return json.dumps({k: v for k, v in r.items() if k not in ("ts", "uid")}, ensure_ascii=False)[:300]


def _relatorio_html(d: dict, usuario: str) -> str:
    e = lambda v: html.escape("" if v is None else str(v))
    i = d["incidente"]
    dt = lambda t: datetime.fromtimestamp(t).strftime("%d/%m/%Y %H:%M:%S") if t else "—"
    linhas_al = "".join(
        f"<tr><td>{e(SEV_NOME.get(a['severidade']))}</td><td>{e(a['nome'])}<div class=m>{e(a['regra'])}</div></td>"
        f"<td>{e(a['src'])} → {e(a['dst'] or '—')}{(':' + e(a['porta'])) if a['porta'] is not None else ''}</td>"
        f"<td>{dt(a['primeiro'])}<br>{dt(a['ultimo'])}</td><td>{e(a['contagem'])}</td>"
        f"<td>{', '.join(e(m.get('subtecnica_id') or m['tecnica_id']) for m in a['mitre'] or [])}</td>"
        f"<td>{e(STT_NOME.get(a['status']))}</td></tr>" for a in d["alertas"])
    tl = "".join(f"<tr><td>{dt(x['ts'])}</td><td>{e({'alerta': 'Alerta', 'recorrencia': 'Recorrência', 'nota': 'Nota', 'mudanca': 'Alteração'}[x['tipo']])}</td>"
                 f"<td>{e(x['texto'])}{('<div class=m>' + e(x.get('detalhe')) + '</div>') if x.get('detalhe') else ''}"
                 f"{('<div class=m>' + e(x.get('usuario')) + '</div>') if x.get('usuario') else ''}</td></tr>"
                 for x in d["linha_do_tempo"])
    hosts = "".join(f"<tr><td>{e(h['ip'])}</td><td>{e(h.get('hostname'))}</td><td>{e(h.get('so'))}</td><td>{e(h.get('mac'))}</td>"
                    f"<td>{e(', '.join((h.get('usuarios') or {}).keys()))}</td></tr>" for h in d["hosts"])
    def _inds(x):
        return "; ".join(e("%s (%s): %s" % (z["fonte"], z["confianca"], z["descricao"])) for z in x["indicadores"]) or "—"
    ext = "".join(f"<tr><td>{e(x['ip'])}</td><td>{e(x.get('pais'))}</td><td>{e(x.get('org'))}</td>"
                  f"<td>{_inds(x)}</td></tr>" for x in d["ips_externos"])
    dom = "".join(f"<tr><td>{e(x['nome'])}</td><td>{e(x['origem'])}</td></tr>" for x in d["dominios"])
    con = "".join(f"<tr><td>{e(c['src'])}</td><td>{e(c['dst'])}</td><td>{e(c['dport'])}/{e(c['proto'])} {e(c['servico'] or '')}</td>"
                  f"<td>{e(c['conexoes'])}</td><td>{e(c['bytes_env'])} / {e(c['bytes_rec'])}</td></tr>" for c in d["conexoes"])
    mitre = "".join(f"<li>{e(m['tatica'])} ({e(m['tatica_id'])}) › {e(m.get('subtecnica_id') or m['tecnica_id'])} "
                    f"{e(m.get('subtecnica') or m['tecnica'])} — {m['alertas']} alerta(s)</li>" for m in d["mitre"])
    secao = lambda titulo, cab, corpo: (f"<h2>{titulo}</h2><table><tr>{''.join(f'<th>{c}</th>' for c in cab)}</tr>{corpo}</table>"
                                        if corpo else f"<h2>{titulo}</h2><p class=m>Nenhum registro.</p>")
    return f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>Investigação #{i['id']} — {e(i['titulo'])}</title>
<style>body{{font:13px/1.5 system-ui,Segoe UI,sans-serif;color:#111;max-width:1050px;margin:24px auto;padding:0 20px}}
h1{{font-size:22px;margin:0}}h2{{font-size:15px;margin:22px 0 6px;border-bottom:2px solid #222;padding-bottom:3px}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}}
th{{background:#f1f1f1}}.m{{color:#666;font-size:11.5px}}.kv td:first-child{{width:170px;font-weight:600}}
.box{{border:1px solid #bbb;background:#fafafa;padding:8px 10px;white-space:pre-wrap}}@media print{{body{{margin:0}}}}</style></head><body>
<h1>Investigação #{i['id']}: {e(i['titulo'])}</h1>
<p class=m>Relatório gerado em {datetime.now():%d/%m/%Y %H:%M} por {e(usuario)} · Zeek Console / plataforma NDR</p>
<table class=kv><tr><td>Status</td><td>{e(STT_NOME.get(i['status']))}</td></tr><tr><td>Severidade</td><td>{e(SEV_NOME.get(i['severidade']))}</td></tr>
<tr><td>Responsável</td><td>{e(i['responsavel'] or '—')}</td></tr><tr><td>Aberta</td><td>{dt(i['criado'])} por {e(i['criado_por'])}</td></tr>
<tr><td>Período dos eventos</td><td>{dt(d['periodo']['inicio'])} a {dt(d['periodo']['fim'])}</td></tr>
<tr><td>Encerrada</td><td>{dt(i['encerrado_em'])}</td></tr></table>
<h2>Descrição</h2><div class=box>{e(i['descricao'] or '—')}</div>
<h2>Conclusão</h2><div class=box>{e(i['conclusao'] or '—')}</div>
<h2>MITRE ATT&amp;CK</h2>{('<ul>' + mitre + '</ul>') if mitre else '<p class=m>Nenhuma técnica associada.</p>'}
{secao('Máquinas internas envolvidas', ['IP', 'Nome', 'Sistema', 'MAC', 'Usuários vistos'], hosts)}
{secao('IPs externos', ['IP', 'País', 'Organização', 'Listas de ameaças'], ext)}
{secao('Domínios', ['Domínio', 'Origem da informação'], dom)}
{secao(f'Alertas ({len(d["alertas"])})', ['Sev.', 'Alerta', 'Origem → destino', 'Primeira / última', 'Ocorr.', 'MITRE', 'Status'], linhas_al)}
{secao('Conexões entre os IPs envolvidos', ['Origem', 'Destino', 'Porta/serviço', 'Conexões', 'Bytes env./rec.'], con)}
{secao('Linha do tempo', ['Quando', 'Tipo', 'Evento'], tl)}
</body></html>"""
