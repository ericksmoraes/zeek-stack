"""Inventário autorizado da empresa (MAC e/ou hostname). Máquina fora dele gera
NDR::Ativo_Nao_Autorizado (motor da plataforma, a cada ciclo)."""
from __future__ import annotations

import csv
import io
import re

from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel

from ndr_api import _cfg, _db, _limpar, _q

MAC_RE = re.compile(r"^[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}$", re.I)
NOME_RE = re.compile(r"^[a-z0-9*?_-][a-z0-9*?._-]{0,62}$")


class ItemInventario(BaseModel):
    mac: str | None = None
    hostname: str | None = None
    descricao: str | None = None
    responsavel: str | None = None


class LoteInventario(BaseModel):
    itens: list[ItemInventario]
    origem: str = "manual"


class AlteraItem(BaseModel):
    ativo: bool | None = None
    descricao: str | None = None
    responsavel: str | None = None


class Importar(BaseModel):
    dias: int = 30
    usar: str = "ambos"        # mac | hostname | ambos (uma linha com os dois)


def config_inventario() -> dict:
    inv = (_cfg().get("deteccao") or {}).get("inventario") or {}
    return {"criterio": inv.get("criterio", "qualquer"), "gw": int(inv.get("mac_gateway_minimo", 20)),
            "ignorar": list(inv.get("ignorar_redes") or []),
            "sem_identificacao": bool(inv.get("alertar_sem_identificacao"))}


def expr_autorizado(alias: str = "ativos") -> str:
    """Expressão SQL (parâmetros %(gw)s e %(crit)s) igual à do motor: MAC de roteador não identifica máquina."""
    return (f"ndr_autorizado(CASE WHEN {alias}.mac IN (SELECT g.mac FROM ativos g WHERE g.mac IS NOT NULL "
            f"GROUP BY g.mac HAVING count(*) >= %(gw)s) THEN NULL ELSE {alias}.mac END, {alias}.hostname, %(crit)s)")


def expr_mac(alias: str = "ativos") -> str:
    """MAC do ativo, ou NULL quando é MAC de roteador (parâmetro %(gw)s)."""
    return (f"(CASE WHEN {alias}.mac IN (SELECT g.mac FROM ativos g WHERE g.mac IS NOT NULL GROUP BY g.mac "
            f"HAVING count(*) >= %(gw)s) THEN NULL ELSE {alias}.mac END)")


def join_vistos(alias: str = "ativos") -> str:
    return (f"LEFT JOIN (SELECT chave AS dv_chave, estado AS dv_estado, dias AS dv_dias, primeiro AS dv_primeiro, "
            f"conhecido_em AS dv_conhecido_em, alertado AS dv_alertado FROM dispositivos_vistos) dv ON dv.dv_chave = "
            f"ndr_chave_dispositivo({expr_mac(alias)}, {alias}.hostname, {alias}.ip)")


def inventario_ligado() -> bool:
    try:
        return bool(_q("SELECT EXISTS (SELECT 1 FROM ativos_autorizados WHERE ativo) AS x", one=True)["x"])
    except HTTPException:
        return False


def _normalizar(mac: str | None, nome: str | None) -> tuple[str | None, str | None]:
    mac = (mac or "").strip().lower() or None
    if mac:
        if not MAC_RE.match(mac):
            raise HTTPException(400, f"MAC inválido: {mac} (ex.: aa:bb:cc:dd:ee:ff)")
        h = re.sub(r"[^0-9a-f]", "", mac)
        mac = ":".join(h[i:i + 2] for i in range(0, 12, 2))
    nome = (nome or "").strip().lower().split(".")[0] or None
    if nome and not NOME_RE.match(nome):
        raise HTTPException(400, f"hostname inválido: {nome} (letras, números, hífen; * e ? para padrões)")
    if not mac and not nome:
        raise HTTPException(400, "informe o MAC, o hostname ou os dois")
    return mac, nome


SIM = {"sim", "s", "x", "1", "yes", "y", "empresa"}


def _mac_aleatorio(mac: str | None) -> bool:
    """MAC administrado localmente (bit 2 do 1º octeto): celulares e notebooks com MAC aleatório."""
    try:
        return bool(mac) and bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False


PESSOAIS = ("android", "iphone", "ipad", "galaxy", "samsung", "redmi", "xiaomi", "poco", "motorola", "moto",
            "huawei", "realme", "oppo", "desktop", "laptop", "macbook", "mbp", "imac", "chromecast", "tv")


def prefixo(nome: str | None) -> str | None:
    m = re.match(r"^([a-z]{2,})[-_]?", (nome or "").lower().split(".")[0])
    return m.group(1) if m else None


def sugerir(a: dict, dominios: list[str], padroes: dict | None = None) -> tuple[str, str]:
    """(sim | verificar, motivo). Só sugere: quem decide é a equipe."""
    nome = (a.get("hostname") or "").lower()
    pre = prefixo(nome)
    usuarios = list((a.get("usuarios") or {}).keys())
    if a.get("hostname_fonte") in ("kerberos", "ntlm"):
        return "sim", f"nome visto por autenticação no domínio ({a['hostname_fonte']})"
    if usuarios and any("\\" in u or "@" in u or "/" in u for u in usuarios):
        return "sim", "usuário do domínio usado na máquina: " + ", ".join(usuarios[:2])
    if nome and any(nome.endswith("." + d.lower().lstrip(".")) for d in dominios if d):
        return "sim", "nome no domínio interno"
    if (a.get("clientes") or 0) >= 10:
        return "sim", f"servidor usado por {a['clientes']} máquinas"
    if pre in PESSOAIS:
        return "verificar", f"nome padrão de fábrica ou de aparelho pessoal ({pre}-…)"
    if pre and padroes and padroes.get(pre, 0) >= 10 and not _mac_aleatorio(a.get("mac")):
        return "sim", f"segue o padrão de nomes da rede ({pre}-*, {padroes[pre]} máquinas)"
    if _mac_aleatorio(a.get("mac")):
        return "verificar", "MAC aleatório: costuma ser celular ou aparelho pessoal"
    if not nome and not usuarios:
        return "verificar", "sem nome nem usuário identificados"
    return "verificar", f"nome visto só por {a.get('hostname_fonte') or '—'}"


def registrar(app, require_user, audit):
    def _inserir(c, mac, nome, desc, resp, user) -> bool:
        r = c.execute("""INSERT INTO ativos_autorizados (mac, hostname, descricao, responsavel, criado_por)
                         VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id""",
                      (mac, nome, (desc or "").strip()[:200] or None, (resp or "").strip()[:120] or None, user)).fetchone()
        return r is not None

    @app.get("/api/ndr/inventario")
    def inventario(user: str = Depends(require_user)):
        ci = config_inventario()
        p = {"gw": ci["gw"], "crit": ci["criterio"]}
        itens = _q(f"""SELECT z.id, z.mac::text AS mac, z.hostname, z.descricao, z.responsavel, z.ativo, z.criado, z.criado_por,
                              (SELECT string_agg(host(a.ip), ', ' ORDER BY a.ultimo DESC) FROM
                                 (SELECT ip, ultimo FROM ativos a WHERE a.ultimo > now() - interval '30 days' AND
                                    ((z.mac IS NOT NULL AND a.mac = z.mac) OR (z.hostname IS NOT NULL AND ndr_host_curto(a.hostname)
                                      LIKE replace(replace(replace(z.hostname, '_', '\\_'), '*', '%%'), '?', '_')))
                                  ORDER BY ultimo DESC LIMIT 5) a) AS visto_em,
                              (SELECT max(a.ultimo) FROM ativos a WHERE (z.mac IS NOT NULL AND a.mac = z.mac)
                                 OR (z.hostname IS NOT NULL AND ndr_host_curto(a.hostname)
                                     LIKE replace(replace(replace(z.hostname, '_', '\\_'), '*', '%%'), '?', '_'))) AS ultimo_visto
                       FROM ativos_autorizados z ORDER BY z.ativo DESC, coalesce(z.hostname, z.mac::text)""", p, timeout_ms=20000)
        ligado = any(x["ativo"] for x in itens)
        fora = None
        if ligado:
            fora = _q(f"""SELECT count(*) AS n FROM ativos WHERE ultimo > now() - interval '7 days'
                            AND (mac IS NOT NULL OR ndr_host_curto(hostname) IS NOT NULL)
                            AND NOT {expr_autorizado()}""", p, one=True, timeout_ms=20000)["n"]
        vistos = _q("""SELECT count(*) FILTER (WHERE estado = 'novo' AND ultimo > now() - interval '7 days') AS novos,
                              count(*) FILTER (WHERE estado = 'conhecido') AS conhecidos
                       FROM dispositivos_vistos d
                       WHERE NOT ndr_autorizado(d.mac, d.hostname, %(crit)s)""", p, one=True) if ligado else None
        inv = (_cfg().get("deteccao") or {}).get("inventario") or {}
        return {"itens": _limpar(itens), "ligado": ligado, "criterio": ci["criterio"], "fora_7d": fora,
                "ignorar_redes": ci["ignorar"], "vistos": vistos, "dias_para_conhecido": int(inv.get("dias_para_conhecido", 3))}

    @app.get("/api/ndr/inventario/fora")
    def fora_do_inventario(estado: str = "conhecido", user: str = Depends(require_user)):
        """Dispositivos fora do inventário (novos ou conhecidos), no formato da prévia, para autorizar."""
        ci = config_inventario()
        lst = _q("""SELECT chave, mac::text AS mac, ndr_host_curto(hostname) AS hostname, host(ultimo_ip) AS ip, estado,
                           dias, primeiro, ultimo
                    FROM dispositivos_vistos d
                    WHERE (%(e)s = 'todos' OR estado = %(e)s) AND NOT ndr_autorizado(d.mac, d.hostname, %(crit)s)
                    ORDER BY dias DESC, ultimo DESC LIMIT 5000""", {"e": estado, "crit": ci["criterio"]})
        exist = _existentes()
        itens = []
        for x in lst:
            nome = x["hostname"] if x["hostname"] and NOME_RE.match(x["hostname"]) else None
            if not x["mac"] and not nome:
                continue
            itens.append({"mac": x["mac"], "hostname": nome, "ip": x["ip"],
                          "descricao": f"{'conhecido' if x['estado'] == 'conhecido' else 'novo'}: visto em {x['dias']} dia(s)",
                          "responsavel": None, "situacao": _situacao(exist, x["mac"], nome)})
        return {"previa": True, "itens": itens}

    @app.post("/api/ndr/inventario")
    def adicionar(b: ItemInventario, user: str = Depends(require_user)):
        mac, nome = _normalizar(b.mac, b.hostname)
        with _db().connection() as c:
            if not _inserir(c, mac, nome, b.descricao, b.responsavel, user):
                # já existe: se estava desativada, reativa
                r = c.execute("""UPDATE ativos_autorizados SET ativo = true,
                                        descricao = coalesce(%s, descricao), responsavel = coalesce(%s, responsavel)
                                 WHERE coalesce(mac::text, '') = coalesce(%s::macaddr::text, '')
                                   AND coalesce(hostname, '') = coalesce(%s, '') AND NOT ativo RETURNING id""",
                              ((b.descricao or "").strip() or None, (b.responsavel or "").strip() or None,
                               mac, nome)).fetchone()
                if not r:
                    raise HTTPException(409, "essa máquina já está no inventário")
        audit(user, "inventario_incluido", f"mac={mac} hostname={nome}")
        return {"ok": True}

    @app.patch("/api/ndr/inventario/{iid}")
    def alterar(iid: int, b: AlteraItem, user: str = Depends(require_user)):
        sets, args = [], []
        if b.ativo is not None:
            sets.append("ativo = %s"); args.append(b.ativo)
        for k in ("descricao", "responsavel"):
            v = getattr(b, k)
            if v is not None:
                sets.append(f"{k} = %s"); args.append(v.strip()[:200] or None)
        if not sets:
            return {"ok": True}
        r = _q(f"UPDATE ativos_autorizados SET {', '.join(sets)} WHERE id = %s RETURNING mac::text AS mac, hostname",
               args + [iid], one=True)
        if not r:
            raise HTTPException(404, "linha não encontrada")
        audit(user, "inventario_alterado", f"#{iid} {r['hostname'] or ''} {r['mac'] or ''} ativo={b.ativo}")
        return {"ok": True}

    @app.delete("/api/ndr/inventario/{iid}")
    def remover(iid: int, user: str = Depends(require_user)):
        r = _q("DELETE FROM ativos_autorizados WHERE id = %s RETURNING mac::text AS mac, hostname", (iid,), one=True)
        if not r:
            raise HTTPException(404, "linha não encontrada")
        audit(user, "inventario_removido", f"#{iid} {r['hostname'] or ''} {r['mac'] or ''}")
        return {"ok": True}

    # Importações em duas etapas: a primeira só mostra o que entraria (prévia); nada é gravado
    # até a pessoa conferir, desmarcar o que não quer e confirmar (POST /api/ndr/inventario/lote).
    def _existentes() -> set:
        return {((r["mac"] or ""), (r["hostname"] or "")): r["ativo"] for r in
                _q("SELECT mac::text AS mac, hostname, ativo FROM ativos_autorizados")}

    def _situacao(exist, mac, nome) -> str:
        k = (mac or "", nome or "")
        if k not in exist:
            return "novo"
        return "ja_existe" if exist[k] else "desativada"

    @app.post("/api/ndr/inventario/importar-atuais")
    def importar_atuais(b: Importar, user: str = Depends(require_user)):
        """Prévia: máquinas vistas nos últimos N dias que entrariam no inventário."""
        if b.usar not in ("mac", "hostname", "ambos"):
            raise HTTPException(400, "usar: mac, hostname ou ambos")
        ci = config_inventario()
        linhas = _q("""SELECT CASE WHEN mac IN (SELECT g.mac FROM ativos g WHERE g.mac IS NOT NULL GROUP BY g.mac
                                                HAVING count(*) >= %(gw)s) THEN NULL ELSE mac::text END AS mac,
                              ndr_host_curto(hostname) AS hostname, host(ip) AS ip, so
                       FROM ativos WHERE ultimo > now() - make_interval(days => %(d)s)
                         AND NOT (ip <<= ANY(%(ign)s::inet[])) ORDER BY ip""",
                    {"gw": ci["gw"], "d": max(1, min(b.dias, 365)), "ign": ci["ignorar"]}, timeout_ms=30000)
        exist, itens, vistos = _existentes(), [], set()
        for x in linhas:
            mac = x["mac"] if b.usar in ("mac", "ambos") else None
            nome = x["hostname"] if b.usar in ("hostname", "ambos") else None
            if nome and not NOME_RE.match(nome):
                nome = None
            if (not mac and not nome) or (mac, nome) in vistos:
                continue
            vistos.add((mac, nome))
            itens.append({"mac": mac, "hostname": nome, "descricao": f"visto em {x['ip']}", "responsavel": None,
                          "ip": x["ip"], "situacao": _situacao(exist, mac, nome)})
        return {"previa": True, "itens": itens, "vistos": len(linhas)}

    @app.post("/api/ndr/inventario/csv")
    async def importar_csv(request: Request, user: str = Depends(require_user)):
        """Prévia de um CSV (hostname, mac, descricao, responsavel; coluna empresa opcional)."""
        texto = (await request.body()).decode("utf-8-sig", "replace")
        if len(texto) > 2_000_000:
            raise HTTPException(413, "arquivo grande demais (máx. 2 MB)")
        sep = ";" if texto.count(";") > texto.count(",") else ","
        leitor = csv.DictReader(io.StringIO(texto), delimiter=sep)
        if not leitor.fieldnames or not {"hostname", "mac"} & {f.strip().lower() for f in leitor.fieldnames}:
            raise HTTPException(400, "a primeira linha precisa ter as colunas hostname e/ou mac")
        exist, itens, vistos = _existentes(), [], set()
        for i, row in enumerate(leitor, start=2):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            if not row.get("mac") and not row.get("hostname"):
                continue
            item = {"linha": i, "ip": row.get("ip"), "descricao": row.get("descricao") or None,
                    "responsavel": row.get("responsavel") or None, "mac": row.get("mac") or None,
                    "hostname": row.get("hostname") or None}
            if "empresa" in row and row["empresa"].lower() not in SIM:
                item["situacao"] = "nao_empresa"
            else:
                try:
                    item["mac"], item["hostname"] = _normalizar(row.get("mac"), row.get("hostname"))
                    k = (item["mac"], item["hostname"])
                    item["situacao"] = "repetida" if k in vistos else _situacao(exist, *k)
                    vistos.add(k)
                except HTTPException as e:
                    item["situacao"], item["erro"] = "erro", e.detail
            itens.append(item)
        return {"previa": True, "itens": itens}

    @app.post("/api/ndr/inventario/lote")
    def confirmar(b: LoteInventario, user: str = Depends(require_user)):
        """Grava as linhas conferidas na prévia (inclui as novas, reativa as desativadas)."""
        if not 1 <= len(b.itens) <= 20000:
            raise HTTPException(400, "nada selecionado")
        novos, reativados, erros = 0, 0, []
        with _db().connection() as c, c.transaction():
            for it in b.itens:
                try:
                    mac, nome = _normalizar(it.mac, it.hostname)
                except HTTPException as e:
                    erros.append(f"{it.hostname or ''} {it.mac or ''}: {e.detail}")
                    continue
                if _inserir(c, mac, nome, it.descricao, it.responsavel, user):
                    novos += 1
                elif c.execute("""UPDATE ativos_autorizados SET ativo = true WHERE NOT ativo
                                    AND coalesce(mac::text, '') = coalesce(%s, '') AND coalesce(hostname, '') = coalesce(%s, '')
                                  RETURNING id""", (mac, nome)).fetchone():
                    reativados += 1
        audit(user, "inventario_importado", f"{novos} incluída(s), {reativados} reativada(s) ({b.origem[:40]})")
        return {"ok": True, "incluidos": novos, "reativados": reativados, "erros": erros[:50]}

    @app.get("/api/ndr/inventario/relatorio")
    def relatorio(dias: int = 90, user: str = Depends(require_user)):
        """Todas as máquinas vistas, com sugestão de quem é da empresa, para revisar numa planilha
        (coluna empresa = sim/não) e importar de volta pelo Importar CSV."""
        ci = config_inventario()
        cfg = _cfg()
        dominios = list((cfg.get("intel") or {}).get("dominios_internos") or [])
        p = {"gw": ci["gw"], "crit": ci["criterio"], "d": max(1, min(dias, 365))}
        linhas = _q(f"""
            SELECT host(a.ip) AS ip, a.hostname, a.hostname_fonte, a.mac::text AS mac, a.mac_fonte, a.so, a.so_confianca,
                   a.usuarios, a.primeiro, a.ultimo, a.risco, a.bytes_env + a.bytes_rec AS bytes,
                   (SELECT string_agg(k, ' ' ORDER BY k) FROM jsonb_object_keys(a.servicos) k) AS servicos,
                   (SELECT count(DISTINCT src) FROM pares_internos pi WHERE pi.dst = a.ip) AS clientes,
                   (a.mac IN (SELECT g.mac FROM ativos g WHERE g.mac IS NOT NULL GROUP BY g.mac HAVING count(*) >= %(gw)s))
                       AS mac_gateway,
                   {expr_autorizado("a")} AS no_inventario,
                   (SELECT count(*) FROM alertas al WHERE (al.src = a.ip OR al.dst = a.ip)
                       AND al.status IN ('novo','em_investigacao','confirmado')) AS alertas_abertos,
                   (SELECT string_agg(DISTINCT coalesce(rg.nome, al.regra), ' | ') FROM
                       (SELECT regra FROM alertas al WHERE (al.src = a.ip OR al.dst = a.ip)
                          AND al.status IN ('novo','em_investigacao','confirmado') ORDER BY ultimo DESC LIMIT 20) al
                       LEFT JOIN regras rg USING (regra)) AS alertas
            FROM ativos a WHERE a.ultimo > now() - make_interval(days => %(d)s)
            ORDER BY a.ip""", p, timeout_ms=60000)
        out = io.StringIO()
        w = csv.writer(out, delimiter=";")
        w.writerow(["empresa", "motivo da sugestao", "ip", "hostname", "mac", "descricao", "responsavel",
                    "fonte do nome", "fonte do mac", "mac aleatorio", "sistema", "usuarios", "servicos oferecidos",
                    "clientes", "primeira vez", "ultima vez", "volume MB", "risco", "alertas abertos", "alertas",
                    "ja no inventario"])
        fmt = lambda t: t.astimezone().strftime("%d/%m/%Y %H:%M") if t else ""
        cont = {"sim": 0, "verificar": 0}
        from collections import Counter
        padroes = Counter(x for x in (prefixo(a["hostname"]) for a in linhas) if x)
        for a in linhas:
            sug, motivo = sugerir(a, dominios, padroes)
            cont[sug] += 1
            mac = "" if a["mac_gateway"] else (a["mac"] or "")
            us = sorted((a["usuarios"] or {}).items(), key=lambda x: -float(x[1] or 0))
            w.writerow([sug, motivo, a["ip"], (a["hostname"] or ""), mac, "", "",
                        a["hostname_fonte"] or "", ("roteador (ignorado)" if a["mac_gateway"] else a["mac_fonte"] or ""),
                        "sim" if _mac_aleatorio(a["mac"]) else "", a["so"] or "", ", ".join(u for u, _ in us[:3]),
                        a["servicos"] or "", a["clientes"] or 0, fmt(a["primeiro"]), fmt(a["ultimo"]),
                        round((a["bytes"] or 0) / 1e6, 1), round(a["risco"] or 0), a["alertas_abertos"],
                        a["alertas"] or "", "sim" if a["no_inventario"] else "não"])
        audit(user, "inventario_relatorio", f"{len(linhas)} máquina(s): {cont['sim']} sugeridas como da empresa")
        return Response(out.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="ativos-para-revisar.csv"'})

    @app.get("/api/ndr/inventario/csv")
    def exportar_csv(user: str = Depends(require_user)):
        itens = _q("SELECT hostname, mac::text AS mac, descricao, responsavel, ativo FROM ativos_autorizados "
                   "ORDER BY coalesce(hostname, mac::text)")
        out = io.StringIO()
        w = csv.writer(out, delimiter=";")
        w.writerow(["hostname", "mac", "descricao", "responsavel", "ativo"])
        for x in itens:
            w.writerow([x["hostname"] or "", x["mac"] or "", x["descricao"] or "", x["responsavel"] or "",
                        "sim" if x["ativo"] else "não"])
        return Response(out.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="inventario-autorizado.csv"'})
