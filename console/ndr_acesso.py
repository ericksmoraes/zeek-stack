"""Fase 8: usuários e perfis, chaves de API, API externa (/api/v1), resposta a incidentes e
saúde da plataforma.

Registrado pelo app.py com `registrar(app, require_user, audit, acesso, make_session, horas, usuario_env)`.
"""
from __future__ import annotations

import collections
import os
import re
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel

import ndr_api
from ndr_api import CFG_ERRO, NDR_DSN, SEVERIDADES, STATUS, _cfg, _db, _janela, _limpar, _q

LOGIN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,39}$")
PERFIS = ("admin", "analista", "leitura")


class NovoUsuario(BaseModel):
    login: str
    perfil: str
    nome: str | None = None
    email: str | None = None


class AlteraUsuario(BaseModel):
    perfil: str | None = None
    nome: str | None = None
    email: str | None = None
    ativo: bool | None = None
    redefinir_senha: bool = False


class TrocaSenha(BaseModel):
    atual: str
    nova: str


class NovaChave(BaseModel):
    nome: str
    perfil: str = "leitura"
    dias: int | None = 365


class PedidoAcao(BaseModel):
    tipo: str
    alvo: str
    alerta_id: int | None = None
    incidente_id: int | None = None
    justificativa: str
    onde: list[str] | None = None


class Decisao(BaseModel):
    confirmacao: str | None = None      # o administrador digita o alvo para confirmar
    motivo: str | None = None


class Excecao(BaseModel):
    tipo: str                      # ip | hostname
    valor: str
    regra: str | None = None
    direcao: str = "qualquer"
    motivo: str = ""
    dias: int | None = None
    encerrar_abertos: bool = False


class LoteExcecoes(BaseModel):
    itens: list[dict]
    motivo: str
    dias: int | None = None
    encerrar_abertos: bool = True


class AlteraExcecao(BaseModel):
    ativo: bool | None = None
    motivo: str | None = None


NOME_RE = re.compile(r"^[a-z0-9*?._-]{1,253}$")
REGRA_RE = re.compile(r"^[A-Za-z0-9*?_:.-]{1,120}$")


def _glob_sql(g: str) -> str:
    return g.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%").replace("?", "_")


def _validar_excecao(b) -> dict:
    import ipaddress
    tipo, valor = b.tipo, b.valor.strip().lower()
    if b.direcao not in ("qualquer", "origem", "destino"):
        raise HTTPException(400, "direção inválida")
    if tipo == "ip":
        try:
            valor = str(ipaddress.ip_network(valor, strict=False))
        except ValueError:
            raise HTTPException(400, "informe um IP ou uma rede (ex.: 10.0.0.5 ou 10.0.5.0/24)")
        if valor.endswith("/32") or valor.endswith("/128"):
            valor = valor.rsplit("/", 1)[0]
        n = ipaddress.ip_network(valor, strict=False)
        if n.prefixlen < 8:
            raise HTTPException(400, "rede grande demais: isso silenciaria quase tudo")
    elif tipo == "hostname":
        if not NOME_RE.match(valor) or valor.strip("*?.") == "":
            raise HTTPException(400, "hostname: letras, números, ponto, hífen; use * para parte do nome (ex.: srv-backup*)")
    else:
        raise HTTPException(400, "tipo: ip ou hostname")
    regra = (b.regra or "").strip() or None
    if regra and not REGRA_RE.match(regra):
        raise HTTPException(400, "regra inválida (ex.: Alertas::Varredura_Horizontal ou Alertas::Varredura*)")
    return {"tipo": tipo, "valor": valor, "regra": regra, "direcao": b.direcao}


def _protegidas() -> list[str]:
    from ndr.catalogo import padroes_protegidos
    return padroes_protegidos(_cfg().get("alertas", {}).get("protegidas_extra") or ())


def _cond_excecao(e: dict) -> tuple[str, dict]:
    """Condição SQL (sobre alertas a) equivalente à exceção, para prévia e encerramento."""
    from ndr.catalogo import generica
    lados = {"origem": ["a.src"], "destino": ["a.dst"]}.get(e["direcao"], ["a.src", "a.dst"])
    p = {}
    if e["tipo"] == "ip":
        p["rede"] = e["valor"]
        cond = "(" + " OR ".join(f"{l} <<= %(rede)s::inet" for l in lados) + ")"
    else:
        p["nome"] = _glob_sql(e["valor"])
        c = [f"host({l}) IN (SELECT host(ip) FROM ativos WHERE lower(hostname) LIKE %(nome)s)" for l in lados]
        if e["direcao"] != "origem":
            campos = " OR ".join(f"lower(rtrim(ev->>'{k}', '.')) LIKE %(nome)s"
                                 for k in ("query", "host", "server_name", "sni", "dominio", "hostname", "sub"))
            c.append("EXISTS (SELECT 1 FROM jsonb_array_elements(a.evidencias) ev "
                     f"WHERE jsonb_typeof(ev) = 'object' AND ({campos}))")
        cond = "(" + " OR ".join(c) + ")"
    if e["regra"]:
        p["regra"] = _glob_sql(e["regra"].lower())
        cond += " AND lower(a.regra) LIKE %(regra)s"
    if generica(e["regra"]):
        p["prot"] = [_glob_sql(x.lower()) for x in _protegidas()]
        cond += " AND NOT (lower(a.regra) LIKE ANY (%(prot)s))"
    return cond, p


class AlteraAlertaV1(BaseModel):
    status: str | None = None
    responsavel: str | None = None
    nota: str | None = None


def _u():
    from ndr import usuarios
    return usuarios


def registrar(app, require_user, audit, acesso, make_session, horas_sessao, usuario_env):
    cache: dict[str, tuple[float, dict | None]] = {}
    trava = threading.Lock()

    # ================================================================ contas no banco
    def buscar(login: str):
        agora = time.time()
        with trava:
            c = cache.get(login)
            if c and agora - c[0] < 5:
                return c[1]
        if not NDR_DSN:
            return None
        try:
            u = _q("SELECT login, nome, perfil, ativo, trocar_senha, sessao_versao FROM usuarios WHERE login = %s",
                   (login,), one=True, timeout_ms=3000)
        except HTTPException:
            u = None
        with trava:
            cache[login] = (agora, u)
        return u

    def esquecer(login: str):
        with trava:
            cache.pop(login, None)

    def entrar(login: str, senha: str):
        if not NDR_DSN:
            return None
        u = _q("SELECT login, perfil, senha_hash, ativo, trocar_senha, sessao_versao FROM usuarios WHERE login = %s",
               (login.strip().lower(),), one=True, timeout_ms=5000)
        if not u:
            _u().conferir_senha(senha, "pbkdf2_sha256:310000:x:00")      # tempo parecido
            return None
        if not u["ativo"] or not _u().conferir_senha(senha, u["senha_hash"]):
            return None
        _q("UPDATE usuarios SET ultimo_login = now() WHERE login = %s", (u["login"],))
        esquecer(u["login"])
        return {"login": u["login"], "perfil": u["perfil"], "trocar_senha": u["trocar_senha"],
                "sessao_versao": u["sessao_versao"]}

    acesso["buscar"] = buscar
    acesso["login"] = entrar

    def _cookie(resp: Response, request: Request, login: str, versao: int):
        resp.set_cookie("zc_session", make_session(login, versao), httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", max_age=horas_sessao * 3600)

    @app.post("/api/minha-senha")
    def minha_senha(b: TrocaSenha, request: Request, response: Response, user: str = Depends(require_user)):
        if request.state.conta.get("emergencia"):
            raise HTTPException(400, "o administrador de emergência troca a senha no servidor "
                                     "(install-console.sh / CONSOLE_PASSWORD_HASH)")
        u = _q("SELECT senha_hash FROM usuarios WHERE login = %s", (user,), one=True)
        if not u or not _u().conferir_senha(b.atual, u["senha_hash"]):
            raise HTTPException(400, "senha atual incorreta")
        if b.nova == b.atual:
            raise HTTPException(400, "a senha nova precisa ser diferente da atual")
        if motivo := _u().senha_fraca(b.nova):
            raise HTTPException(400, motivo)
        r = _q("UPDATE usuarios SET senha_hash = %s, trocar_senha = false, sessao_versao = sessao_versao + 1 "
               "WHERE login = %s RETURNING sessao_versao", (_u().hash_senha(b.nova), user), one=True)
        esquecer(user)
        _cookie(response, request, user, r["sessao_versao"])
        audit(user, "senha_trocada", "")
        return {"ok": True}

    # ================================================================ administração de usuários
    @app.get("/api/ndr/admin/usuarios")
    def usuarios(user: str = Depends(require_user)):
        lst = _q("SELECT login, nome, email, perfil, ativo, trocar_senha, criado, criado_por, ultimo_login "
                 "FROM usuarios ORDER BY login")
        return {"usuarios": _limpar(lst), "emergencia": usuario_env}

    @app.post("/api/ndr/admin/usuarios")
    def criar_usuario(b: NovoUsuario, user: str = Depends(require_user)):
        login = b.login.strip().lower()
        if not LOGIN_RE.match(login):
            raise HTTPException(400, "login: 2 a 40 caracteres, letras minúsculas, números, ponto, hífen")
        if login == usuario_env.lower():
            raise HTTPException(400, "esse login é o do administrador de emergência")
        if b.perfil not in PERFIS:
            raise HTTPException(400, "perfil inválido")
        temp = _u().senha_temporaria()
        try:
            _q("INSERT INTO usuarios (login, nome, email, perfil, senha_hash, trocar_senha, criado_por) "
               "VALUES (%s, %s, %s, %s, %s, true, %s)",
               (login, (b.nome or "").strip()[:80] or None, (b.email or "").strip()[:120] or None, b.perfil,
                _u().hash_senha(temp), user))
        except HTTPException:
            raise
        except Exception as e:
            if "duplicate" in str(e) or "unique" in str(e).lower():
                raise HTTPException(409, "já existe um usuário com esse login")
            raise
        audit(user, "usuario_criado", f"{login} ({b.perfil})")
        return {"ok": True, "login": login, "senha_temporaria": temp}

    @app.patch("/api/ndr/admin/usuarios/{login}")
    def alterar_usuario(login: str, b: AlteraUsuario, user: str = Depends(require_user)):
        u = _q("SELECT login, perfil, ativo FROM usuarios WHERE login = %s", (login,), one=True)
        if not u:
            raise HTTPException(404, "usuário não encontrado")
        sets, args, mud, derrubar = [], [], [], False
        if b.perfil is not None and b.perfil != u["perfil"]:
            if b.perfil not in PERFIS:
                raise HTTPException(400, "perfil inválido")
            sets.append("perfil = %s"); args.append(b.perfil); mud.append(f"perfil {u['perfil']}→{b.perfil}")
            derrubar = True
        if b.ativo is not None and b.ativo != u["ativo"]:
            if login == user and not b.ativo:
                raise HTTPException(400, "você não pode desativar a própria conta")
            sets.append("ativo = %s"); args.append(b.ativo); mud.append("ativado" if b.ativo else "desativado")
            derrubar = True
        for campo in ("nome", "email"):
            v = getattr(b, campo)
            if v is not None:
                sets.append(f"{campo} = %s"); args.append(v.strip()[:120] or None)
        temp = None
        if b.redefinir_senha:
            temp = _u().senha_temporaria()
            sets += ["senha_hash = %s", "trocar_senha = true"]; args.append(_u().hash_senha(temp))
            mud.append("senha redefinida"); derrubar = True
        if derrubar:
            sets.append("sessao_versao = sessao_versao + 1")
        if sets:
            _q(f"UPDATE usuarios SET {', '.join(sets)} WHERE login = %s", args + [login])
            esquecer(login)
        if mud:
            audit(user, "usuario_alterado", f"{login}: {', '.join(mud)}")
        return {"ok": True, "senha_temporaria": temp}

    # ================================================================ chaves de API
    @app.get("/api/ndr/admin/chaves")
    def chaves(user: str = Depends(require_user)):
        return {"chaves": _limpar(_q("SELECT id, nome, prefixo, perfil, ativo, criado, criado_por, ultimo_uso, expira "
                                     "FROM chaves_api ORDER BY ativo DESC, criado DESC"))}

    @app.post("/api/ndr/admin/chaves")
    def criar_chave(b: NovaChave, user: str = Depends(require_user)):
        if b.perfil not in ("leitura", "analista"):
            raise HTTPException(400, "perfil da chave: leitura ou analista")
        nome = b.nome.strip()[:80]
        if not nome:
            raise HTTPException(400, "dê um nome à chave (quem/qual sistema vai usar)")
        chave, prefixo, h = _u().nova_chave()
        expira = datetime.now(timezone.utc) + timedelta(days=b.dias) if b.dias else None
        r = _q("INSERT INTO chaves_api (nome, prefixo, hash, perfil, criado_por, expira) VALUES (%s,%s,%s,%s,%s,%s) "
               "RETURNING id", (nome, prefixo, h, b.perfil, user, expira), one=True)
        audit(user, "chave_api_criada", f"#{r['id']} {nome} ({b.perfil})")
        return {"ok": True, "id": r["id"], "chave": chave}

    @app.delete("/api/ndr/admin/chaves/{cid}")
    def revogar_chave(cid: int, user: str = Depends(require_user)):
        r = _q("UPDATE chaves_api SET ativo = false WHERE id = %s RETURNING nome", (cid,), one=True)
        if not r:
            raise HTTPException(404, "chave não encontrada")
        audit(user, "chave_api_revogada", f"#{cid} {r['nome']}")
        return {"ok": True}

    # ================================================================ resposta a incidentes
    def _resposta():
        from ndr.resposta import Resposta
        return Resposta(_cfg())

    def _erro(e):
        from ndr.resposta import ErroResposta
        if isinstance(e, ErroResposta):
            raise HTTPException(400, str(e))
        raise e

    @app.get("/api/ndr/resposta/recomendacoes")
    def recomendacoes(alerta: int, user: str = Depends(require_user)):
        a = _q("SELECT id, regra, severidade, host(src) AS src, host(dst) AS dst FROM alertas WHERE id = %s",
               (alerta,), one=True)
        if not a:
            raise HTTPException(404, "alerta não encontrado")
        r = _resposta()
        acoes = _q("SELECT id, tipo, alvo, modo, status, solicitado_por, solicitado_em, decidido_por "
                   "FROM acoes_resposta WHERE alerta_id = %s ORDER BY id DESC", (alerta,))
        return {"modo": r.modo, "recomendacoes": r.recomendar(a), "acoes": _limpar(acoes)}

    @app.post("/api/ndr/resposta/acoes")
    def solicitar(b: PedidoAcao, user: str = Depends(require_user)):
        just = (b.justificativa or "").strip()
        if len(just) < 5:
            raise HTTPException(400, "escreva uma justificativa")
        r = _resposta()
        if r.modo == "recomendacao":
            raise HTTPException(400, "a plataforma está em modo só recomendação ([resposta] modo)")
        try:
            plano = r.planejar(b.tipo, b.alvo.strip(), b.onde)
        except Exception as e:
            _erro(e)
        status = "pendente" if r.modo == "execucao" else "simulada"
        if status == "pendente" and b.tipo != "webhook" and not plano.get("execucoes"):
            raise HTTPException(400, "; ".join(plano.get("avisos") or ["nenhum agente Wazuh para executar"]))
        import json
        row = _q("""INSERT INTO acoes_resposta (tipo, alvo, parametros, alerta_id, incidente_id, justificativa, modo,
                                                status, plano, solicitado_por)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                 (b.tipo, plano["alvo"], json.dumps({"onde": b.onde}), b.alerta_id, b.incidente_id, just[:2000],
                  r.modo, status, json.dumps(plano, default=str), user), one=True)
        _trilha(b.alerta_id, b.incidente_id, user, f"resposta #{row['id']}",
                f"{b.tipo} {plano['alvo']} ({'simulação' if status == 'simulada' else 'aguardando aprovação'})")
        audit(user, "resposta_solicitada", f"#{row['id']} {b.tipo} {plano['alvo']} modo={r.modo}")
        return {"ok": True, "id": row["id"], "status": status, "plano": plano}

    def _trilha(alerta_id, incidente_id, user, campo, texto):
        if alerta_id:
            _q("INSERT INTO alertas_historico (alerta_id, usuario, campo, para) VALUES (%s,%s,%s,%s)",
               (alerta_id, user, campo, texto))
        if incidente_id:
            _q("INSERT INTO incidente_historico (incidente_id, usuario, campo, para) VALUES (%s,%s,%s,%s)",
               (incidente_id, user, campo, texto))

    @app.get("/api/ndr/resposta/acoes")
    def acoes(status: str | None = None, dias: int = 30, user: str = Depends(require_user)):
        cond, p = ["r.solicitado_em > now() - make_interval(days => %(d)s)"], {"d": max(1, min(dias, 365))}
        if status:
            cond.append("r.status = ANY(%(s)s)")
            p["s"] = status.split(",")
        lst = _q(f"""SELECT r.*, a.nome AS alerta_nome, i.titulo AS incidente_titulo FROM acoes_resposta r
                     LEFT JOIN alertas a ON a.id = r.alerta_id LEFT JOIN incidentes i ON i.id = r.incidente_id
                     WHERE {' AND '.join(cond)} ORDER BY (r.status = 'pendente') DESC, r.id DESC LIMIT 300""", p)
        return {"modo": _resposta().modo, "acoes": _limpar(lst)}

    def _pendente(aid):
        a = _q("SELECT * FROM acoes_resposta WHERE id = %s", (aid,), one=True)
        if not a:
            raise HTTPException(404, "ação não encontrada")
        if a["status"] != "pendente":
            raise HTTPException(409, f"a ação já está '{a['status']}'")
        return a

    @app.post("/api/ndr/resposta/acoes/{aid}/aprovar")
    def aprovar(aid: int, b: Decisao, user: str = Depends(require_user)):
        import json
        a = _pendente(aid)
        r = _resposta()
        if (b.confirmacao or "").strip() != a["alvo"]:
            raise HTTPException(400, f"para confirmar, digite o alvo exatamente: {a['alvo']}")
        if r.c.get("aprovador_diferente") and a["solicitado_por"] == user:
            raise HTTPException(403, "a política exige que outra pessoa aprove a ação que você pediu")
        # trava a linha: dois administradores não executam a mesma ação
        trava = _q("UPDATE acoes_resposta SET decidido_por = %s, decidido_em = now() WHERE id = %s "
                   "AND status = 'pendente' AND decidido_por IS NULL RETURNING id", (user, aid), one=True)
        if not trava:
            raise HTTPException(409, "outra pessoa já está decidindo esta ação")
        try:
            plano = r.planejar(a["tipo"], a["alvo"], (a["parametros"] or {}).get("onde"))   # reavalia agora
            resultado = r.executar(plano, aid, user)
            status = "executada"
        except Exception as e:
            from ndr.resposta import ErroResposta
            if not isinstance(e, ErroResposta):
                raise
            plano = a["plano"]
            resultado, status = {"erro": str(e)}, "falhou"
        _q("UPDATE acoes_resposta SET status = %s, plano = %s, resultado = %s WHERE id = %s",
           (status, json.dumps(plano, default=str), json.dumps(resultado, default=str), aid))
        _trilha(a["alerta_id"], a["incidente_id"], user, f"resposta #{aid}", f"{status}: {a['tipo']} {a['alvo']}")
        audit(user, "resposta_" + status, f"#{aid} {a['tipo']} {a['alvo']}")
        return {"ok": status == "executada", "status": status, "resultado": resultado}

    @app.post("/api/ndr/resposta/acoes/{aid}/rejeitar")
    def rejeitar(aid: int, b: Decisao, user: str = Depends(require_user)):
        import json
        a = _pendente(aid)
        _q("UPDATE acoes_resposta SET status = 'rejeitada', decidido_por = %s, decidido_em = now(), resultado = %s "
           "WHERE id = %s AND status = 'pendente'", (user, json.dumps({"motivo": (b.motivo or "").strip()[:500]}), aid))
        _trilha(a["alerta_id"], a["incidente_id"], user, f"resposta #{aid}", f"rejeitada: {a['tipo']} {a['alvo']}")
        audit(user, "resposta_rejeitada", f"#{aid} {a['tipo']} {a['alvo']}")
        return {"ok": True}

    # ================================================================ exceções (whitelist)
    @app.get("/api/ndr/excecoes")
    def excecoes(user: str = Depends(require_user)):
        lst = _q("SELECT s.*, (s.expira IS NOT NULL AND s.expira < now()) AS vencida FROM supressoes s "
                 "ORDER BY s.ativo DESC, s.id DESC")
        for x in lst:
            if x["tipo"] == "hostname":
                x["ips"] = [r["ip"] for r in _q("SELECT host(ip) AS ip FROM ativos WHERE lower(hostname) LIKE %s "
                                                "ORDER BY ip LIMIT 20", (_glob_sql(x["valor"]),))]
        return {"excecoes": _limpar(lst)}

    def _conflito(e: dict):
        """Exceção já existente igual à nova, ou ativa e permanente que já cobre a nova."""
        import fnmatch
        import ipaddress
        lst = _q("SELECT id, tipo, valor, regra, direcao, ativo, expira, motivo FROM supressoes WHERE tipo = %s",
                 (e["tipo"],))
        chave = lambda x: (x["valor"].lower(), (x["regra"] or "").lower(), x["direcao"])
        for x in lst:
            if chave(x) == chave(e):
                return {**x, "situacao": "igual"}
        for x in lst:
            if not x["ativo"] or x["expira"] is not None:
                continue
            if x["direcao"] != "qualquer" and x["direcao"] != e["direcao"]:
                continue
            if x["regra"] and not (e["regra"] and fnmatch.fnmatchcase(e["regra"].lower(), x["regra"].lower())):
                continue
            if e["tipo"] == "ip":
                a, b = ipaddress.ip_network(e["valor"], strict=False), ipaddress.ip_network(x["valor"], strict=False)
                cobre = a.version == b.version and a.subnet_of(b)
            else:
                cobre = fnmatch.fnmatchcase(e["valor"], x["valor"].lower())
            if cobre:
                return {**x, "situacao": "coberta"}
        return None

    def _msg_conflito(c) -> str:
        quem = f"#{c['id']} ({c['valor']}{', regra ' + c['regra'] if c['regra'] else ''}, {c['direcao']})"
        if c["situacao"] == "igual":
            return f"já existe a exceção {quem}" + ("" if c["ativo"] else ", desativada: reative-a na lista")
        return f"a exceção {quem} já cobre esta"

    def _abertos(e, dias=30):
        cond, p = _cond_excecao(e)
        return cond + " AND a.status IN ('novo','em_investigacao','confirmado') " \
            "AND a.ultimo > now() - make_interval(days => %(dias)s)", {**p, "dias": dias}

    def _checar_protegida(e, request):
        from ndr.catalogo import generica, protegida
        if not generica(e["regra"]) and protegida(e["regra"], _protegidas()) and \
                request.state.conta["perfil"] != "admin":
            raise HTTPException(403, f"{e['regra']} é uma regra crítica: só um administrador pode criar exceção para ela")

    @app.post("/api/ndr/excecoes/previa")
    def previa_excecao(b: Excecao, request: Request, user: str = Depends(require_user)):
        from ndr.catalogo import generica, protegida
        e = _validar_excecao(b)
        cond, p = _abertos(e)
        r = _q(f"""SELECT count(*) AS n, sum(contagem) AS ocorrencias FROM alertas a WHERE {cond}""", p, one=True)
        top = _q(f"""SELECT coalesce(rg.nome, a.regra) AS nome, count(*) AS n FROM alertas a LEFT JOIN regras rg USING (regra)
                     WHERE {cond} GROUP BY 1 ORDER BY 2 DESC LIMIT 6""", p)
        ips = None
        if e["tipo"] == "hostname":
            ips = [x["ip"] for x in _q("SELECT host(ip) AS ip FROM ativos WHERE lower(hostname) LIKE %s ORDER BY ip LIMIT 50",
                                       (_glob_sql(e["valor"]),))]
        cf = _conflito(e)
        aviso = None
        if generica(e["regra"]):
            aviso = "Regras críticas (ransomware, ameaças conhecidas, C2/beaconing, túneis, correlação) continuam alertando."
        elif protegida(e["regra"], _protegidas()):
            aviso = "Atenção: esta é uma regra crítica. Só administradores podem silenciá-la."
        return {"abertos": r["n"], "ocorrencias": r["ocorrencias"] or 0, "regras": top, "ips": ips,
                "conflito": _msg_conflito(cf) if cf else None, "aviso": aviso}

    def _criar(e, motivo, dias, encerrar, user):
        cf = _conflito(e)
        if cf:
            raise HTTPException(409, _msg_conflito(cf))
        expira = datetime.now(timezone.utc) + timedelta(days=dias) if dias else None
        try:
            r = _q("INSERT INTO supressoes (tipo, valor, regra, direcao, motivo, criado_por, expira) "
                   "VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                   (e["tipo"], e["valor"], e["regra"], e["direcao"], motivo, user, expira), one=True)
        except Exception as ex:
            if "supressoes_unica" in str(ex):
                raise HTTPException(409, "essa exceção acabou de ser criada por outra pessoa")
            raise
        encerrados = 0
        if encerrar:
            cond, p = _abertos(e, 90)
            with _db().connection() as c, c.transaction():
                ids = c.execute(f"SELECT a.id, a.status FROM alertas a WHERE {cond} FOR UPDATE", p).fetchall()
                if ids:
                    c.execute("UPDATE alertas SET status = 'encerrado', atualizado = now() WHERE id = ANY(%s)",
                              ([x["id"] for x in ids],))
                    with c.cursor() as cur:
                        cur.executemany("INSERT INTO alertas_historico (alerta_id, usuario, campo, de, para) "
                                        "VALUES (%s,%s,%s,%s,%s)",
                                        [(x["id"], user, "status", x["status"], "encerrado") for x in ids] +
                                        [(x["id"], user, "nota", None, f"encerrado pela exceção #{r['id']}: {motivo}")
                                         for x in ids])
                encerrados = len(ids)
        audit(user, "excecao_criada", f"#{r['id']} {e['tipo']} {e['valor']} regra={e['regra'] or 'todas'} "
                                      f"direcao={e['direcao']} encerrados={encerrados}: {motivo}")
        return r["id"], encerrados

    def _motivo(m):
        m = (m or "").strip()[:500]
        if len(m) < 5:
            raise HTTPException(400, "explique o motivo (ex.: servidor de backup, scanner de vulnerabilidade autorizado)")
        return m

    @app.post("/api/ndr/excecoes")
    def criar_excecao(b: Excecao, request: Request, user: str = Depends(require_user)):
        e = _validar_excecao(b)
        _checar_protegida(e, request)
        i, enc = _criar(e, _motivo(b.motivo), b.dias, b.encerrar_abertos, user)
        return {"ok": True, "id": i, "encerrados": enc}

    # ---------------------------------------------------------------- sugestões a partir do histórico
    @app.get("/api/ndr/excecoes/sugestoes")
    def sugestoes(dias: int = 7, min_dias: int = 4, user: str = Depends(require_user)):
        """Padrões que se repetem quase todo dia (mesma regra + mesma origem, ou mesma regra + mesmo
        destino com várias origens): candidatos a comportamento normal da rede. Regras críticas ficam de fora."""
        dias = max(2, min(dias, 30))
        min_dias = max(2, min(min_dias, dias))
        p = {"d": dias, "m": min_dias, "prot": [_glob_sql(x.lower()) for x in _protegidas()]}
        base = """WITH a AS (
                    SELECT a.regra, a.src, a.dst, a.status, d::date AS dia,
                           CASE WHEN d = date_trunc('day', greatest(a.primeiro, now() - make_interval(days => %(d)s)))
                                THEN a.contagem ELSE 0 END AS contagem
                    FROM alertas a, generate_series(date_trunc('day', greatest(a.primeiro, now() - make_interval(days => %(d)s))),
                                                    date_trunc('day', a.ultimo), interval '1 day') d
                    WHERE a.ultimo > now() - make_interval(days => %(d)s)
                      AND NOT (lower(a.regra) LIKE ANY (%(prot)s)))"""
        por_origem = _q(base + """
            SELECT 'origem' AS lado, regra, host(src) AS ip, count(DISTINCT dia) AS dias, sum(contagem) AS ocorrencias,
                   count(DISTINCT dst) AS outros, host(min(dst)) AS unico,
                   bool_or(status IN ('novo','em_investigacao','confirmado')) AS abertos
            FROM a WHERE src IS NOT NULL GROUP BY regra, src HAVING count(DISTINCT dia) >= %(m)s""", p, timeout_ms=30000)
        por_destino = _q(base + """
            SELECT 'destino' AS lado, regra, host(dst) AS ip, count(DISTINCT dia) AS dias, sum(contagem) AS ocorrencias,
                   count(DISTINCT src) AS outros, bool_or(status IN ('novo','em_investigacao','confirmado')) AS abertos
            FROM a WHERE dst IS NOT NULL GROUP BY regra, dst
            HAVING count(DISTINCT dia) >= %(m)s AND count(DISTINCT src) >= 3""", p, timeout_ms=30000)
        nomes = {r["regra"]: r["nome"] for r in _q("SELECT regra, nome FROM regras")}
        hosts = {r["ip"]: r["hostname"] for r in _q("SELECT host(ip) AS ip, hostname FROM ativos WHERE hostname IS NOT NULL")}
        destinos = {(x["regra"], x["ip"]) for x in por_destino}
        out = []
        for x in sorted(por_origem + por_destino, key=lambda x: -x["ocorrencias"]):
            # cliente que só fala com um servidor já sugerido: a exceção do servidor resolve
            if x["lado"] == "origem" and x["outros"] == 1 and (x["regra"], x.get("unico")) in destinos:
                continue
            e = {"tipo": "ip", "valor": x["ip"], "regra": x["regra"], "direcao": x["lado"]}
            if _conflito(e):
                continue
            x.pop("unico", None)
            out.append({**x, "nome": nomes.get(x["regra"], x["regra"]), "hostname": hosts.get(x["ip"])})
            if len(out) >= 150:
                break
        return {"dias": dias, "min_dias": min_dias, "sugestoes": out}

    @app.post("/api/ndr/excecoes/lote")
    def criar_lote(b: LoteExcecoes, request: Request, user: str = Depends(require_user)):
        if not 1 <= len(b.itens) <= 200:
            raise HTTPException(400, "selecione de 1 a 200 sugestões")
        motivo = _motivo(b.motivo)
        criadas, encerrados, erros = 0, 0, []
        for it in b.itens:
            try:
                e = _validar_excecao(Excecao(tipo=it.get("tipo", "ip"), valor=str(it.get("valor", "")),
                                             regra=it.get("regra"), direcao=it.get("direcao", "qualquer")))
                _checar_protegida(e, request)
                _, n = _criar(e, motivo, b.dias, b.encerrar_abertos, user)
                criadas += 1
                encerrados += n
            except HTTPException as ex:
                erros.append(f"{it.get('valor')} / {it.get('regra')}: {ex.detail}")
        return {"ok": True, "criadas": criadas, "encerrados": encerrados, "erros": erros}

    @app.patch("/api/ndr/excecoes/{sid}")
    def alterar_excecao(sid: int, b: AlteraExcecao, user: str = Depends(require_user)):
        sets, args = [], []
        if b.ativo is not None:
            sets.append("ativo = %s"); args.append(b.ativo)
        if b.motivo is not None and b.motivo.strip():
            sets.append("motivo = %s"); args.append(b.motivo.strip()[:500])
        if not sets:
            return {"ok": True}
        r = _q(f"UPDATE supressoes SET {', '.join(sets)} WHERE id = %s RETURNING tipo, valor", args + [sid], one=True)
        if not r:
            raise HTTPException(404, "exceção não encontrada")
        audit(user, "excecao_alterada", f"#{sid} {r['valor']} ativo={b.ativo}")
        return {"ok": True}

    @app.delete("/api/ndr/excecoes/{sid}")
    def apagar_excecao(sid: int, user: str = Depends(require_user)):
        r = _q("DELETE FROM supressoes WHERE id = %s RETURNING tipo, valor, regra", (sid,), one=True)
        if not r:
            raise HTTPException(404, "exceção não encontrada")
        audit(user, "excecao_apagada", f"#{sid} {r['tipo']} {r['valor']} regra={r['regra'] or 'todas'}")
        return {"ok": True}

    # ================================================================ saúde da plataforma
    def saude_dados():
        agora = datetime.now(timezone.utc)
        out = {"ts": agora.timestamp(), "componentes": [], "envios": [], "pendentes": 0}
        limites = {"ingestor": 180, "motor": 900, "saida": 120, "backup": 26 * 3600}
        nomes = {"ingestor": "Ingestão dos logs", "motor": "Motor de análise", "saida": "Notificações / Wazuh",
                 "backup": "Backup diário"}
        cfg = _cfg()
        srv = {r["nome"]: r for r in _q("SELECT nome, ts, info FROM servico_status")}
        for nome, lim in limites.items():
            s = srv.get(nome)
            if nome == "saida" and not s:
                continue        # serviço opcional
            idade = (agora - s["ts"]).total_seconds() if s else None
            info = (s or {}).get("info") or {}
            det = ""
            if nome == "ingestor" and s:
                atraso = sum(v.get("atraso_bytes", 0) for v in (info.get("logs") or {}).values())
                det = f"atraso {atraso / 1e6:.1f} MB" if atraso else "em dia"
            elif nome == "motor" and s:
                det = f"{info.get('horas_pendentes', 0)} hora(s) pendente(s)"
                if info.get("etapa") and info["etapa"] != "aguardando":
                    det += f" · etapa: {info['etapa']}"
                if info.get("erros"):
                    det += " · erro: " + "; ".join(info["erros"])[:300]
            elif nome == "backup" and s:
                det = f"{info.get('arquivo', '')} ({(info.get('bytes') or 0) / 1e6:.0f} MB)"
            elif nome == "saida" and s:
                det = ", ".join(info.get("canais") or []) or "nenhum canal configurado"
            ok = idade is not None and idade < lim and not (nome == "motor" and info.get("erros"))
            if nome == "saida" and not info.get("canais"):
                ok, det = True, "nenhum canal configurado (nada a enviar)"
            out["componentes"].append({"nome": nomes[nome], "chave": nome, "ok": ok,
                                       "segundos": idade, "detalhe": det or ("nunca rodou" if not s else "")})
            if nome == "motor" and s and idade is not None and idade >= lim and info.get("etapa") not in (None, "aguardando"):
                out["componentes"][-1]["detalhe"] += " (parado nesta etapa desde o último sinal)"
        if CFG_ERRO["msg"]:
            out["componentes"].insert(0, {"nome": "Configuração", "chave": "config", "ok": False, "segundos": None,
                                          "detalhe": CFG_ERRO["msg"][:300]})
        db = _q("SELECT pg_database_size(current_database()) AS b, "
                "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()) AS conexoes", one=True)
        out["banco"] = {"bytes": db["b"], "conexoes": db["conexoes"]}
        discos = []
        for rot, cam in (("Logs do Zeek", os.environ.get("ZEEK_PREFIX", "/opt/zeek") + "/logs"),
                         ("Banco (PostgreSQL)", "/var/lib/postgresql")):
            try:
                d = shutil.disk_usage(cam)
                discos.append({"nome": rot, "caminho": cam, "total": d.total, "livre": d.free,
                               "uso": round(100 * (d.total - d.free) / d.total, 1)})
            except OSError:
                pass
        out["discos"] = discos
        out["envios"] = _limpar(_q("""SELECT canal, count(*) FILTER (WHERE sucesso) AS ok,
                                             count(*) FILTER (WHERE NOT sucesso) AS falhas, max(ts) AS ultimo,
                                             (array_agg(detalhe ORDER BY ts DESC) FILTER (WHERE NOT sucesso))[1] AS ultimo_erro
                                      FROM envios WHERE ts > now() - interval '24 hours' GROUP BY canal ORDER BY canal"""))
        out["pendentes"] = _q("SELECT count(*) AS n FROM acoes_resposta WHERE status = 'pendente'", one=True)["n"]
        w = cfg.get("wazuh", {})
        out["integracoes"] = {
            "wazuh_api": bool(w.get("url") and w.get("usuario")), "wazuh_envio": w.get("envio") or "desligado",
            "modo_resposta": cfg.get("resposta", {}).get("modo", "simulacao"),
            "notificacoes": [k for k in ("teams", "telegram", "email", "webhook")
                             if any(v for kk, v in cfg.get("notificacoes", {}).get(k, {}).items()
                                    if kk in ("url", "token", "servidor"))],
        }
        out["ok"] = all(c["ok"] for c in out["componentes"] if c["chave"] != "backup") and \
            all(d["uso"] < 90 for d in discos)
        return out

    @app.get("/api/ndr/saude")
    def saude(user: str = Depends(require_user)):
        return saude_dados()

    # ================================================================ API externa (/api/v1, chave Bearer)
    uso: dict[int, collections.deque] = collections.defaultdict(collections.deque)
    LIMITE_MIN = int(os.environ.get("NDR_API_LIMITE_MIN", "120"))

    def chave_api(request: Request) -> dict:
        h = request.headers.get("authorization", "")
        if not h.lower().startswith("bearer "):
            raise HTTPException(401, "envie a chave em Authorization: Bearer ndr_...")
        chave = h[7:].strip()
        m = re.match(r"^ndr_([0-9a-f]{8})_", chave)
        if not m:
            raise HTTPException(401, "chave inválida")
        k = _q("SELECT id, nome, hash, perfil, ativo, expira FROM chaves_api WHERE prefixo = %s", (m.group(1),),
               one=True, timeout_ms=3000)
        import hmac as _hmac
        if not k or not _hmac.compare_digest(k["hash"], _u().hash_chave(chave)) or not k["ativo"] or \
                (k["expira"] and k["expira"] < datetime.now(timezone.utc)):
            raise HTTPException(401, "chave inválida, revogada ou expirada")
        agora = time.time()
        j = uso[k["id"]]
        while j and j[0] < agora - 60:
            j.popleft()
        if len(j) >= LIMITE_MIN:
            raise HTTPException(429, f"limite de {LIMITE_MIN} requisições por minuto")
        j.append(agora)
        if not j or len(j) == 1 or len(j) % 20 == 0:
            _q("UPDATE chaves_api SET ultimo_uso = now() WHERE id = %s", (k["id"],))
        return {"id": k["id"], "nome": k["nome"], "perfil": k["perfil"]}

    @app.get("/api/v1/saude")
    def v1_saude(k: dict = Depends(chave_api)):
        s = saude_dados()
        return {"ok": s["ok"], "componentes": s["componentes"], "discos": s["discos"]}

    @app.get("/api/v1/alertas")
    def v1_alertas(horas: int = 24, severidade: str | None = None, status: str | None = None,
                   desde_id: int | None = None, limite: int = 100, k: dict = Depends(chave_api)):
        cond, p = ["ultimo >= %(d)s"], {"d": _janela(horas), "l": max(1, min(limite, 1000))}
        if severidade:
            cond.append("severidade = ANY(%(sev)s)"); p["sev"] = [s for s in severidade.split(",") if s in SEVERIDADES]
        if status:
            cond.append("status = ANY(%(st)s)"); p["st"] = [s for s in status.split(",") if s in STATUS]
        if desde_id:
            cond.append("id > %(id)s"); p["id"] = desde_id
        lst = _q(f"""SELECT id, regra, nome, descricao, categoria, severidade, status, responsavel, origem,
                            host(src) AS src, host(dst) AS dst, porta, proto, primeiro, ultimo, contagem, mitre,
                            recomendacao, incidente_id
                     FROM alertas WHERE {' AND '.join(cond)} ORDER BY id DESC LIMIT %(l)s""", p)
        return {"alertas": _iso(lst)}

    @app.get("/api/v1/alertas/{aid}")
    def v1_alerta(aid: int, k: dict = Depends(chave_api)):
        a = _q("SELECT a.*, host(a.src) AS src, host(a.dst) AS dst FROM alertas a WHERE id = %s", (aid,), one=True)
        if not a:
            raise HTTPException(404, "alerta não encontrado")
        a.pop("chave", None)
        return {"alerta": _iso([a])[0]}

    @app.patch("/api/v1/alertas/{aid}")
    def v1_alterar(aid: int, b: AlteraAlertaV1, k: dict = Depends(chave_api)):
        if k["perfil"] != "analista":
            raise HTTPException(403, "esta chave é só de leitura")
        quem = f"api:{k['nome']}"
        with _db().connection() as c, c.transaction():
            mud = ndr_api.alterar_alerta(c, aid, ndr_api.AlteracaoAlerta(**b.model_dump()), quem)
        if mud:
            audit(quem, "ndr_alerta", f"#{aid} " + "; ".join(mud))
        return {"ok": True, "mudancas": mud}

    @app.get("/api/v1/incidentes")
    def v1_incidentes(status: str | None = None, limite: int = 100, k: dict = Depends(chave_api)):
        cond, p = ["true"], {"l": max(1, min(limite, 500))}
        if status:
            cond.append("status = ANY(%(s)s)"); p["s"] = status.split(",")
        return {"incidentes": _iso(_q(f"""SELECT i.*, (SELECT count(*) FROM alertas a WHERE a.incidente_id = i.id) AS alertas
                                          FROM incidentes i WHERE {' AND '.join(cond)} ORDER BY id DESC LIMIT %(l)s""", p))}

    @app.get("/api/v1/ativos")
    def v1_ativos(ip: str | None = None, limite: int = 500, k: dict = Depends(chave_api)):
        if ip:
            return {"ativos": _iso(_q("SELECT host(ip) AS ip, hostname, mac::text AS mac, so, risco, primeiro, ultimo, tags "
                                      "FROM ativos WHERE ip = %s::inet", (ip,)))}
        return {"ativos": _iso(_q("SELECT host(ip) AS ip, hostname, mac::text AS mac, so, risco, primeiro, ultimo, tags "
                                  "FROM ativos ORDER BY risco DESC NULLS LAST, ultimo DESC LIMIT %s",
                                  (max(1, min(limite, 5000)),)))}

    @app.get("/api/v1/indicadores")
    def v1_indicadores(valor: str, k: dict = Depends(chave_api)):
        from ndr.intel import Inteligencia
        import psycopg
        with psycopg.connect(NDR_DSN, autocommit=True, application_name="zeek-console-api") as c:
            r = Inteligencia(_cfg(), c).consultar(valor, motivo="API externa", usuario=f"api:{k['nome']}",
                                                  externa=False)
        return r


def _iso(linhas):
    out = []
    for r in linhas or []:
        out.append({kk: (v.isoformat() if isinstance(v, datetime) else v) for kk, v in r.items()})
    return out
