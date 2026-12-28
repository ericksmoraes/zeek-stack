"""Console concentradora (multi-unidade).

A concentradora guarda o endereço e a chave de API de cada outra unidade (sensor
Zeek+NDR). Ao selecionar uma unidade, a console encaminha a chamada para a API
daquela unidade e devolve a resposta — sem somar entre unidades.

Segurança:
- A chave de cada unidade é guardada CIFRADA (Fernet, derivada do CONSOLE_SECRET).
  O cliente (navegador) nunca recebe a chave.
- A comunicação entre sites é HTTPS; por padrão o certificado da unidade é validado.
- Toda ação encaminhada leva o cabeçalho X-Central-Usuario, então a trilha de
  auditoria da unidade registra quem agiu pela central.
"""
from __future__ import annotations

import base64
import hashlib
import ssl
import urllib.error
import urllib.request

from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel

from ndr_api import _limpar, _q

MET_PROXY = ("GET", "POST", "PATCH", "PUT", "DELETE")


def _fernet(secret: str):
    from cryptography.fernet import Fernet
    chave = base64.urlsafe_b64encode(hashlib.sha256(f"unidades:{secret}".encode()).digest())
    return Fernet(chave)


class NovaUnidade(BaseModel):
    nome: str
    base_url: str
    chave: str
    verificar_tls: bool = True


class AlteraUnidade(BaseModel):
    base_url: str | None = None
    chave: str | None = None
    verificar_tls: bool | None = None
    ativo: bool | None = None


def registrar(app, require_user, audit, permitido, secret: str):
    f = _fernet(secret)

    def _conta(request: Request) -> dict:
        return getattr(request.state, "conta", {"login": "?", "perfil": "leitura"})

    def _unidade(uid: int):
        u = _q("SELECT id, nome, base_url, chave_cifrada, verificar_tls, ativo FROM unidades WHERE id = %s",
               (uid,), one=True)
        if not u:
            raise HTTPException(404, "unidade não encontrada")
        return u

    # ---------------------------------------------------------------- cadastro (admin)
    @app.get("/api/ndr/unidades")
    def listar(user: str = Depends(require_user)):
        # a chave nunca sai; só metadados
        us = _q("SELECT id, nome, base_url, verificar_tls, ativo, ultimo_ok, ultimo_erro FROM unidades "
                "ORDER BY nome")
        return {"unidades": _limpar(us)}

    @app.post("/api/ndr/unidades")
    def criar(b: NovaUnidade, request: Request, user: str = Depends(require_user)):
        if _conta(request)["perfil"] != "admin":
            raise HTTPException(403, "apenas administrador")
        url = b.base_url.rstrip("/")
        if not url.startswith("https://"):
            raise HTTPException(400, "a URL da unidade deve ser https://")
        cif = f.encrypt(b.chave.strip().encode()).decode()
        r = _q("INSERT INTO unidades (nome, base_url, chave_cifrada, verificar_tls, criado_por) "
               "VALUES (%s,%s,%s,%s,%s) RETURNING id", (b.nome.strip(), url, cif, b.verificar_tls, user), one=True)
        audit(user, "unidade_criada", f"#{r['id']} {b.nome} {url}")
        return {"id": r["id"]}

    @app.patch("/api/ndr/unidades/{uid}")
    def alterar(uid: int, b: AlteraUnidade, request: Request, user: str = Depends(require_user)):
        if _conta(request)["perfil"] != "admin":
            raise HTTPException(403, "apenas administrador")
        _unidade(uid)
        sets, args = [], []
        if b.base_url is not None:
            url = b.base_url.rstrip("/")
            if not url.startswith("https://"):
                raise HTTPException(400, "a URL da unidade deve ser https://")
            sets.append("base_url = %s"); args.append(url)
        if b.chave is not None and b.chave.strip():
            sets.append("chave_cifrada = %s"); args.append(f.encrypt(b.chave.strip().encode()).decode())
        if b.verificar_tls is not None:
            sets.append("verificar_tls = %s"); args.append(b.verificar_tls)
        if b.ativo is not None:
            sets.append("ativo = %s"); args.append(b.ativo)
        if not sets:
            return {"ok": True}
        args.append(uid)
        _q(f"UPDATE unidades SET {', '.join(sets)} WHERE id = %s", tuple(args))
        audit(user, "unidade_alterada", f"#{uid} {', '.join(sets)}")
        return {"ok": True}

    @app.delete("/api/ndr/unidades/{uid}")
    def remover(uid: int, request: Request, user: str = Depends(require_user)):
        if _conta(request)["perfil"] != "admin":
            raise HTTPException(403, "apenas administrador")
        u = _unidade(uid)
        _q("DELETE FROM unidades WHERE id = %s", (uid,))
        audit(user, "unidade_removida", f"#{uid} {u['nome']}")
        return {"ok": True}

    @app.post("/api/ndr/unidades/{uid}/testar")
    def testar(uid: int, request: Request, user: str = Depends(require_user)):
        if _conta(request)["perfil"] != "admin":
            raise HTTPException(403, "apenas administrador")
        u = _unidade(uid)
        try:
            corpo, _, st = _encaminhar(u, "GET", "/api/me", b"", "", _conta(request)["login"])
            ok = st == 200
            _q("UPDATE unidades SET ultimo_ok = now(), ultimo_erro = NULL WHERE id = %s", (uid,)) if ok else \
                _q("UPDATE unidades SET ultimo_erro = %s WHERE id = %s", (f"HTTP {st}", uid))
            return {"ok": ok, "status": st}
        except Exception as e:
            _q("UPDATE unidades SET ultimo_erro = %s WHERE id = %s", (str(e)[:300], uid))
            return {"ok": False, "erro": str(e)[:300]}

    # ---------------------------------------------------------------- proxy
    def _encaminhar(u, metodo, caminho, corpo, query, central_user, ctype="application/json"):
        chave = f.decrypt(u["chave_cifrada"].encode()).decode()
        url = u["base_url"] + caminho + (("?" + query) if query else "")
        req = urllib.request.Request(url, data=corpo or None, method=metodo)
        req.add_header("Authorization", f"Bearer {chave}")
        req.add_header("X-ZC", "1")
        req.add_header("X-Central-Usuario", central_user)
        if corpo:
            req.add_header("Content-Type", ctype)
        ctx = ssl.create_default_context()
        if not u["verificar_tls"]:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
                return r.read(), r.headers.get("Content-Type", "application/json"), r.status
        except urllib.error.HTTPError as e:
            return e.read(), e.headers.get("Content-Type", "application/json"), e.code

    @app.api_route("/unidade/{uid}/{caminho:path}", methods=list(MET_PROXY))
    async def proxy(uid: int, caminho: str, request: Request, user: str = Depends(require_user)):
        from starlette.concurrency import run_in_threadpool
        c = _conta(request)
        destino = "/" + caminho
        # RBAC: o perfil do usuário na central vale na unidade (mesma política)
        if not permitido(c["perfil"], request.method, destino, dict(request.query_params)):
            raise HTTPException(403, f"seu perfil ({c['perfil']}) não permite esta ação")
        u = await run_in_threadpool(_unidade, uid)
        if not u["ativo"]:
            raise HTTPException(409, "unidade desativada")
        corpo = await request.body()
        try:
            dados, ctype, st = await run_in_threadpool(
                _encaminhar, u, request.method, destino, corpo, str(request.url.query),
                c["login"], request.headers.get("content-type", "application/json"))
        except Exception as e:
            raise HTTPException(502, f"unidade '{u['nome']}' inacessível: {str(e)[:200]}")
        if request.method != "GET":
            audit(c["login"], "acao_via_central", f"unidade={u['nome']} {request.method} {destino}")
        return Response(content=dados, status_code=st, media_type=(ctype or "application/json").split(";")[0])
