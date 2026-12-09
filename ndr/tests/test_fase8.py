"""Fase 8: serviço de saída (notificações / Wazuh), resposta via Wazuh (servidor falso), senhas."""
from __future__ import annotations

import json
import socket
import socketserver
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import psycopg
import pytest

from ndr.config import _mesclar
from ndr.db import conectar, migrar
from ndr.resposta import ErroResposta, Resposta
from ndr.saida import Saida
from ndr import usuarios


# ---------------------------------------------------------------- servidores falsos
class Falso:
    """Servidor HTTP que registra as requisições e responde conforme `rotas`."""

    def __init__(self, rotas=None):
        self.pedidos = []
        self.rotas = rotas or {}
        dono = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _tratar(self):
                n = int(self.headers.get("content-length") or 0)
                corpo = self.rfile.read(n) if n else b""
                dono.pedidos.append({"metodo": self.command, "caminho": self.path, "cab": {k.lower(): v for k, v in self.headers.items()},
                                     "corpo": corpo})
                for (m, prefixo), fn in dono.rotas.items():
                    if m == self.command and self.path.startswith(prefixo):
                        cod, resp = fn(self, corpo)
                        break
                else:
                    cod, resp = 200, {"ok": True}
                dados = resp.encode() if isinstance(resp, str) else json.dumps(resp).encode()
                self.send_response(cod)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(dados)))
                self.end_headers()
                self.wfile.write(dados)

            do_GET = do_POST = do_PUT = _tratar

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def fechar(self):
        self.srv.shutdown()


class SMTPFalso:
    def __init__(self):
        self.mensagens = []
        dono = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                w = lambda s: self.wfile.write(s.encode() + b"\r\n")
                w("220 falso")
                dados = None
                while True:
                    linha = self.rfile.readline()
                    if not linha:
                        return
                    cmd = linha.decode().strip()
                    if dados is not None:
                        if cmd == ".":
                            dono.mensagens.append("\n".join(dados))
                            dados = None
                            w("250 ok")
                        else:
                            dados.append(cmd)
                        continue
                    u = cmd.upper()
                    if u.startswith("EHLO") or u.startswith("HELO"):
                        w("250 falso")
                    elif u == "DATA":
                        dados = []
                        w("354 manda")
                    elif u == "QUIT":
                        w("221 tchau")
                        return
                    else:
                        w("250 ok")

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        self.porta = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def fechar(self):
        self.srv.shutdown()


def _alerta(dsn, regra="NDR::Beaconing", sev="alta", src="10.0.0.5", dst="203.0.113.9", porta=443):
    with conectar(dsn, autocommit=True) as c:
        migrar(c)
        agora = datetime.now(timezone.utc)
        return c.execute(
            "INSERT INTO alertas (chave, origem, regra, nome, descricao, severidade, src, dst, porta, proto, "
            "primeiro, ultimo) VALUES (md5(random()::text), 'ndr', %s, %s, 'teste', %s, %s, %s, %s, 'tcp', %s, %s) "
            "RETURNING id", (regra, regra.split("::")[-1], sev, src, dst, porta, agora, agora)).fetchone()[0]


# ---------------------------------------------------------------- saída
def test_saida_envia_para_todos_os_canais(cfg, banco, tmp_path):
    http = Falso()
    smtp = SMTPFalso()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(3)
    try:
        c = _mesclar(cfg, {
            "wazuh": {"envio": "arquivo", "arquivo": str(tmp_path / "w" / "alertas.json")},
            "notificacoes": {"url_console": "https://console.teste",
                             "teams": {"url": http.url + "/teams", "severidade_min": "alta"},
                             "telegram": {"token": "T0K", "chat_id": "42", "api": http.url, "severidade_min": "alta"},
                             "email": {"servidor": "127.0.0.1", "porta": smtp.porta, "tls": False, "de": "ndr@x",
                                       "para": ["soc@x"], "severidade_min": "alta"},
                             "webhook": {"url": http.url + "/hook", "segredo": "s3gr3d0", "severidade_min": "media"}},
        })
        with conectar(banco, autocommit=True) as cx:
            migrar(cx)
        s = Saida(c)
        assert s.processar() == 0                        # 1ª execução: marca o ponto, não reenvia histórico
        _alerta(banco, sev="alta")
        _alerta(banco, regra="NDR::Lateral", sev="baixa", src="10.0.0.6", dst="10.0.0.7", porta=445)
        assert s.processar() == 2
        caminhos = sorted(p["caminho"] for p in http.pedidos)
        assert caminhos == ["/botT0K/sendMessage", "/hook", "/teams"]       # baixa não passa dos mínimos
        teams = json.loads(next(p for p in http.pedidos if p["caminho"] == "/teams")["corpo"])
        card = teams["attachments"][0]["content"]
        assert card["type"] == "AdaptiveCard" and "Beaconing" in card["body"][0]["text"]
        assert card["actions"][0]["url"].startswith("https://console.teste")
        hook = next(p for p in http.pedidos if p["caminho"] == "/hook")
        import hashlib
        import hmac
        assert hook["cab"]["x-ndr-assinatura"] == hmac.new(b"s3gr3d0", hook["corpo"], hashlib.sha256).hexdigest()
        assert len(smtp.mensagens) == 1 and "Beaconing" in smtp.mensagens[0]
        linhas = (tmp_path / "w" / "alertas.json").read_text().splitlines()
        assert len(linhas) == 2                          # Wazuh recebe a partir de "baixa"
        ev = json.loads(linhas[0])
        assert ev["srcip"] == "10.0.0.5" and ev["dstip"] == "203.0.113.9" and ev["nivel"] == 10
        assert ev["ndr_plataforma"] == "zeek-ndr"
        with conectar(banco) as cx:
            n = dict(cx.execute("SELECT canal, count(*) FROM envios WHERE sucesso GROUP BY 1").fetchall())
        assert n == {"wazuh": 2, "teams": 1, "telegram": 1, "email": 1, "webhook": 1}
        assert s.processar() == 0                        # nada repetido

        # syslog UDP
        s.w["envio"], s.w["syslog_host"], s.w["syslog_porta"] = "syslog", "127.0.0.1", udp.getsockname()[1]
        _alerta(banco, regra="NDR::Ransomware", sev="critica", src="10.0.0.8", dst=None, porta=None)
        s.processar()
        msg = udp.recv(9000).decode()
        assert msg.startswith("<130>") and "zeek-ndr: {" in msg and '"severidade": "critica"' in msg
        s.conn.close()
    finally:
        http.fechar()
        smtp.fechar()
        udp.close()


def test_saida_limite_vira_resumo_e_falha_fica_registrada(cfg, banco):
    http = Falso({("POST", "/quebrado"): lambda h, c: (500, {"erro": "x"})})
    try:
        c = _mesclar(cfg, {"notificacoes": {"limite_por_hora": 2,
                                            "teams": {"url": http.url + "/teams", "severidade_min": "media"},
                                            "webhook": {"url": http.url + "/quebrado", "severidade_min": "media"}}})
        with conectar(banco, autocommit=True) as cx:
            migrar(cx)
        s = Saida(c)
        s.processar()
        for i in range(5):
            _alerta(banco, src=f"10.0.0.{20 + i}")
        s.processar()
        teams = [p for p in http.pedidos if p["caminho"] == "/teams"]
        assert len(teams) == 2                           # limite
        assert len(s.represados["teams"]) == 3
        s.janela["teams"].clear()                        # passou uma hora
        s.processar()
        teams = [p for p in http.pedidos if p["caminho"] == "/teams"]
        assert len(teams) == 3 and "3 alerta(s)" in teams[-1]["corpo"].decode()
        with conectar(banco) as cx:
            falhas = cx.execute("SELECT count(*), max(detalhe) FROM envios WHERE canal = 'webhook' AND NOT sucesso").fetchone()
        assert falhas[0] >= 2 and "500" in falhas[1]
        s.conn.close()
    finally:
        http.fechar()


def test_saida_unica_instancia(cfg, banco):
    with conectar(banco, autocommit=True) as cx:
        migrar(cx)
    s = Saida(cfg)
    with pytest.raises(SystemExit):
        Saida(cfg)
    s.conn.close()


# ---------------------------------------------------------------- resposta / Wazuh
def _wazuh_falso(falhar_ar=False):
    estado = {"ar": []}

    def auth(h, corpo):
        if h.headers.get("Authorization", "") != "Basic " + __import__("base64").b64encode(b"api:pw").decode():
            return 401, {"title": "Unauthorized"}
        return 200, "TOKEN123"

    def agentes(h, corpo):
        if h.headers.get("Authorization") != "Bearer TOKEN123":
            return 401, {}
        ags = [{"id": "001", "name": "srv-lin", "ip": "10.0.0.5", "status": "active", "os": {"platform": "ubuntu"}},
               {"id": "002", "name": "pc-win", "ip": "10.0.0.9", "status": "active", "os": {"platform": "windows"}},
               {"id": "000", "name": "manager", "ip": "127.0.0.1", "status": "active", "os": {"platform": "ubuntu"}}]
        if "q=ip%3D" in h.path:
            ip = h.path.split("q=ip%3D")[1].split("&")[0]
            ags = [a for a in ags if a["ip"] == ip]
        return 200, {"data": {"affected_items": ags, "total_affected_items": len(ags)}}

    def ar(h, corpo):
        estado["ar"].append({"caminho": h.path, "corpo": json.loads(corpo)})
        if falhar_ar:
            return 200, {"data": {"affected_items": [], "failed_items": [{"id": ["001"], "error": {"code": 1707}}],
                                  "total_failed_items": 1}, "message": "falhou"}
        ids = h.path.split("agents_list=")[1].split("&")[0].split("%2C")
        return 200, {"data": {"affected_items": ids, "failed_items": [], "total_failed_items": 0},
                     "message": "AR command was sent to all agents"}

    f = Falso({("POST", "/security/user/authenticate"): auth, ("GET", "/agents"): agentes,
               ("PUT", "/active-response"): ar, ("GET", "/"): lambda h, c: (200, {"data": {"api_version": "4.9.0"}})})
    f.estado = estado
    return f


def test_resposta_recomenda_planeja_e_executa(cfg):
    w = _wazuh_falso()
    try:
        c = _mesclar(cfg, {"wazuh": {"url": w.url, "usuario": "api", "senha": "pw", "comando_isolar": "isolar0"},
                           "resposta": {"modo": "simulacao"}})
        r = Resposta(c)
        recs = r.recomendar({"src": "10.0.0.5", "dst": "45.155.205.233", "regra": "NDR::Beaconing", "severidade": "alta"})
        tipos = {x["tipo"]: x for x in recs}
        assert tipos["bloquear_ip"]["alvo"] == "45.155.205.233" and tipos["isolar_maquina"]["alvo"] == "10.0.0.5"
        # nunca bloqueia IP interno nem privado
        for alvo in ("10.0.0.5", "192.168.1.1", "127.0.0.1"):
            with pytest.raises(ErroResposta):
                r.planejar("bloquear_ip", alvo)
        with pytest.raises(ErroResposta):
            r.planejar("isolar_maquina", "45.155.205.233")
        plano = r.planejar("bloquear_ip", "45.155.205.233")             # todos os agentes ativos (sem o manager)
        cmds = {e["comando"]: e["agentes"] for e in plano["execucoes"]}
        assert cmds == {"!firewall-drop": ["001"], "!netsh": ["002"]}
        assert not w.estado["ar"]                                    # planejar não executa nada
        with pytest.raises(ErroResposta, match="desligada"):
            r.executar(plano, 1, "admin")                            # modo simulação
        r.c["modo"] = "execucao"
        out = r.executar(plano, 1, "admin")
        assert len(w.estado["ar"]) == 2
        assert w.estado["ar"][0]["corpo"] == {"command": "!firewall-drop", "alert": {"data": {"srcip": "45.155.205.233"}}}
        assert out["execucoes"][0]["afetados"] == ["001"]
        iso = r.planejar("isolar_maquina", "10.0.0.5")
        assert iso["execucoes"] == [{"comando": "isolar0", "agentes": ["001"]}]
    finally:
        w.fechar()


def test_resposta_falha_do_wazuh_vira_erro(cfg):
    w = _wazuh_falso(falhar_ar=True)
    try:
        c = _mesclar(cfg, {"wazuh": {"url": w.url, "usuario": "api", "senha": "pw"}, "resposta": {"modo": "execucao"}})
        r = Resposta(c)
        plano = r.planejar("bloquear_ip", "45.155.205.233", ["10.0.0.5"])
        with pytest.raises(ErroResposta, match="não executou"):
            r.executar(plano, 7, "admin")
        c2 = _mesclar(c, {"wazuh": {"senha": "errada"}})
        with pytest.raises(ErroResposta, match="401"):
            Resposta(c2).planejar("bloquear_ip", "45.155.205.233")
    finally:
        w.fechar()


def test_resposta_webhook_assinado(cfg):
    http = Falso()
    try:
        c = _mesclar(cfg, {"resposta": {"modo": "execucao", "webhook_url": http.url + "/soar", "webhook_segredo": "k"}})
        r = Resposta(c)
        plano = r.planejar("webhook", "45.155.205.233")
        assert r.executar(plano, 3, "ana") == {"http": 200}
        p = http.pedidos[0]
        corpo = json.loads(p["corpo"])
        assert corpo["alvo"] == "45.155.205.233" and corpo["aprovado_por"] == "ana" and "x-ndr-assinatura" in p["cab"]
    finally:
        http.fechar()


# ---------------------------------------------------------------- senhas e chaves
def test_senhas_e_chaves():
    h = usuarios.hash_senha("Correta#2025x")
    assert usuarios.conferir_senha("Correta#2025x", h) and not usuarios.conferir_senha("errada", h)
    assert usuarios.senha_fraca("curta") and usuarios.senha_fraca("somenteminusculas")
    assert usuarios.senha_fraca("Boa.Senha-2025") is None
    assert usuarios.senha_fraca(usuarios.senha_temporaria()) is None
    chave, prefixo, hc = usuarios.nova_chave()
    assert chave.startswith(f"ndr_{prefixo}_") and usuarios.hash_chave(chave) == hc


def test_migracao_006_aplica(banco):
    with conectar(banco, autocommit=True) as c:
        migrar(c)
        tabs = {r[0] for r in c.execute("SELECT tablename FROM pg_tables WHERE schemaname='public'")}
    assert {"usuarios", "chaves_api", "acoes_resposta", "envios"} <= tabs
