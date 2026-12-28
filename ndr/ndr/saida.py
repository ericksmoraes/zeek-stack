"""Serviço de saída (zeek-ndr-saida): envia os alertas novos para o Wazuh e para os canais
de notificação (Teams, Telegram, e-mail, webhook).

Escuta o NOTIFY 'ndr_alertas' (tempo real) e, a cada 30 s, confere no banco os alertas com
id maior que o último enviado (motor_estado 'saida_ultimo_id'): nada se perde se o serviço
cair. Só alertas novos geram envio; recorrências do mesmo alerta (contador) não.
Cada envio fica registrado na tabela `envios` (saúde das integrações).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import signal
import smtplib
import socket
import ssl
import time
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

from .db import conectar, migrar
from .vigia import Vigia, sair_se_conexao_morta

log = logging.getLogger("ndr.saida")
ORD = {"info": 0, "baixa": 1, "media": 2, "alta": 3, "critica": 4}
SEV_NOME = {"critica": "CRÍTICO", "alta": "ALTO", "media": "MÉDIO", "baixa": "BAIXO", "info": "INFO"}
NIVEL_WAZUH = {"critica": 12, "alta": 10, "media": 7, "baixa": 4, "info": 3}
TRAVA = 4242004


def _post(url: str, corpo, cab: dict | None = None, timeout=15):
    dados = corpo if isinstance(corpo, bytes) else json.dumps(corpo, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=dados, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "zeek-ndr/1", **(cab or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


class Saida:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.n = cfg["notificacoes"]
        self.w = cfg["wazuh"]
        self.conn = conectar(cfg["banco"]["dsn"], autocommit=True, app="zeek-ndr-saida", lock_timeout="1min")
        migrar(self.conn)
        if not self.conn.execute("SELECT pg_try_advisory_lock(%s)", (TRAVA,)).fetchone()[0]:
            raise SystemExit("outro serviço de saída já está rodando")
        self.janela: dict[str, deque] = defaultdict(deque)     # envios por canal na última hora
        self.represados: dict[str, list] = defaultdict(list)    # excedente do limite, vira resumo
        self.parar = False

    # ------------------------------------------------------------------ estado
    def _ultimo(self) -> int:
        r = self.conn.execute("SELECT valor FROM motor_estado WHERE chave = 'saida_ultimo_id'").fetchone()
        if r is None:   # primeira execução: não reenvia o histórico
            mx = self.conn.execute("SELECT coalesce(max(id), 0) FROM alertas").fetchone()[0]
            self._salvar(mx)
            return mx
        return int(r[0])

    def _salvar(self, i: int):
        self.conn.execute("INSERT INTO motor_estado VALUES ('saida_ultimo_id', %s) ON CONFLICT (chave) "
                          "DO UPDATE SET valor = excluded.valor", (json.dumps(i),))

    def _registrar(self, canal, aid, ok, detalhe=None):
        self.conn.execute("INSERT INTO envios (canal, alerta_id, sucesso, detalhe) VALUES (%s,%s,%s,%s)",
                          (canal, aid, ok, (detalhe or "")[:500] or None))

    # ------------------------------------------------------------------ canais
    def canais(self) -> list[tuple[str, str]]:
        out = []
        if self.w.get("envio") in ("arquivo", "syslog"):
            out.append(("wazuh", self.w.get("severidade_min", "baixa")))
        n = self.n
        if n["teams"].get("url"):
            out.append(("teams", n["teams"]["severidade_min"]))
        if n["telegram"].get("token") and n["telegram"].get("chat_id"):
            out.append(("telegram", n["telegram"]["severidade_min"]))
        if n["email"].get("servidor") and n["email"].get("para"):
            out.append(("email", n["email"]["severidade_min"]))
        if n["webhook"].get("url"):
            out.append(("webhook", n["webhook"]["severidade_min"]))
        return out

    def _link(self, a) -> str:
        base = self.n.get("url_console", "").rstrip("/")
        return f"{base}/#deteccoes" if base else ""

    def _texto(self, a) -> str:
        quem = a["src"] or ""
        if a["dst"]:
            quem += f" → {a['dst']}" + (f":{a['porta']}" if a["porta"] is not None else "")
        return f"[{SEV_NOME[a['severidade']]}] {a['nome']}\n{quem}\n{a['descricao'] or ''}"

    def evento_wazuh(self, a) -> dict:
        tec = [m.get("subtecnica_id") or m.get("tecnica_id") for m in (a["mitre"] or [])]
        ev = {"ndr_plataforma": "zeek-ndr", "alerta_id": a["id"], "regra": a["regra"], "nome": a["nome"],
              "descricao": a["descricao"], "severidade": a["severidade"], "nivel": NIVEL_WAZUH[a["severidade"]],
              "categoria": a["categoria"], "origem_deteccao": a["origem"],
              "timestamp": a["ultimo"].astimezone(timezone.utc).isoformat(), "mitre_tecnicas": tec,
              "mitre_taticas": sorted({m.get("tatica") for m in (a["mitre"] or [])}), "recomendacao": a["recomendacao"]}
        if a["src"]:
            ev["srcip"] = a["src"]      # nomes que o Wazuh entende (e usa no Active Response)
        if a["dst"]:
            ev["dstip"] = a["dst"]
        if a["porta"] is not None:
            ev["dstport"] = a["porta"]
        if a["proto"]:
            ev["protocol"] = a["proto"]
        return ev

    def enviar(self, canal: str, a) -> None:
        if canal == "wazuh":
            linha = json.dumps(self.evento_wazuh(a), ensure_ascii=False)
            if self.w["envio"] == "arquivo":
                p = Path(self.w["arquivo"])
                p.parent.mkdir(parents=True, exist_ok=True)
                with open(p, "a", encoding="utf-8") as f:
                    f.write(linha + "\n")
            else:
                msg = f"<{_pri(a['severidade'])}>{datetime.now():%b %d %H:%M:%S} {socket.gethostname()} zeek-ndr: {linha}"
                host, porta = self.w["syslog_host"], int(self.w["syslog_porta"])
                if self.w.get("syslog_protocolo", "udp") == "tcp":
                    with socket.create_connection((host, porta), timeout=10) as s:
                        s.sendall(msg.encode() + b"\n")
                else:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.sendto(msg.encode()[:8000], (host, porta))
        elif canal == "teams":
            fatos = [{"title": "Severidade", "value": SEV_NOME[a["severidade"]]},
                     {"title": "Origem", "value": a["src"] or "—"}, {"title": "Destino", "value": a["dst"] or "—"},
                     {"title": "Regra", "value": a["regra"]}]
            corpo = {"type": "AdaptiveCard", "version": "1.4", "body": [
                {"type": "TextBlock", "text": f"{SEV_NOME[a['severidade']]}: {a['nome']}", "weight": "Bolder",
                 "size": "Medium", "wrap": True, "color": "Attention" if ORD[a["severidade"]] >= 3 else "Warning"},
                {"type": "TextBlock", "text": a["descricao"] or "", "wrap": True},
                {"type": "FactSet", "facts": fatos}]}
            if self._link(a):
                corpo["actions"] = [{"type": "Action.OpenUrl", "title": "Abrir na console", "url": self._link(a)}]
            _post(self.n["teams"]["url"], {"type": "message", "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": corpo}]})
        elif canal == "telegram":
            t = self.n["telegram"]
            base = t.get("api", "https://api.telegram.org")
            _post(f"{base}/bot{t['token']}/sendMessage",
                  {"chat_id": t["chat_id"], "text": self._texto(a) + (f"\n{self._link(a)}" if self._link(a) else ""),
                   "disable_web_page_preview": True})
        elif canal == "email":
            e = self.n["email"]
            m = EmailMessage()
            m["Subject"] = f"[NDR {SEV_NOME[a['severidade']]}] {a['nome']}"
            m["From"] = e["de"] or e["usuario"]
            m["To"] = ", ".join(e["para"])
            m.set_content(self._texto(a) + f"\n\nRecomendação: {a['recomendacao'] or '—'}\n{self._link(a)}\n")
            with smtplib.SMTP(e["servidor"], int(e["porta"]), timeout=20) as s:
                if e.get("tls", True):
                    s.starttls(context=ssl.create_default_context())
                if e.get("usuario"):
                    s.login(e["usuario"], e["senha"])
                s.send_message(m)
        elif canal == "webhook":
            ev = self.evento_wazuh(a)
            corpo = json.dumps(ev, ensure_ascii=False).encode()
            cab = {}
            if self.n["webhook"].get("segredo"):
                cab["X-NDR-Assinatura"] = hmac.new(self.n["webhook"]["segredo"].encode(), corpo, hashlib.sha256).hexdigest()
            _post(self.n["webhook"]["url"], corpo, cab)

    def _resumo_represados(self, canal):
        lst = self.represados.pop(canal, [])
        if not lst:
            return
        txt = f"{len(lst)} alerta(s) não enviados individualmente (limite de {self.n['limite_por_hora']}/h): " + \
              "; ".join(f"{SEV_NOME[a['severidade']]} {a['nome']} ({a['src'] or ''})" for a in lst[:15])
        falso = {"id": None, "severidade": max((a["severidade"] for a in lst), key=ORD.get), "nome": "Resumo de alertas",
                 "descricao": txt, "src": None, "dst": None, "porta": None, "proto": None, "regra": "NDR::Resumo",
                 "categoria": None, "origem": "ndr", "ultimo": datetime.now(timezone.utc), "mitre": [], "recomendacao": None}
        try:
            self.enviar(canal, falso)
            self._registrar(canal, None, True, f"resumo de {len(lst)}")
        except Exception as e:
            self._registrar(canal, None, False, f"resumo: {e}")

    # ------------------------------------------------------------------ ciclo
    def processar(self) -> int:
        ult = self._ultimo()
        cur = self.conn.cursor()
        cur.execute("""SELECT id, regra, nome, descricao, categoria, severidade, host(src) AS src, host(dst) AS dst,
                              porta, proto, ultimo, mitre, recomendacao, origem
                       FROM alertas WHERE id > %s ORDER BY id LIMIT 500""", (ult,))
        cols = [c.name for c in cur.description]
        alertas = [dict(zip(cols, r)) for r in cur.fetchall()]
        canais = self.canais()
        agora = time.time()
        for a in alertas:
            for canal, minimo in canais:
                if ORD[a["severidade"]] < ORD.get(minimo, 1):
                    continue
                j = self.janela[canal]
                while j and j[0] < agora - 3600:
                    j.popleft()
                if canal != "wazuh" and len(j) >= self.n["limite_por_hora"]:
                    self.represados[canal].append(a)
                    continue
                try:
                    self.enviar(canal, a)
                    j.append(agora)
                    self._registrar(canal, a["id"], True)
                except Exception as e:
                    log.warning("envio %s do alerta %s falhou: %s", canal, a["id"], e)
                    self._registrar(canal, a["id"], False, str(e))
            self._salvar(a["id"])
            if getattr(self, "vigia", None):
                self.vigia.batida()
        for canal in list(self.represados):
            j = self.janela[canal]
            while j and j[0] < agora - 3600:
                j.popleft()
            if len(j) < self.n["limite_por_hora"] and (not j or agora - j[-1] > 600):
                self._resumo_represados(canal)
                j.append(agora)
        return len(alertas)

    def rodar(self):
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "parar", True))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "parar", True))
        log.info("saída iniciada: canais %s", ", ".join(c for c, _ in self.canais()) or "nenhum configurado")
        self.conn.execute("LISTEN ndr_alertas")
        self.vigia = Vigia("saída", 900)
        while not self.parar:
            try:
                self.processar()
                self.conn.execute(
                    "INSERT INTO servico_status (nome, ts, info) VALUES ('saida', now(), %s) "
                    "ON CONFLICT (nome) DO UPDATE SET ts = now(), info = excluded.info",
                    (json.dumps({"canais": [c for c, _ in self.canais()]}),))
                self.vigia.batida()
            except Exception:
                log.exception("falha no ciclo de saída")
                sair_se_conexao_morta(self.conn, "saída")
                time.sleep(5)
            # espera um NOTIFY (alerta novo) ou 30 s
            try:
                for _ in self.conn.notifies(timeout=30, stop_after=1):
                    pass
                time.sleep(1)       # junta rajadas de alertas num ciclo só
            except Exception:
                sair_se_conexao_morta(self.conn, "saída")
                time.sleep(5)
        self.conn.close()


def _pri(sev: str) -> int:
    # facility local0 (16) * 8 + severidade syslog
    return 16 * 8 + {"critica": 2, "alta": 3, "media": 4, "baixa": 5, "info": 6}[sev]
