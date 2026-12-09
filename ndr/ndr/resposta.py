"""Resposta a incidentes: recomendações e ações via Wazuh (Active Response) ou webhook.

Segurança:
* modo "recomendacao": só sugere; "simulacao": monta o plano (consulta o Wazuh só para
  leitura) sem executar nada; "execucao": a ação fica pendente até um administrador aprovar.
* nunca bloqueia IP interno nem a própria infraestrutura de monitoramento;
* toda solicitação, decisão e resultado fica em acoes_resposta (trilha de auditoria).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import ssl
import time
import urllib.parse
import urllib.error
import urllib.request

from .config import Rede, redes_internas


class ErroResposta(Exception):
    pass


class Wazuh:
    """Cliente mínimo da API REST do Wazuh 4.x."""

    def __init__(self, c: dict):
        self.c = c
        self._token = None
        self._token_ts = 0.0

    @property
    def configurado(self) -> bool:
        return bool(self.c.get("url") and self.c.get("usuario") and self.c.get("senha"))

    def _req(self, metodo, caminho, corpo=None, auth=None, params=None):
        url = self.c["url"].rstrip("/") + caminho + ("?" + urllib.parse.urlencode(params) if params else "")
        cab = {"Content-Type": "application/json", "User-Agent": "zeek-ndr/1"}
        if auth:
            cab["Authorization"] = auth
        dados = json.dumps(corpo).encode() if corpo is not None else None
        ctx = None if self.c.get("verificar_tls", True) else ssl._create_unverified_context()
        req = urllib.request.Request(url, data=dados, headers=cab, method=metodo)
        try:
            with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
                txt = r.read(5_000_000).decode()
        except urllib.error.HTTPError as e:
            raise ErroResposta(f"Wazuh respondeu {e.code}: {e.read(300).decode(errors='replace')}")
        except Exception as e:
            raise ErroResposta(f"não foi possível falar com o Wazuh: {e}")
        try:
            return json.loads(txt)
        except ValueError:
            return txt

    def token(self) -> str:
        if self._token and time.time() - self._token_ts < 600:
            return self._token
        import base64
        b = base64.b64encode(f"{self.c['usuario']}:{self.c['senha']}".encode()).decode()
        r = self._req("POST", "/security/user/authenticate", auth=f"Basic {b}", params={"raw": "true"})
        tok = r if isinstance(r, str) else (r.get("data") or {}).get("token")
        if not tok:
            raise ErroResposta("o Wazuh não devolveu token (usuário/senha da API?)")
        self._token, self._token_ts = tok.strip(), time.time()
        return self._token

    def _get(self, caminho, params=None):
        return self._req("GET", caminho, auth=f"Bearer {self.token()}", params=params)

    def testar(self) -> dict:
        r = self._get("/")
        return (r.get("data") or {}) if isinstance(r, dict) else {"resposta": str(r)[:200]}

    def agentes_por_ip(self, ip: str) -> list[dict]:
        r = self._get("/agents", {"q": f"ip={ip}", "select": "id,name,ip,status,os.platform,os.name"})
        itens = ((r.get("data") or {}).get("affected_items") or []) if isinstance(r, dict) else []
        return [{"id": a.get("id"), "nome": a.get("name"), "ip": a.get("ip"), "status": a.get("status"),
                 "plataforma": (a.get("os") or {}).get("platform"), "so": (a.get("os") or {}).get("name")}
                for a in itens]

    def agentes_ativos(self) -> list[dict]:
        r = self._get("/agents", {"status": "active", "select": "id,name,ip,os.platform", "limit": 2000})
        itens = ((r.get("data") or {}).get("affected_items") or []) if isinstance(r, dict) else []
        return [{"id": a.get("id"), "nome": a.get("name"), "ip": a.get("ip"),
                 "plataforma": (a.get("os") or {}).get("platform")} for a in itens if a.get("id") != "000"]

    def active_response(self, comando: str, agentes: list[str], dados: dict) -> dict:
        r = self._req("PUT", "/active-response", {"command": comando, "alert": {"data": dados}},
                      auth=f"Bearer {self.token()}", params={"agents_list": ",".join(agentes)})
        return r if isinstance(r, dict) else {"resposta": str(r)[:300]}


TIPOS = {
    "bloquear_ip": "Bloquear IP externo (Wazuh Active Response)",
    "isolar_maquina": "Isolar máquina (Wazuh Active Response)",
    "webhook": "Enviar ação para automação externa (webhook)",
}


class Resposta:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.c = cfg["resposta"]
        self.wazuh = Wazuh(cfg["wazuh"])
        self.rede = Rede(redes_internas(cfg))

    @property
    def modo(self) -> str:
        return self.c.get("modo", "simulacao")

    def recomendar(self, alerta: dict) -> list[dict]:
        """Ações possíveis para um alerta (nada é executado aqui)."""
        src, dst = alerta.get("src"), alerta.get("dst")
        ext = [ip for ip in (src, dst) if ip and not self.rede.interno(ip) and _publico(ip)]
        intn = [ip for ip in (src, dst) if ip and self.rede.interno(ip)]
        regra, sev = alerta.get("regra", ""), alerta.get("severidade")
        recs = []
        for ip in ext:
            recs.append({"tipo": "bloquear_ip", "alvo": ip, "onde": ["todos"], "hosts": intn,
                         "motivo": f"IP externo envolvido no alerta ({'origem' if ip == src else 'destino'})",
                         "disponivel": self.wazuh.configurado})
        graves = ("Ransomware", "Beaconing", "Intel", "Forca_Bruta_Sucesso", "Correlacao", "Mineracao",
                  "Signatures::Sensitive", "TeamCymru", "DCSync")
        if intn and (sev == "critica" or any(g in regra for g in graves)):
            alvo = src if src in intn else intn[0]
            recs.append({"tipo": "isolar_maquina", "alvo": alvo, "motivo": "máquina interna possivelmente comprometida",
                         "disponivel": self.wazuh.configurado and bool(self.cfg["wazuh"].get("comando_isolar"))})
        if self.c.get("webhook_url") and (ext or intn):
            recs.append({"tipo": "webhook", "alvo": (ext or intn)[0], "motivo": "acionar a automação externa (firewall/SOAR)",
                         "disponivel": True})
        return recs

    def validar(self, tipo: str, alvo: str):
        if tipo not in TIPOS:
            raise ErroResposta("tipo de ação desconhecido")
        try:
            a = ipaddress.ip_address(alvo)
        except ValueError:
            raise ErroResposta("o alvo precisa ser um endereço IP")
        if tipo == "bloquear_ip" and (self.rede.interno(alvo) or not a.is_global):
            raise ErroResposta("bloqueio só de IP externo público (nunca da rede interna)")
        if tipo == "isolar_maquina" and not self.rede.interno(alvo):
            raise ErroResposta("isolamento só de máquina interna")

    def planejar(self, tipo: str, alvo: str, onde: list[str] | None = None) -> dict:
        """Monta o plano (agentes, comando). Consulta o Wazuh só para leitura."""
        self.validar(tipo, alvo)
        plano = {"tipo": tipo, "descricao": TIPOS[tipo], "alvo": alvo, "avisos": []}
        if tipo == "webhook":
            if not self.c.get("webhook_url"):
                raise ErroResposta("webhook de resposta não configurado")
            plano["url"] = self.c["webhook_url"]
            return plano
        w = self.cfg["wazuh"]
        if not self.wazuh.configurado:
            plano["avisos"].append("Wazuh não configurado: o plano não pôde resolver os agentes")
            plano["agentes"] = []
            plano["comando"] = w["comando_bloqueio"] if tipo == "bloquear_ip" else (w.get("comando_isolar") or "—")
            return plano
        if tipo == "bloquear_ip":
            agentes = []
            for ip in (onde or ["todos"]):
                agentes += self.wazuh.agentes_ativos() if ip == "todos" else self.wazuh.agentes_por_ip(ip)
            vistos, lst = set(), []
            for ag in agentes:
                if ag["id"] not in vistos:
                    vistos.add(ag["id"])
                    lst.append(ag)
            if not lst:
                plano["avisos"].append("nenhum agente Wazuh encontrado para executar o bloqueio")
            win = [a for a in lst if (a.get("plataforma") or "").lower() == "windows"]
            lin = [a for a in lst if a not in win]
            plano["execucoes"] = ([{"comando": w["comando_bloqueio"], "agentes": [a["id"] for a in lin]}] if lin else []) + \
                ([{"comando": w["comando_bloqueio_windows"], "agentes": [a["id"] for a in win]}] if win else [])
            plano["agentes"] = lst
            plano["dados"] = {"srcip": alvo}
        else:
            if not w.get("comando_isolar"):
                raise ErroResposta("isolamento indisponível: configure [wazuh] comando_isolar (script de Active Response)")
            lst = self.wazuh.agentes_por_ip(alvo)
            if not lst:
                plano["avisos"].append(f"a máquina {alvo} não tem agente Wazuh: não dá para isolar por aqui")
            plano["agentes"] = lst
            plano["execucoes"] = [{"comando": w["comando_isolar"], "agentes": [a["id"] for a in lst]}] if lst else []
            plano["dados"] = {"srcip": alvo}
        return plano

    def executar(self, plano: dict, acao_id: int, usuario: str) -> dict:
        """Executa um plano aprovado. Levanta ErroResposta em falha."""
        if self.modo != "execucao":
            raise ErroResposta(f"a execução real está desligada (modo atual: {self.modo})")
        if plano["tipo"] == "webhook":
            corpo = json.dumps({"origem": "zeek-ndr", "acao_id": acao_id, "tipo": "webhook", "alvo": plano["alvo"],
                                "aprovado_por": usuario, "ts": time.time()}).encode()
            cab = {"Content-Type": "application/json", "User-Agent": "zeek-ndr/1"}
            if self.c.get("webhook_segredo"):
                cab["X-NDR-Assinatura"] = hmac.new(self.c["webhook_segredo"].encode(), corpo, hashlib.sha256).hexdigest()
            try:
                with urllib.request.urlopen(urllib.request.Request(self.c["webhook_url"], data=corpo, headers=cab,
                                                                   method="POST"), timeout=20) as r:
                    return {"http": r.status}
            except Exception as e:
                raise ErroResposta(f"webhook falhou: {e}")
        if not plano.get("execucoes"):
            raise ErroResposta("o plano não tem agentes onde executar")
        out = []
        for ex in plano["execucoes"]:
            r = self.wazuh.active_response(ex["comando"], ex["agentes"], plano["dados"])
            d = r.get("data") or {}
            out.append({"comando": ex["comando"], "afetados": d.get("affected_items"),
                        "falhas": d.get("failed_items"), "mensagem": r.get("message")})
            if d.get("total_failed_items"):
                raise ErroResposta(f"Wazuh não executou em {d.get('total_failed_items')} agente(s): {d.get('failed_items')}")
        return {"execucoes": out}


def _publico(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


REGRAS_WAZUH = r"""
<!-- ===== No Wazuh manager =====
1) Se o envio for por ARQUIVO (agente Wazuh instalado no sensor), no ossec.conf DO AGENTE do sensor:
     <localfile>
       <log_format>json</log_format>
       <location>/var/log/zeek-ndr/alertas.json</location>
     </localfile>
   Se o envio for por SYSLOG, no ossec.conf do MANAGER (ajuste o IP do sensor):
     <remote>
       <connection>syslog</connection>
       <port>514</port>
       <protocol>udp</protocol>
       <allowed-ips>IP_DO_SENSOR/32</allowed-ips>
     </remote>

2) /var/ossec/etc/decoders/local_decoder.xml (só necessário no envio por syslog):
     <decoder name="zeek-ndr">
       <program_name>zeek-ndr</program_name>
       <plugin_decoder>JSON_Decoder</plugin_decoder>
     </decoder>

3) /var/ossec/etc/rules/local_rules.xml  (ids 100500-100504; troque se já usar essa faixa):
-->
<group name="zeek-ndr,ids,">
  <rule id="100500" level="0">
    <field name="ndr_plataforma">^zeek-ndr$</field>
    <description>Zeek NDR: alerta</description>
  </rule>
  <rule id="100501" level="4">
    <if_sid>100500</if_sid>
    <field name="severidade">baixa</field>
    <description>Zeek NDR (baixa): $(nome) $(srcip) -> $(dstip)</description>
  </rule>
  <rule id="100502" level="7">
    <if_sid>100500</if_sid>
    <field name="severidade">media</field>
    <description>Zeek NDR (média): $(nome) $(srcip) -> $(dstip)</description>
  </rule>
  <rule id="100503" level="10">
    <if_sid>100500</if_sid>
    <field name="severidade">alta</field>
    <description>Zeek NDR (alta): $(nome) $(srcip) -> $(dstip)</description>
  </rule>
  <rule id="100504" level="12">
    <if_sid>100500</if_sid>
    <field name="severidade">critica</field>
    <description>Zeek NDR (CRÍTICA): $(nome) $(srcip) -> $(dstip)</description>
  </rule>
</group>
<!-- 4) systemctl restart wazuh-manager   e teste com:  zeek-ndr notificar-teste --canal wazuh -->
"""
