"""Configuração da plataforma NDR (/etc/zeek-ndr.conf, formato TOML)."""
from __future__ import annotations

import copy
import ipaddress
import os
import tomllib
from pathlib import Path

CAMINHO_PADRAO = Path(os.environ.get("NDR_CONF", "/etc/zeek-ndr.conf"))

PADRAO: dict = {
    "zeek": {
        "logs": "/opt/zeek/logs",
        "networks_cfg": "/opt/zeek/etc/networks.cfg",
        "redes_internas": [],          # vazio = lê o networks.cfg do Zeek
    },
    "banco": {
        "dsn": "postgresql://ndr@/ndr",
    },
    "ingestao": {
        # logs lidos (os que não existirem são ignorados até aparecerem)
        "logs": ["conn", "dns", "http", "ssl", "x509", "notice", "files", "smb_files",
                 "smb_mapping", "ssh", "weird", "dhcp", "software", "known_services",
                 "ntlm", "kerberos", "intel"],
        "lote": 20000,                 # linhas por leitura, por log
        "intervalo": 2.0,              # segundos entre ciclos quando não há novidade
        "gravar_a_cada": 10.0,         # segundos entre gravações no banco
        "inicio": "arquivo_atual",     # sem checkpoint: "arquivo_atual" (desde o início da hora) ou "fim"
    },
    "retencao": {
        "fluxos_dias": 90,
        "estatisticas_dias": 400,
        "alertas_dias": 365,
        "dominios_dias": 180,
    },
    "deteccao": {
        "aprendizado_dias": 7,         # período de aprendizado antes de alertar novidades/anomalias
        "hosts_admin": [],             # redes/IPs de administração (podem usar portas administrativas)
        "servidores": [],              # redes/IPs que são servidores (além dos detectados automaticamente)
        "ignorar": [],                 # origens que nunca geram alerta da engine (scanner autorizado etc.)
        "beaconing": {
            "ativo": True, "min_conexoes": 20, "duracao_min_s": 3600, "intervalo_min_s": 10,
            "intervalo_max_s": 3600, "pontuacao_min": 0.85, "prevalencia_max": 5,
            "portas_ignoradas": [53, 123], "destinos_ignorados": [], "max_chaves": 200000,
            "avaliar_a_cada_s": 300,
        },
        "lateral": {
            "ativo": True,
            "portas_admin": [22, 23, 135, 139, 445, 3389, 5900, 5985, 5986],
            "clientes_para_servidor": 10,     # destinos com tantos clientes distintos = servidor
        },
        "ransomware": {
            "ativo": True, "janela_s": 300, "renomeacoes_mesma_ext": 20, "renomeacoes_total": 200,
            "servidores_distintos": 3, "notas_resgate": 10,
        },
        "ssh": {
            "ativo": True, "janela_s": 600, "falhas_limite": 20, "alertar_saida_internet": True,
        },
        "anomalias": {
            "ativo": True, "multiplicador": 3.0, "min_horas_historico": 48,
            "min_bytes_env_ext": 200 * 1024 * 1024, "min_destinos": 300, "min_dns": 3000,
            "servidor_destinos_novos": 20, "servidor_porta_nova_min_conexoes": 3,
        },
        "correlacao": {"ativo": True, "regras_distintas": 3, "janela_horas": 24},
    },
    "intel": {
        "intel_dir": "/opt/zeek/share/zeek/site/alertas/intel",   # ameacas.dat e manual.dat do Zeek
        "confianca": {},               # sobrescreve a confiança padrão por fonte, ex.: {"cins-army" = 70}
        "validade_dias": {"ADDR": 7, "SUBNET": 7, "DOMAIN": 30, "URL": 30, "FILE_HASH": 365,
                          "CERT_HASH": 365, "EMAIL": 90},
        "retro_dias": 7,               # procura contatos anteriores com indicadores novos
        "retro_confianca_min": 60,
        "consulta_externa": "manual",  # desligada | manual (só a pedido) | automatica (+ alertas altos/críticos)
        "dominios_internos": [],       # nunca consultados fora (ex.: ["empresa.local"])
        "limite_diario": 500,          # consultas por provedor por dia
        "cache_horas": 24,
        "abuseipdb_chave": "",
        "abusech_chave": "",
        "urls": {                      # endereços das APIs (só mude para testes/proxy)
            "abuseipdb": "https://api.abuseipdb.com/api/v2/check",
            "threatfox": "https://threatfox-api.abuse.ch/api/v1/",
            "urlhaus": "https://urlhaus-api.abuse.ch/v1/host/",
        },
        "misp": {"ativo": False, "url": "", "chave": "", "verificar_tls": True, "dias": 7,
                 "confianca": 80, "a_cada_min": 60},
    },
    "wazuh": {
        "url": "",                     # API do manager, ex.: https://wazuh.empresa.local:55000
        "usuario": "", "senha": "", "verificar_tls": True,
        "comando_bloqueio": "!firewall-drop",          # Linux; Windows: "!netsh" ou "!win_route-null"
        "comando_bloqueio_windows": "!netsh",
        "comando_isolar": "",          # script de isolamento (Active Response personalizado); vazio = indisponível
        "envio": "",                   # "" | "arquivo" (agente Wazuh no sensor lê o JSON) | "syslog"
        "arquivo": "/var/log/zeek-ndr/alertas.json",
        "syslog_host": "", "syslog_porta": 514, "syslog_protocolo": "udp",
        "severidade_min": "baixa",
    },
    "resposta": {
        "modo": "simulacao",           # recomendacao | simulacao | execucao (real, com aprovação)
        "aprovador_diferente": False,  # exige que quem aprova não seja quem pediu
        "webhook_url": "",             # automação externa (firewall/SOAR) chamada nas ações do tipo webhook
        "webhook_segredo": "",
    },
    "notificacoes": {
        "url_console": "",             # ex.: https://10.0.0.5:8443 (link no aviso)
        "limite_por_hora": 30,         # por canal; o excedente vira um resumo
        "teams": {"url": "", "severidade_min": "alta"},
        "telegram": {"token": "", "chat_id": "", "severidade_min": "alta"},
        "email": {"servidor": "", "porta": 587, "tls": True, "usuario": "", "senha": "", "de": "",
                  "para": [], "severidade_min": "critica"},
        "webhook": {"url": "", "segredo": "", "severidade_min": "media"},
    },
    "alertas": {
        "janela_dedup_horas": 24,      # mesmo alerta (tipo+origem+destino) dentro da janela = 1 alerta com contador
        "evidencias_max": 20,          # evidências guardadas por alerta agrupado
        "protegidas_extra": [],        # regras a mais que exceções genéricas não silenciam (aceita *)
    },
}


def _mesclar(base: dict, extra: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _mesclar(out[k], v)
        else:
            out[k] = v
    return out


def carregar(caminho: str | Path | None = None) -> dict:
    p = Path(caminho) if caminho else CAMINHO_PADRAO
    cfg = PADRAO
    if p.exists():
        with open(p, "rb") as f:
            cfg = _mesclar(PADRAO, tomllib.load(f))
    if os.environ.get("NDR_DSN"):
        cfg = _mesclar(cfg, {"banco": {"dsn": os.environ["NDR_DSN"]}})
    return cfg


def redes_internas(cfg: dict) -> list:
    redes = list(cfg["zeek"].get("redes_internas") or [])
    if not redes:
        nc = Path(cfg["zeek"]["networks_cfg"])
        if nc.exists():
            for linha in nc.read_text().splitlines():
                linha = linha.split("#", 1)[0].strip()
                if linha:
                    redes.append(linha.split()[0])
    if not redes:   # sem configuração: faixas privadas
        redes = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
    return [ipaddress.ip_network(r, strict=False) for r in redes]


class Rede:
    """Classifica IPs em interno/externo com cache (chamado milhões de vezes)."""

    def __init__(self, redes):
        self.v4 = [r for r in redes if r.version == 4]
        self.v6 = [r for r in redes if r.version == 6]
        self._cache: dict[str, bool] = {}

    def interno(self, ip: str | None) -> bool:
        if not ip:
            return False
        r = self._cache.get(ip)
        if r is None:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                r = False
            else:
                r = any(a in n for n in (self.v4 if a.version == 4 else self.v6))
            if len(self._cache) > 500000:
                self._cache.clear()
            self._cache[ip] = r
        return r
