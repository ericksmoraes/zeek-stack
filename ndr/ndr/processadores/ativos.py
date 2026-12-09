"""Inventário de dispositivos internos a partir de conn, dhcp, dns, ntlm, kerberos,
software e known_services. Só grava o que tem evidência no log; a fonte de cada
informação fica registrada (hostname_fonte, so_fonte, mac_fonte)."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from . import Processador

ESTABELECIDA = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}
PRIO = {"manual": 9, "dhcp": 5, "ntlm": 4, "kerberos": 4, "software": 4, "dns_ptr": 3,
        "user-agent": 3, "ssh": 3, "dns_a": 2, "conn": 1}

SO_UA = [  # (padrão no User-Agent/banner, sistema)
    (re.compile(r"Windows NT 10\.0"), "Windows 10/11"),
    (re.compile(r"Windows NT 6\.3"), "Windows 8.1"),
    (re.compile(r"Windows NT 6\.2"), "Windows 8"),
    (re.compile(r"Windows NT 6\.1"), "Windows 7"),
    (re.compile(r"Windows NT 6\.0"), "Windows Vista"),
    (re.compile(r"Windows NT 5\."), "Windows XP"),
    (re.compile(r"iPhone OS|iPad; CPU OS"), "iOS"),
    (re.compile(r"Mac OS X|Macintosh"), "macOS"),
    (re.compile(r"Android"), "Android"),
    (re.compile(r"CrOS"), "ChromeOS"),
    (re.compile(r"Ubuntu"), "Linux (Ubuntu)"),
    (re.compile(r"Debian|deb\d+u"), "Linux (Debian)"),
    (re.compile(r"\.el[789]|Red Hat|CentOS|Rocky"), "Linux (RHEL/derivado)"),
    (re.compile(r"FreeBSD"), "FreeBSD"),
    (re.compile(r"Linux"), "Linux"),
]
PTR4 = re.compile(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)\.in-addr\.arpa\.?$", re.I)
NOME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


# User-Agent só vale como evidência de SO se for de navegador de verdade: ferramentas, robôs,
# atualizadores e malware mandam User-Agents inventados (o clássico "MSIE 6.0; Windows NT 5.1").
UA_NAVEGADOR = re.compile(r"(Chrome|Firefox|Edg|OPR)/\d+|Version/\d+[.\d]* .*Safari/|Trident/7\.0")
UA_NAO_NAVEGADOR = re.compile(
    r"bot|crawl|spider|curl|wget|python|java|go-http|okhttp|libwww|httpclient|powershell|winhttp|"
    r"nessus|nmap|zgrab|masscan|scan|compatible; MSIE|Microsoft-CryptoAPI|Windows-Update|"
    r"electron|headless|postman|axios|node|dalvik|cfnetwork", re.I)
SO_ANTIGO = re.compile(r"Windows NT (5\.|6\.0)")
VERSAO_MODERNA = re.compile(r"(Chrome|Firefox)/(\d+)")
WINDOWS_ZEEK = {"10.0": "Windows 10/11", "6.3": "Windows 8.1", "6.2": "Windows 8", "6.1": "Windows 7",
                "6.0": "Windows Vista", "5.1": "Windows XP", "5.2": "Windows XP/2003"}


def _ua_confiavel(ua: str) -> bool:
    if not ua or not UA_NAVEGADOR.search(ua) or UA_NAO_NAVEGADOR.search(ua):
        return False
    m = VERSAO_MODERNA.search(ua)
    if m and SO_ANTIGO.search(ua) and int(m.group(2)) >= (50 if m.group(1) == "Chrome" else 53):
        return False        # Chrome/Firefox atuais não rodam em XP/Vista: User-Agent falso
    return True


def _so_zeek(nome: str, versao: str) -> str:
    if nome.lower().startswith("windows"):
        mm = ".".join(versao.split(".")[:2])
        return WINDOWS_ZEEK.get(mm, f"Windows {versao}".strip())
    return f"{nome} {versao}".strip()


def _so_de_texto(t: str) -> str | None:
    for padrao, nome in SO_UA:
        if padrao.search(t):
            return nome
    return None


class Ativos(Processador):
    logs = ("conn", "dhcp", "dns", "ntlm", "kerberos", "software", "known_services")

    def __init__(self, ctx):
        super().__init__(ctx)
        self.buf: dict[str, dict] = {}
        self.novos: list[tuple[str, float]] = []   # (ip, primeiro) inseridos no último gravar

    # ------------------------------------------------------------------ helpers
    def _a(self, ip: str, ts: float) -> dict:
        a = self.buf.get(ip)
        if a is None:
            a = self.buf[ip] = {"primeiro": ts, "ultimo": ts, "env": 0, "rec": 0, "conns": 0,
                                "servicos": {}, "software": {}, "usuarios": {}}
        else:
            if ts < a["primeiro"]:
                a["primeiro"] = ts
            if ts > a["ultimo"]:
                a["ultimo"] = ts
        return a

    @staticmethod
    def _votar(a: dict, so: str | None, fonte: str, ts: float):
        if not so:
            return
        v = a.setdefault("votos", {}).setdefault(so, {"ultimo": ts})
        v[fonte] = v.get(fonte, 0) + 1
        v["ultimo"] = max(v["ultimo"], ts)

    @staticmethod
    def _atributo(a: dict, campo: str, valor, fonte: str):
        if not valor:
            return
        atual = a.get(campo + "_fonte")
        if atual is None or PRIO.get(fonte, 0) >= PRIO.get(atual, 0):
            a[campo] = valor
            a[campo + "_fonte"] = fonte

    # ------------------------------------------------------------------ consumo
    def consumir(self, log, registros):
        interno = self.ctx.rede.interno
        for r in registros:
            try:
                ts = float(r.get("ts") or 0)
            except (TypeError, ValueError):
                continue
            if log == "conn":
                o, d = r.get("id.orig_h"), r.get("id.resp_h")
                ob, rb = int(r.get("orig_bytes") or 0), int(r.get("resp_bytes") or 0)
                if interno(o):
                    a = self._a(o, ts)
                    a["env"] += ob
                    a["rec"] += rb
                    a["conns"] += 1
                if interno(d):
                    a = self._a(d, ts)
                    a["env"] += rb
                    a["rec"] += ob
                    a["conns"] += 1
                    if r.get("conn_state") in ESTABELECIDA and int(r.get("resp_pkts") or 0) > 0:
                        chave = f'{r.get("id.resp_p")}/{r.get("proto")}'
                        a["servicos"][chave] = {"servico": r.get("service") or "", "primeiro": ts, "ultimo": ts}
            elif log == "dhcp":
                ip = r.get("assigned_addr") or r.get("client_addr")
                if interno(ip):
                    a = self._a(ip, ts)
                    self._atributo(a, "mac", r.get("mac"), "dhcp")
                    nome = r.get("host_name") or r.get("client_fqdn")
                    if nome and NOME_OK.match(nome):
                        self._atributo(a, "hostname", nome, "dhcp")
            elif log == "dns":
                q = (r.get("query") or "").rstrip(".")
                respostas = r.get("answers") or []
                if not q or not respostas:
                    continue
                m = PTR4.match(q)
                if m:
                    ip = ".".join(reversed(m.groups()))
                    nome = str(respostas[0]).rstrip(".")
                    if interno(ip) and NOME_OK.match(nome):
                        self._atributo(self._a(ip, ts), "hostname", nome, "dns_ptr")
                elif r.get("qtype_name") == "A" and NOME_OK.match(q):
                    for resp in respostas:
                        if interno(resp):
                            self._atributo(self._a(resp, ts), "hostname", q, "dns_a")
            elif log == "ntlm":
                ip = r.get("id.orig_h")
                if interno(ip):
                    a = self._a(ip, ts)
                    if r.get("hostname") and NOME_OK.match(r["hostname"]):
                        self._atributo(a, "hostname", r["hostname"], "ntlm")
                    if r.get("username"):
                        a["usuarios"][str(r["username"])[:100]] = ts
            elif log == "kerberos":
                ip = r.get("id.orig_h")
                cliente = (r.get("client") or "").split("/")[0]
                if interno(ip) and cliente:
                    a = self._a(ip, ts)
                    if cliente.endswith("$"):
                        self._atributo(a, "hostname", cliente[:-1], "kerberos")
                    else:
                        a["usuarios"][cliente[:100]] = ts
            elif log == "software":
                ip = r.get("host")
                if not interno(ip):
                    continue
                a = self._a(ip, ts)
                nome = r.get("name") or "?"
                v = r.get("version.major")
                versao = ".".join(str(x) for x in (v, r.get("version.minor"), r.get("version.minor2")) if x is not None)
                tipo = r.get("software_type") or ""
                a["software"][nome[:80]] = {"versao": versao, "tipo": tipo,
                                            "texto": (r.get("unparsed_version") or "")[:200], "ultimo": ts}
                texto = r.get("unparsed_version") or ""
                if tipo.startswith("OS::"):
                    self._votar(a, _so_zeek(nome, versao), "software", ts)
                elif tipo in ("SSH::SERVER", "SSH::CLIENT"):
                    self._votar(a, _so_de_texto(texto), "ssh", ts)
                elif tipo.startswith("HTTP::BROWSER") and _ua_confiavel(texto):
                    self._votar(a, _so_de_texto(texto), "user-agent", ts)
            elif log == "known_services":
                ip = r.get("host")
                if interno(ip):
                    a = self._a(ip, ts)
                    svc = r.get("service") or []
                    chave = f'{r.get("port_num")}/{r.get("port_proto")}'
                    a["servicos"][chave] = {"servico": ",".join(svc) if isinstance(svc, list) else str(svc),
                                            "primeiro": ts, "ultimo": ts}

    def pendentes(self):
        return len(self.buf)

    def gravar(self, cur):
        self.novos = []
        if not self.buf:
            return
        cur.execute("""CREATE TEMP TABLE IF NOT EXISTS _ativos (
            ip inet, mac macaddr, mac_fonte text, hostname text, hostname_fonte text, so text, so_fonte text,
            primeiro timestamptz, ultimo timestamptz, bytes_env bigint, bytes_rec bigint, conexoes bigint,
            servicos jsonb, software jsonb, usuarios jsonb, so_votos jsonb) ON COMMIT DELETE ROWS""")
        cur.execute("ALTER TABLE _ativos ADD COLUMN IF NOT EXISTS so_votos jsonb")
        with cur.copy("COPY _ativos FROM STDIN") as cp:
            for ip, a in self.buf.items():
                mac = a.get("mac")
                if mac and not re.match(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$", mac):
                    mac = None
                cp.write_row((ip, mac, a.get("mac_fonte") if mac else None, a.get("hostname"),
                              a.get("hostname_fonte"), a.get("so"), a.get("so_fonte"),
                              datetime.fromtimestamp(a["primeiro"], timezone.utc),
                              datetime.fromtimestamp(a["ultimo"], timezone.utc),
                              a["env"], a["rec"], a["conns"], json.dumps(a["servicos"]),
                              json.dumps(a["software"]), json.dumps(a["usuarios"]), json.dumps(a.get("votos") or {})))
        cur.execute("""
            INSERT INTO ativos AS t (ip, mac, mac_fonte, hostname, hostname_fonte, so, so_fonte, primeiro, ultimo,
                                     bytes_env, bytes_rec, conexoes, servicos, software, usuarios, so_votos)
            SELECT ip, mac, mac_fonte, hostname, hostname_fonte, so, so_fonte, primeiro, ultimo, bytes_env, bytes_rec,
                   conexoes, servicos, software, usuarios, so_votos FROM _ativos
            ON CONFLICT (ip) DO UPDATE SET
                primeiro  = least(t.primeiro, excluded.primeiro),
                ultimo    = greatest(t.ultimo, excluded.ultimo),
                bytes_env = t.bytes_env + excluded.bytes_env,
                bytes_rec = t.bytes_rec + excluded.bytes_rec,
                conexoes  = t.conexoes + excluded.conexoes,
                servicos  = ndr_mesclar_vistos(t.servicos, excluded.servicos),
                software  = t.software || excluded.software,
                usuarios  = t.usuarios || excluded.usuarios,
                mac = CASE WHEN excluded.mac IS NOT NULL AND ndr_prioridade_fonte(excluded.mac_fonte)
                               >= ndr_prioridade_fonte(t.mac_fonte) THEN excluded.mac ELSE t.mac END,
                mac_fonte = CASE WHEN excluded.mac IS NOT NULL AND ndr_prioridade_fonte(excluded.mac_fonte)
                               >= ndr_prioridade_fonte(t.mac_fonte) THEN excluded.mac_fonte ELSE t.mac_fonte END,
                hostname = CASE WHEN excluded.hostname IS NOT NULL AND ndr_prioridade_fonte(excluded.hostname_fonte)
                               >= ndr_prioridade_fonte(t.hostname_fonte) THEN excluded.hostname ELSE t.hostname END,
                hostname_fonte = CASE WHEN excluded.hostname IS NOT NULL AND ndr_prioridade_fonte(excluded.hostname_fonte)
                               >= ndr_prioridade_fonte(t.hostname_fonte) THEN excluded.hostname_fonte ELSE t.hostname_fonte END,
                so_votos  = CASE WHEN excluded.so_votos = '{}'::jsonb THEN t.so_votos
                                 ELSE ndr_somar_votos(t.so_votos, excluded.so_votos) END,
                atualizado = now()
            RETURNING ip, (xmax = 0) AS inserido, extract(epoch FROM primeiro)""")
        self.novos = [(str(ip), float(p)) for ip, ins, p in cur.fetchall() if ins]
        com_votos = [ip for ip, a in self.buf.items() if a.get("votos")]
        if com_votos:
            cur.execute("""UPDATE ativos t SET (so, so_fonte, so_confianca) = (SELECT d.so, d.fonte, d.confianca
                                                                              FROM ndr_decidir_so(t.so_votos) d)
                           WHERE t.ip = ANY(%s::inet[]) AND coalesce(t.so_fonte, '') <> 'manual'""", (com_votos,))

    def limpar(self):
        self.buf = {}
