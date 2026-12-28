"""Fase 5: catálogo MITRE, indicadores, correlação retroativa, consulta externa com privacidade, MISP."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import psycopg
import pytest

from conftest import conn, ts
from ndr import catalogo
from ndr.intel import ConsultaNegada, Inteligencia
from ndr.motor import Motor
from ndr.servico import Servico

T0 = ts("2026-12-01 10:00:00")
RAIZ = Path(__file__).resolve().parents[2]


def _q(cfg, sql, *a):
    with psycopg.connect(cfg["banco"]["dsn"]) as c:
        return c.execute(sql, a).fetchall()


# ---------------------------------------------------------------------------------- catálogo / MITRE
def test_catalogo_cobre_todas_as_regras_do_zeek():
    texto = "".join(p.read_text() for p in (RAIZ / "alertas").glob("*.zeek"))
    regras = set(re.findall(r'\["([A-Za-z]+::[A-Za-z_]+)"\]\s*=\s*\[\$severidade', texto))
    regras |= set(re.findall(r"\$note\s*=\s*(Alertas::[A-Za-z_]+)", texto))
    assert regras and not [r for r in regras if r not in catalogo.CATALOGO]
    for regra, d in catalogo.CATALOGO.items():
        assert d["nome"] and d["descricao"] and d["recomendacao"], regra
        for m in d["mitre"]:
            assert re.match(r"^TA\d{4}$", m["tatica_id"]) and re.match(r"^T\d{4}$", m["tecnica_id"]) and m["tecnica"]
            assert "subtecnica_id" not in m or m["subtecnica_id"].startswith(m["tecnica_id"] + ".")
    sem = [r for r, d in catalogo.CATALOGO.items() if r.startswith("NDR::") and not d["mitre"]]
    assert sem == ["NDR::Correlacao_Multiplas_Deteccoes"]


def test_alertas_recebem_mitre_e_sincronizacao(cfg, logs):
    logs.escrever("notice", [{"ts": T0, "note": "Alertas::Kerberoasting_Suspeito", "src": "10.0.0.5",
                              "msg": "10.0.0.5 pediu 12 tickets de serviço", "severidade": "alta"}])
    Servico(cfg).rodar(ate_alcancar=True)
    nome, mitre, rec = _q(cfg, "SELECT nome, mitre, recomendacao FROM alertas")[0]
    assert nome == "Possível Kerberoasting" and mitre[0]["subtecnica_id"] == "T1558.003" and rec
    with psycopg.connect(cfg["banco"]["dsn"]) as c:          # alerta antigo, de antes do catálogo
        c.execute("UPDATE alertas SET mitre = '[]', nome = 'Kerberoasting Suspeito', recomendacao = NULL")
    Motor(cfg).conn.close()                                  # o motor sincroniza ao iniciar
    nome, mitre, rec = _q(cfg, "SELECT nome, mitre, recomendacao FROM alertas")[0]
    assert nome == "Possível Kerberoasting" and mitre and rec
    tat = _q(cfg, "SELECT tatica, tatica_id, subtecnica_id FROM vw_mitre_alertas")
    assert tat == [("Acesso a Credenciais", "TA0006", "T1558.003")]
    assert _q(cfg, "SELECT count(*) FROM regras")[0][0] == len(catalogo.CATALOGO)


# ---------------------------------------------------------------------------------- servidor HTTP falso
class _Falso(BaseHTTPRequestHandler):
    pedidos: list = []

    def log_message(self, *a):
        pass

    def _resp(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        _Falso.pedidos.append(("GET", self.path, dict(self.headers), b""))
        if self.path.startswith("/vt/"):
            mal = {"/vt/ip_addresses/45.33.32.156": 12, "/vt/files/" + "b" * 64: 40}.get(self.path)
            if mal is None:
                self.send_response(404)
                self.end_headers()
                return
            self._resp({"data": {"attributes": {
                "last_analysis_stats": {"malicious": mal, "suspicious": 1, "harmless": 50, "undetected": 10},
                "last_analysis_results": {"MotorA": {"category": "malicious"}, "MotorB": {"category": "harmless"}},
                "reputation": -20, "last_analysis_date": 1765000000, "meaningful_name": "x.exe",
                "type_description": "Win32 EXE"}}})
            return
        if self.path.startswith("/abuse"):
            ip = re.search(r"ipAddress=([^&]+)", self.path).group(1)
            self._resp({"data": {"ipAddress": ip, "abuseConfidenceScore": 97 if ip == "45.33.32.156" else 0,
                                 "totalReports": 310, "countryCode": "NL", "isp": "Hosting X"}})

    def do_POST(self):
        corpo = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _Falso.pedidos.append(("POST", self.path, dict(self.headers), corpo))
        if self.path.startswith("/tf"):
            q = json.loads(corpo)
            self._resp({"query_status": "ok", "data": [{"ioc": q["search_term"], "malware_printable": "Cobalt Strike",
                                                        "confidence_level": 100}]}
                       if q["search_term"] == "45.33.32.156" else {"query_status": "no_result", "data": "nada"})
        elif self.path.startswith("/uh"):
            self._resp({"query_status": "no_results"})
        elif self.path.startswith("/misp/attributes/restSearch"):
            self._resp({"response": {"Attribute": [
                {"type": "ip-dst", "value": "198.51.100.77", "event_id": "9", "Event": {"info": "Campanha X"}},
                {"type": "domain", "value": "Mal.Example.ORG", "event_id": "9", "Event": {"info": "Campanha X"}},
                {"type": "sha256", "value": "A" * 64, "event_id": "9", "Event": {"info": "Campanha X"}},
            ]}})


@pytest.fixture
def falso():
    _Falso.pedidos = []
    srv = HTTPServer(("127.0.0.1", 0), _Falso)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture
def cfg_intel(cfg, tmp_path, falso):
    d = tmp_path / "intel"
    d.mkdir()
    cfg["intel"].update({"intel_dir": str(d), "abuseipdb_chave": "K1", "abusech_chave": "K2",
                         "dominios_internos": ["empresa.com.br"],
                         "urls": {"abuseipdb": falso + "/abuse", "threatfox": falso + "/tf/", "urlhaus": falso + "/uh/"}})
    cfg["_intel_dir"] = d
    return cfg


def _dat(caminho, linhas):
    caminho.write_text("#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.do_notice\n" +
                       "".join("\t".join(l) + "\tT\n" for l in linhas))


# ---------------------------------------------------------------------------------- listas + retroativo
def test_listas_e_correlacao_retroativa(cfg_intel, logs):
    cfg = cfg_intel
    from datetime import datetime, timezone
    agora = datetime.now(timezone.utc).timestamp()
    logs.escrever("conn", sorted([
        conn(agora - 7200, "10.0.0.5", "45.33.32.156", 443, ob=5000),          # saída para futuro C2
        conn(agora - 7100, "203.0.113.9", "10.0.0.9", 22, ob=900, rb=900),       # entrada respondida (baixa conf.)
        conn(agora - 7000, "10.0.0.6", "185.220.101.1", 443),                   # Tor (confiança 40)
        conn(agora - 6900, "10.0.0.7", "8.8.8.8", 53, "udp"),                    # nada a ver
    ], key=lambda r: r["ts"]))
    logs.escrever("dns", [{"ts": agora - 7000, "uid": "D", "id.orig_h": "10.0.0.5", "query": "c2-ruim.top",
                           "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["45.33.32.156"]}])
    Servico(cfg).rodar(ate_alcancar=True)
    _dat(cfg["_intel_dir"] / "ameacas.dat", [
        ("45.33.32.156", "Intel::ADDR", "feodo", "Servidor de comando de botnet"),
        ("203.0.113.0/24", "Intel::SUBNET", "dshield", "Rede atacante"),
        ("185.220.101.1", "Intel::ADDR", "tor-exit", "Saída da rede Tor"),
        ("c2-ruim.top", "Intel::DOMAIN", "threatfox", "ThreatFox: Cobalt Strike"),
    ])
    _dat(cfg["_intel_dir"] / "manual.dat", [("1.2.3.4", "Intel::ADDR", "csirt", "IP do incidente")])
    m = Motor(cfg)
    while m.executar_uma_vez():
        pass
    ind = {(r[0], r[1]): r[2:] for r in _q(cfg, "SELECT valor, fonte, confianca, tipo, expira > now() + interval '6 days' "
                                                 "FROM indicadores")}
    assert ind[("45.33.32.156", "feodo")] == (90, "ADDR", True)
    assert ind[("1.2.3.4", "manual")][:2] == (100, "ADDR")            # manual.dat: fonte manual, confiança 100
    assert ind[("c2-ruim.top", "threatfox")][1] == "DOMAIN"
    al = {(r[0], r[1], r[2]): r[3] for r in _q(cfg, "SELECT regra, host(src), host(dst), severidade FROM alertas")}
    assert al == {("NDR::Intel_Retroativo", "10.0.0.5", "45.33.32.156"): "alta",
                  ("NDR::Intel_Dominio_Retroativo", None, None): "alta"}
    # nada mudou nos arquivos: não reimporta nem realerta
    assert m.intel.sincronizar_listas() == {}
    while m.executar_uma_vez():
        pass
    m.conn.close()
    assert len(_q(cfg, "SELECT id FROM alertas")) == 2


# ---------------------------------------------------------------------------------- consulta e privacidade
def test_consulta_privacidade_cache_e_auditoria(cfg_intel):
    cfg = cfg_intel
    with psycopg.connect(cfg["banco"]["dsn"]) as c:
        from ndr.db import migrar
        migrar(c)
    with psycopg.connect(cfg["banco"]["dsn"], autocommit=True) as c:
        intel = Inteligencia(cfg, c)
        with c.transaction():
            intel.gravar_indicadores(c.cursor(), [("45.33.32.0/24", "SUBNET", "dshield", "Rede atacante", 60)])
        for valor in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "servidor.empresa.com.br", "pc01.local"):
            r = intel.consultar(valor, motivo="teste")
            assert r["externos"] == {} and r["avisos"], valor          # nunca sai
        r = intel.consultar("45.33.32.156", motivo="alerta 123", usuario="ana")
        assert r["locais"][0]["fonte"] == "dshield"                     # achado pela sub-rede
        assert r["externos"]["abuseipdb"]["pontuacao"] == 97 and r["externos"]["threatfox"]["iocs"][0]["malware"]
        assert r["malicioso"] is True
        r2 = intel.consultar("45.33.32.156", motivo="de novo")
        assert "_cache" in r2["externos"]["abuseipdb"]                  # veio do cache
        r3 = intel.consultar("Exemplo-Limpo.com", motivo="teste")
        assert r3["tipo"] == "dominio" and "abuseipdb" not in r3["externos"]
        with pytest.raises(ConsultaNegada):
            intel.consultar("isso não é nada", motivo="x")
        aud = c.execute("SELECT provedor, valor, motivo, usuario, sucesso FROM consultas_externas ORDER BY id").fetchall()
    enviados = " ".join(p[1] + p[3].decode(errors="ignore") for p in _Falso.pedidos)
    for interno in ("10.0.0.5", "192.168.1.1", "empresa.com.br", "pc01.local"):
        assert interno not in enviados
    assert ("abuseipdb", "45.33.32.156", "alerta 123", "ana", True) in aud
    assert len([a for a in aud if a[1] == "45.33.32.156"]) == 3        # 3 provedores, 1 vez cada (cache)
    assert all(p[2].get("Key") == "K1" for p in _Falso.pedidos if p[1].startswith("/abuse"))


def test_modo_desligado_e_cota(cfg_intel):
    cfg = cfg_intel
    with psycopg.connect(cfg["banco"]["dsn"], autocommit=True) as c:
        from ndr.db import migrar
        migrar(c)
        cfg["intel"]["consulta_externa"] = "desligada"
        r = Inteligencia(cfg, c).consultar("45.33.32.156", motivo="x")
        assert r["externos"] == {} and "desligada" in r["avisos"][0]
        cfg["intel"]["consulta_externa"] = "manual"
        cfg["intel"]["limite_diario"] = 1
        Inteligencia(cfg, c).consultar("45.33.32.156", motivo="x")
        r = Inteligencia(cfg, c).consultar("45.33.32.157", motivo="x")
        assert any("limite diário" in a for a in r["avisos"])


def test_enriquecimento_automatico(cfg_intel, logs):
    cfg = cfg_intel
    cfg["intel"]["consulta_externa"] = "automatica"
    logs.escrever("notice", [{"ts": T0, "note": "Intel::Notice", "src": "10.0.0.5", "dst": "45.33.32.156",
                              "severidade": "critica"},
                             {"ts": T0, "note": "Alertas::Telnet_Em_Uso", "src": "10.0.0.5", "dst": "10.0.0.9",
                              "severidade": "media"}])
    Servico(cfg).rodar(ate_alcancar=True)
    m = Motor(cfg)
    while m.executar_uma_vez():
        pass
    m.conn.close()
    enr = dict(_q(cfg, "SELECT regra, enriquecimento FROM alertas"))
    assert enr["Alertas::Telnet_Em_Uso"] is None                       # média: não consulta
    e = enr["Intel::Notice"]["45.33.32.156"]
    assert e["malicioso"] and e["externos"]["abuseipdb"]["pontuacao"] == 97 and "10.0.0.5" not in enr["Intel::Notice"]


# ---------------------------------------------------------------------------------- MISP
def test_misp(cfg_intel, logs, falso):
    cfg = cfg_intel
    from datetime import datetime, timezone
    agora = datetime.now(timezone.utc).timestamp()
    cfg["intel"]["misp"].update({"ativo": True, "url": falso + "/misp", "chave": "MK"})
    logs.escrever("conn", [conn(agora - 3 * 3600, "10.0.0.5", "198.51.100.77", 8443, ob=1000),
                           conn(agora - 2 * 3600, "10.0.0.5", "198.51.100.77", 8443, ob=1000),
                           conn(agora, "10.0.0.5", "1.1.1.1", 443)])
    Servico(cfg).rodar(ate_alcancar=True)
    m = Motor(cfg)
    while m.executar_uma_vez():
        pass
    m.conn.close()
    ind = {r[0]: r[1:] for r in _q(cfg, "SELECT valor, tipo, confianca, descricao FROM indicadores WHERE fonte = 'misp'")}
    assert ind["198.51.100.77"][:2] == ("ADDR", 80) and ind["mal.example.org"][0] == "DOMAIN"
    assert ind["a" * 64][0] == "FILE_HASH" and "Campanha X" in ind["198.51.100.77"][2]
    assert [p for p in _Falso.pedidos if p[1].startswith("/misp")][0][2]["Authorization"] == "MK"
    regras = {r[0] for r in _q(cfg, "SELECT regra FROM alertas WHERE host(dst) = '198.51.100.77'")}
    assert regras == {"NDR::Intel_Retroativo"}           # contatos de antes da importação
    # contato novo, depois que o indicador já está no banco: o motor pega na análise da hora
    logs.escrever("conn", [conn(agora + 3600, "10.0.0.8", "198.51.100.77", 8443, ob=1000),
                           conn(agora + 7200, "10.0.0.5", "1.1.1.1", 443)])
    Servico(cfg).rodar(ate_alcancar=True)
    m = Motor(cfg)
    while m.executar_uma_vez():
        pass
    m.conn.close()
    novo = _q(cfg, "SELECT regra, host(src), severidade FROM alertas WHERE regra = 'NDR::Intel_Contato'")
    assert novo == [("NDR::Intel_Contato", "10.0.0.8", "alta")]


# ---------------------------------------------------------------------------------- VirusTotal
def test_virustotal_consulta_cota_e_hash(cfg_intel, logs, falso):
    cfg = cfg_intel
    cfg["intel"].update({"virustotal_chave": "VK", "abuseipdb_chave": "", "abusech_chave": "",
                         "virustotal_por_minuto": 3})
    cfg["intel"]["urls"]["virustotal"] = falso + "/vt/"
    with psycopg.connect(cfg["banco"]["dsn"], autocommit=True) as c:
        from ndr.db import migrar
        migrar(c)
        intel = Inteligencia(cfg, c)
        r = intel.consultar("45.33.32.156", motivo="teste")
        vt = r["externos"]["virustotal"]
        assert vt["deteccoes"] == 12 and vt["motores"] == 73 and vt["malicioso"] and r["malicioso"]
        assert vt["detectado_por"] == ["MotorA"] and vt["link"].endswith("/ip-address/45.33.32.156")
        r = intel.consultar("c" * 64, motivo="teste")                       # hash desconhecido: 404, não é erro
        assert r["externos"]["virustotal"] == {**r["externos"]["virustotal"], "encontrado": False, "malicioso": False}
        assert intel.consultar("10.0.0.5", motivo="teste")["externos"] == {}  # interno nunca sai
        intel.consultar("exemplo-limpo.com", motivo="teste")                # 3ª consulta no minuto
        r = intel.consultar("45.33.32.157", motivo="teste")
        assert r["adiado"] and any("por minuto" in a for a in r["avisos"]) and "virustotal" not in r["externos"]
    assert all({k.lower(): v for k, v in p[2].items()}.get("x-apikey") == "VK" for p in _Falso.pedidos if p[1].startswith("/vt/"))


def test_virustotal_enriquece_hash_de_executavel(cfg_intel, logs, falso):
    cfg = cfg_intel
    cfg["intel"].update({"virustotal_chave": "VK", "abuseipdb_chave": "", "abusech_chave": "",
                         "consulta_externa": "automatica"})
    cfg["intel"]["urls"]["virustotal"] = falso + "/vt/"
    h = "b" * 64
    logs.escrever("notice", [{"ts": T0, "note": "Alertas::Executavel_Baixado", "src": "45.33.32.200",
                              "dst": "10.0.0.5", "severidade": "media",
                              "sub": f"sha256={h} sha1={'d' * 40} md5={'e' * 32}"}])
    Servico(cfg).rodar(ate_alcancar=True)
    m = Motor(cfg)
    while m.executar_uma_vez():
        pass
    m.conn.close()
    enr = dict(_q(cfg, "SELECT regra, enriquecimento FROM alertas"))["Alertas::Executavel_Baixado"]
    assert list(enr) == [h]                                  # média: só o hash, não o IP; sha256 preferido
    assert enr[h]["malicioso"] and enr[h]["externos"]["virustotal"]["deteccoes"] == 40
    assert enr[h]["externos"]["virustotal"]["nome"] == "x.exe"
