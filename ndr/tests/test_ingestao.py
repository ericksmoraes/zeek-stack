"""Ingestão completa no PostgreSQL: fluxos, ativos, domínios, alertas e exatamente-uma-vez."""
from datetime import datetime, timezone

import psycopg

from conftest import conn, ts
from ndr.servico import Servico


def _q(dsn, sql, *a):
    with psycopg.connect(dsn) as c:
        return c.execute(sql, a).fetchall()


def _dados_basicos(logs, t):
    logs.escrever("conn", [
        conn(t, "10.0.0.5", "8.8.8.8", 53, "udp", "dns", ob=40, rb=120),
        conn(t + 10, "10.0.0.5", "8.8.8.8", 53, "udp", "dns", ob=40, rb=80),
        conn(t + 20, "10.0.0.5", "10.0.0.9", 445, servico="smb", ob=1000, rb=5000),
        conn(t + 30, "203.0.113.7", "10.0.0.9", 3389, estado="S0", ob=0, rb=0),
        conn(t + 3700, "10.0.0.5", "8.8.8.8", 53, "udp", "dns"),          # outra hora
    ])
    logs.escrever("dhcp", [{"ts": t, "uid": "D1", "client_addr": "10.0.0.5", "assigned_addr": "10.0.0.5",
                            "mac": "aa:bb:cc:dd:ee:05", "host_name": "NB-JOAO"}])
    logs.escrever("dns", [
        {"ts": t, "uid": "N1", "id.orig_h": "10.0.0.5", "query": "Exemplo.COM.", "qtype_name": "A",
         "rcode_name": "NOERROR", "answers": ["93.184.216.34"]},
        {"ts": t + 1, "uid": "N2", "id.orig_h": "10.0.0.5", "query": "naoexiste.exemplo.com", "qtype_name": "A",
         "rcode_name": "NXDOMAIN"},
        {"ts": t + 2, "uid": "N3", "id.orig_h": "10.0.0.5", "query": "9.0.0.10.in-addr.arpa",
         "qtype_name": "PTR", "rcode_name": "NOERROR", "answers": ["srv-arquivos.empresa.local"]},
        {"ts": t + 3, "uid": "N4", "id.orig_h": "10.0.0.5", "query": "srv-errado.empresa.local",
         "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["10.0.0.5"]},
    ])
    logs.escrever("software", [{"ts": t, "host": "10.0.0.5", "software_type": "HTTP::BROWSER", "name": "Chrome",
                                "version.major": 120, "unparsed_version":
                                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"}])
    logs.escrever("notice", [
        {"ts": t + 40, "note": "Alertas::Varredura_Vertical", "msg": "203.0.113.7 varreu 40 portas",
         "src": "203.0.113.7", "dst": "10.0.0.9", "severidade": "alta", "categoria": "varredura-externa"},
        {"ts": t + 400, "note": "Alertas::Varredura_Vertical", "msg": "203.0.113.7 varreu 60 portas",
         "src": "203.0.113.7", "dst": "10.0.0.9", "severidade": "alta", "categoria": "varredura-externa"},
        {"ts": t + 500, "note": "Intel::Notice", "msg": "IP em lista de ameaças", "src": "10.0.0.5",
         "dst": "198.51.100.1", "uid": "CX1", "severidade": "critica"},
    ])


def test_ingestao_completa(cfg, logs):
    t = ts("2026-12-01 10:00:00")
    _dados_basicos(logs, t)
    Servico(cfg).rodar(ate_alcancar=True)
    dsn = cfg["banco"]["dsn"]

    fl = _q(dsn, "SELECT host(src), host(dst), dport, proto, servico, conexoes, falhas, bytes_env, bytes_rec "
                 "FROM fluxos_hora WHERE hora = %s ORDER BY 1, 2", datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
    assert ("10.0.0.5", "8.8.8.8", 53, "udp", "dns", 2, 0, 80, 200) in fl
    assert ("203.0.113.7", "10.0.0.9", 3389, "tcp", None, 1, 1, 0, 0) in fl
    assert _q(dsn, "SELECT sum(conexoes) FROM fluxos_hora")[0][0] == 5

    a = dict((r[0], r[1:]) for r in _q(dsn, "SELECT host(ip), mac::text, hostname, hostname_fonte, so, so_fonte, "
                                            "servicos FROM ativos"))
    assert set(a) == {"10.0.0.5", "10.0.0.9"}          # IP externo não vira ativo
    assert a["10.0.0.5"][:5] == ("aa:bb:cc:dd:ee:05", "NB-JOAO", "dhcp", None, None)   # 1 User-Agent só não basta
    assert a["10.0.0.9"][1:3] == ("srv-arquivos.empresa.local", "dns_ptr")
    assert a["10.0.0.9"][5]["445/tcp"]["servico"] == "smb"
    assert "3389/tcp" not in a["10.0.0.9"][5]          # SYN sem resposta não é serviço

    d = dict((r[0], r[1:]) for r in _q(dsn, "SELECT nome, consultas, nxdomain FROM dominios"))
    assert d["exemplo.com"] == (1, 0) and d["naoexiste.exemplo.com"] == (1, 1)
    assert not any(n.endswith(".arpa") for n in d)

    al = _q(dsn, "SELECT regra, severidade, contagem, host(src), host(dst), jsonb_array_length(evidencias), "
                 "descricao FROM alertas ORDER BY regra")
    assert al[0] == ("Alertas::Varredura_Vertical", "alta", 2, "203.0.113.7", "10.0.0.9", 2,
                     "203.0.113.7 varreu 60 portas")
    assert al[1][:3] == ("Intel::Notice", "critica", 1)
    assert _q(dsn, "SELECT sum(eventos) FROM ingestao")[0][0] == 5 + 1 + 4 + 1 + 3


def test_exatamente_uma_vez_apos_reinicio(cfg, logs):
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", [conn(t + i, "10.0.0.5", "1.1.1.1", 443, ob=10, rb=10) for i in range(5000)])
    cfg["ingestao"]["lote"] = 700
    s = Servico(cfg)
    s.ciclo(); s.ciclo(); s.gravar()       # grava 1400 linhas
    s.ciclo()                              # lê mais 700 e "cai" antes de gravar
    s.conn.close()
    Servico(cfg).rodar(ate_alcancar=True)
    dsn = cfg["banco"]["dsn"]
    assert _q(dsn, "SELECT sum(conexoes), sum(bytes_env) FROM fluxos_hora")[0] == (5000, 50000)
    assert _q(dsn, "SELECT conexoes FROM ativos")[0][0] == 5000
    # nova execução sem dados novos não reprocessa
    Servico(cfg).rodar(ate_alcancar=True)
    assert _q(dsn, "SELECT sum(conexoes) FROM fluxos_hora")[0][0] == 5000


def test_alerta_encerrado_nao_absorve_recorrencia(cfg, logs):
    t = ts("2026-12-01 10:00:00")
    n = {"note": "Alertas::Telnet_Em_Uso", "src": "10.0.0.5", "dst": "10.0.0.9", "p": 23, "severidade": "media"}
    logs.escrever("notice", [{**n, "ts": t}])
    Servico(cfg).rodar(ate_alcancar=True)
    dsn = cfg["banco"]["dsn"]
    with psycopg.connect(dsn) as c:
        c.execute("UPDATE alertas SET status = 'encerrado'")
    logs.escrever("notice", [{**n, "ts": t + 60}])
    Servico(cfg).rodar(ate_alcancar=True)
    assert _q(dsn, "SELECT status, contagem FROM alertas ORDER BY id") == [("encerrado", 1), ("novo", 1)]


def test_importacao_historica(cfg, logs):
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", [conn(t, "10.0.0.5", "1.1.1.1", 443)])
    logs.rotacionar("conn", datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
    logs.escrever("conn", [conn(t + 3600, "10.0.0.5", "1.1.1.1", 443)])
    from datetime import date
    Servico(cfg).importar(date(2026, 11, 30))
    assert _q(cfg["banco"]["dsn"], "SELECT count(*), sum(conexoes) FROM fluxos_hora")[0] == (2, 2)


def test_so_por_votacao(cfg, logs):
    """User-Agent falso (ferramenta/malware) não troca o SO; navegador real e SSH votam; manual prevalece."""
    import time as _t
    from ndr.servico import Servico
    agora = _t.time()
    def sw(host, tipo, nome, texto, maj=None, mi=None):
        r = {"ts": agora, "host": host, "software_type": tipo, "name": nome, "unparsed_version": texto}
        if maj is not None:
            r["version.major"], r["version.minor"] = maj, mi
        return r
    win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    regs = [sw("10.0.0.5", "HTTP::BROWSER", "Chrome", win) for _ in range(6)]
    regs += [sw("10.0.0.5", "HTTP::BROWSER", "MSIE", "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)") for _ in range(40)]
    regs += [sw("10.0.0.6", "SSH::SERVER", "OpenSSH", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")]
    regs += [sw("10.0.0.7", "HTTP::BROWSER", "Chrome", win)]                       # 1 voto só: pouco
    regs += [sw("10.0.0.8", "HTTP::BROWSER", "Chrome", win) for _ in range(5)]
    regs += [sw("10.0.0.8", "HTTP::BROWSER", "Firefox",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0") for _ in range(5)]
    regs += [sw("10.0.0.8", "HTTP::BROWSER", "Firefox",
                "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0") for _ in range(5)]
    logs.escrever("software", regs)
    s = Servico(cfg)
    s.rodar(ate_alcancar=True)
    with psycopg.connect(cfg["banco"]["dsn"]) as c:
        so = {r[0]: r[1:] for r in c.execute("SELECT host(ip), so, so_fonte, so_confianca FROM ativos")}
        assert so["10.0.0.5"] == ("Windows 10/11", "user-agent", "media")
        assert so["10.0.0.6"][0] == "Linux (Ubuntu)" and so["10.0.0.6"][1] == "ssh"
        assert so["10.0.0.7"][0] is None
        assert so["10.0.0.8"][0].startswith("vários sistemas")
        c.execute("UPDATE ativos SET so = 'FreeBSD 14', so_fonte = 'manual', so_confianca = 'manual' WHERE ip = '10.0.0.5'")
        c.commit()
    logs.escrever("software", [sw("10.0.0.5", "HTTP::BROWSER", "Chrome", win) for _ in range(5)])
    s = Servico(cfg)
    s.rodar(ate_alcancar=True)
    with psycopg.connect(cfg["banco"]["dsn"]) as c:
        assert c.execute("SELECT so FROM ativos WHERE ip = '10.0.0.5'").fetchone()[0] == "FreeBSD 14"
