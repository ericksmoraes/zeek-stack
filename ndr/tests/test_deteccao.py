"""Engine de detecção: cada cenário tem o caso malicioso e o controle que NÃO deve alertar."""
import random

import psycopg
import pytest

from conftest import conn, ts
from ndr.motor import Motor
from ndr.servico import Servico

T0 = ts("2026-12-01 00:00:00")
DIA = 86400


def _alertas(cfg, regra=None):
    with psycopg.connect(cfg["banco"]["dsn"]) as c:
        sql = ("SELECT regra, host(src), host(dst), porta, severidade, contagem, evidencias, descricao "
               "FROM alertas WHERE origem = 'ndr'")
        args = ()
        if regra:
            sql += " AND regra = %s"
            args = (regra,)
        return c.execute(sql + " ORDER BY id", args).fetchall()


def _rodar(cfg):
    Servico(cfg).rodar(ate_alcancar=True)


# ---------------------------------------------------------------------------------- beaconing
def test_beaconing(cfg, logs):
    rnd = random.Random(7)
    regs, ssl = [], []
    for i in range(130):                                        # implante: a cada 60 s ± 2 s, ~2 h
        t = T0 + i * 60 + rnd.uniform(-2, 2)
        regs.append(conn(t, "10.0.0.5", "45.33.32.156", 443, ob=512 + rnd.randint(-8, 8), uid=f"B{i}"))
        if i == 3:
            ssl.append({"ts": t, "uid": f"B{i}", "id.orig_h": "10.0.0.5", "id.resp_h": "45.33.32.156",
                        "id.resp_p": 443, "server_name": "cdn-update-check.xyz"})
    for i in range(300):                                        # navegação normal: irregular
        t = T0 + rnd.uniform(0, 7800)
        regs.append(conn(t, "10.0.0.6", f"52.10.{rnd.randint(0, 3)}.{rnd.randint(1, 4)}", 443,
                         ob=rnd.randint(100, 90000)))
    for h in range(6):                                          # antivírus: 6 máquinas, mesmo destino
        for i in range(130):
            regs.append(conn(T0 + i * 60 + h, f"10.0.1.{h + 1}", "23.1.1.1", 443, ob=300))
    for i in range(130):                                        # NTP periódico: porta ignorada
        regs.append(conn(T0 + i * 60, "10.0.0.8", "200.160.7.186", 123, "udp", ob=48))
    for i in range(130):                                        # telemetria web (cdnjs): domínio ignorado
        t = T0 + i * 60
        regs.append(conn(t, "10.0.0.7", "104.17.24.14", 443, ob=400, uid=f"C{i}"))
        if i == 3:
            ssl.append({"ts": t, "uid": f"C{i}", "id.orig_h": "10.0.0.7", "id.resp_h": "104.17.24.14",
                        "id.resp_p": 443, "server_name": "cdnjs.cloudflare.com"})
    regs.sort(key=lambda r: r["ts"])
    regs.append(conn(T0 + 9000, "10.0.0.99", "8.8.8.8", 443))   # avança o relógio do log
    logs.escrever("conn", regs)
    logs.escrever("ssl", ssl)
    _rodar(cfg)
    al = _alertas(cfg, "NDR::Beaconing")
    assert [(a[1], a[2], a[3]) for a in al] == [("10.0.0.5", "45.33.32.156", 443)]
    ev = al[0][6][0]
    assert ev["destino_nome"] == "cdn-update-check.xyz" and 55 <= ev["intervalo_mediano_s"] <= 65
    assert al[0][4] in ("alta", "media")
    with psycopg.connect(cfg["banco"]["dsn"]) as c:
        nome, mitre, rec = c.execute("SELECT nome, mitre, recomendacao FROM alertas WHERE regra = %s",
                                     ("NDR::Beaconing",)).fetchone()
    assert nome.startswith("Beaconing") and mitre[0]["tecnica_id"] == "T1071" and rec


# ---------------------------------------------------------------------------------- lateral
def _base_lateral(dias=9):
    regs = []
    for d in range(dias):
        t = T0 + d * DIA + 3600
        regs.append(conn(t, "10.0.0.5", "10.0.0.9", 445, servico="smb"))
        for c in range(12):                         # 10.0.0.9 e 10.0.0.10 têm muitos clientes: servidores
            regs.append(conn(t + c, f"10.0.2.{c + 1}", "10.0.0.9", 443))
            regs.append(conn(t + c, f"10.0.2.{c + 1}", "10.0.0.10", 1433))
    return regs


def test_lateral(cfg, logs):
    cfg["deteccao"]["aprendizado_dias"] = 7
    cfg["deteccao"]["hosts_admin"] = ["10.0.0.30/32"]
    regs = _base_lateral()
    regs.append(conn(T0 + 1 * DIA, "10.0.0.5", "10.0.0.21", 3389))          # durante o aprendizado
    dia8 = T0 + 8 * DIA + 7200
    regs.append(conn(dia8, "10.0.0.5", "10.0.0.20", 3389))                  # RDP novo: alerta
    regs.append(conn(dia8 + 1, "10.0.0.30", "10.0.0.20", 3389))             # admin: não alerta
    regs.append(conn(dia8 + 2, "10.0.0.5", "10.0.0.22", 445, estado="REJ"))  # recusada: não conta
    regs.append(conn(dia8 + 3, "10.0.0.9", "10.0.0.10", 1433))               # servidor -> servidor
    regs.append(conn(dia8 + 4, "10.0.0.5", "10.0.0.9", 445))                 # par já conhecido
    regs.append(conn(dia8 + 5, "10.0.0.9", "10.0.0.10", 7680))               # Delivery Optimization: ignorada
    regs.append(conn(dia8 + 6, "10.0.0.6", "10.0.0.9", 445))                 # SMB cliente -> servidor: normal, não alerta
    regs.append(conn(dia8 + 7, "10.0.0.6", "10.0.0.25", 445))                # SMB cliente -> estação: alerta (propagação)
    regs.sort(key=lambda r: r["ts"])
    logs.escrever("conn", regs)
    _rodar(cfg)
    al = {(a[0], a[1], a[2], a[3]): a[4] for a in _alertas(cfg)}
    assert al == {
        ("NDR::Lateral_Porta_Administrativa_Nova", "10.0.0.5", "10.0.0.20", 3389): "alta",
        ("NDR::Lateral_Porta_Administrativa_Nova", "10.0.0.6", "10.0.0.25", 445): "media",
        ("NDR::Lateral_Entre_Servidores_Nova", "10.0.0.9", "10.0.0.10", 1433): "baixa",
    }


# ---------------------------------------------------------------------------------- ransomware
def _smb(t, src, dst, acao, nome, path=r"\\srv\dados", prev=None):
    r = {"ts": t, "uid": "S1", "id.orig_h": src, "id.orig_p": 50000, "id.resp_h": dst, "id.resp_p": 445,
         "action": f"SMB::{acao}", "path": path, "name": nome}
    if prev:
        r["prev_name"] = prev
    return r


def test_ransomware(cfg, logs):
    regs = []
    for i in range(30):                                         # criptografando: .docx -> .lockbit
        regs.append(_smb(T0 + i, "10.0.0.7", "10.0.0.9", "FILE_RENAME", f"fin\\rel{i}.docx.lockbit",
                         prev=f"fin\\rel{i}.docx"))
    for i in range(12):                                         # nota de resgate em 12 pastas
        regs.append(_smb(T0 + 40 + i, "10.0.0.7", "10.0.0.9", "FILE_OPEN", f"pasta{i}\\README_DECRYPT.txt"))
    for i in range(25):                                         # Office salvando: .tmp -> .docx (normal)
        regs.append(_smb(T0 + i, "10.0.0.8", "10.0.0.9", "FILE_RENAME", f"doc{i}.docx", prev=f"~WRL{i}.tmp"))
    for i, srv in enumerate(["10.0.0.9", "10.0.0.10", "10.0.0.11"] * 12):   # apagando em 3 servidores
        regs.append(_smb(T0 + 100 + i, "10.0.0.12", srv, "FILE_DELETE", f"arq{i}.xlsx"))
    regs.sort(key=lambda r: r["ts"])
    logs.escrever("smb_files", regs)
    _rodar(cfg)
    al = {(a[0], a[1]): a for a in _alertas(cfg)}
    assert set(al) == {("NDR::Ransomware_Renomeacao_Em_Massa", "10.0.0.7"),
                       ("NDR::Ransomware_Nota_De_Resgate", "10.0.0.7"),
                       ("NDR::Ransomware_Propagacao_SMB", "10.0.0.12")}
    ren = al[("NDR::Ransomware_Renomeacao_Em_Massa", "10.0.0.7")]
    assert ren[4] == "critica" and ren[6][0]["extensao"] == ".lockbit" and ren[2] == "10.0.0.9"


# ---------------------------------------------------------------------------------- ssh
def _ssh(t, src, dst, ok, tent=1):
    return {"ts": t, "uid": "SSH1", "id.orig_h": src, "id.orig_p": 40000, "id.resp_h": dst, "id.resp_p": 22,
            "auth_success": ok, "auth_attempts": tent, "client": "SSH-2.0-libssh2_1.10",
            "server": "SSH-2.0-OpenSSH_9.6"}


def test_ssh(cfg, logs):
    regs = [_ssh(T0 + i * 10, "91.240.118.9", "10.0.0.9", False, 1) for i in range(25)]
    regs.append(_ssh(T0 + 400, "91.240.118.9", "10.0.0.9", True, 3))      # entrou depois da força bruta
    regs.append(_ssh(T0 + 500, "185.1.1.1", "10.0.0.9", True, 1))         # login externo aceito
    regs.append(_ssh(T0 + 600, "10.0.0.5", "203.0.113.50", True, 1))      # saída para a internet
    regs.append(_ssh(T0 + 700, "10.0.0.5", "10.0.0.9", True, 1))          # interno: normal
    regs.extend(_ssh(T0 + 800 + i, "10.0.0.6", "10.0.0.9", False, 1) for i in range(5))  # erros normais
    logs.escrever("ssh", regs)
    _rodar(cfg)
    al = {(a[0], a[1], a[2]): a[4] for a in _alertas(cfg)}
    assert al == {
        ("NDR::SSH_Forca_Bruta", "91.240.118.9", "10.0.0.9"): "alta",
        ("NDR::SSH_Forca_Bruta_Sucesso", "91.240.118.9", "10.0.0.9"): "critica",
        ("NDR::SSH_Login_Externo", "185.1.1.1", "10.0.0.9"): "alta",
        ("NDR::SSH_Saida_Internet", "10.0.0.5", "203.0.113.50"): "baixa",
    }


# ---------------------------------------------------------------------------------- baseline / anomalias
@pytest.fixture
def cenario_anomalias(cfg, logs):
    cfg["deteccao"]["aprendizado_dias"] = 3
    cfg["deteccao"]["anomalias"].update({"min_horas_historico": 24, "min_bytes_env_ext": 500_000_000,
                                         "min_destinos": 100, "min_dns": 500, "servidor_destinos_novos": 15})
    rnd = random.Random(3)
    regs = []
    horas = 4 * 24
    for h in range(horas):
        t = T0 + h * 3600
        # 10.0.0.5: uso normal de internet (~20 MB/h)
        for i in range(10):
            regs.append(conn(t + i, "10.0.0.5", f"52.10.0.{i}", 443, ob=2_000_000, rb=10_000_000))
        # 10.0.0.6: fala com ~5 máquinas e faz ~50 consultas DNS por hora
        for i in range(5):
            regs.append(conn(t + 100 + i, "10.0.0.6", f"10.0.3.{i + 1}", 445))
        for i in range(50):
            regs.append(conn(t + 200 + i, "10.0.0.6", "10.0.0.2", 53, "udp", "dns", ob=40, rb=100))
        # 10.0.0.9: servidor (12 clientes) que só acessa a internet em 443 de 3 destinos
        for c in range(12):
            regs.append(conn(t + 300 + c, f"10.0.2.{c + 1}", "10.0.0.9", 443))
        for i in range(3):
            regs.append(conn(t + 400 + i, "10.0.0.9", f"20.0.0.{i + 1}", 443, ob=5000))
    ult = T0 + horas * 3600                                   # hora anômala
    for i in range(10):
        regs.append(conn(ult + i, "10.0.0.5", "185.99.99.99", 443, ob=300_000_000, rb=1000))   # 3 GB
    for i in range(400):
        regs.append(conn(ult + 50 + i / 10, "10.0.0.6", f"10.0.{4 + i // 250}.{i % 250 + 1}", 445, estado="REJ"))
    for i in range(2000):
        regs.append(conn(ult + 100 + i / 100, "10.0.0.6", "10.0.0.2", 53, "udp", "dns", ob=40, rb=100))
    for i in range(5):
        regs.append(conn(ult + 200 + i, "10.0.0.9", "45.9.9.9", 4444, ob=50_000))
    for i in range(20):
        regs.append(conn(ult + 300 + i, "10.0.0.9", f"77.1.1.{i + 1}", 443, ob=1000))
    regs.append(conn(ult + 2 * 3600, "10.0.0.99", "1.1.1.1", 443))   # fecha a hora anômala
    regs.sort(key=lambda r: r["ts"])
    logs.escrever("conn", regs)
    _rodar(cfg)
    m = Motor(cfg)
    while m.executar_uma_vez():
        pass
    m.conn.close()
    return cfg


def test_anomalias(cenario_anomalias):
    al = {(a[0], a[1]): a for a in _alertas(cenario_anomalias) if a[0].startswith("NDR::Anomalia")}
    assert set(al) == {
        ("NDR::Anomalia_Volume_Envio", "10.0.0.5"),
        ("NDR::Anomalia_Conexoes_Em_Massa", "10.0.0.6"),
        ("NDR::Anomalia_DNS_Excessivo", "10.0.0.6"),
        ("NDR::Anomalia_Servidor_Porta_Nova", "10.0.0.9"),
        ("NDR::Anomalia_Servidor_Destinos_Novos", "10.0.0.9"),
    }
    vol = al[("NDR::Anomalia_Volume_Envio", "10.0.0.5")]
    assert vol[4] == "alta" and vol[6][0]["bytes_enviados"] == 3_000_000_000
    porta = al[("NDR::Anomalia_Servidor_Porta_Nova", "10.0.0.9")]
    assert porta[3] == 4444 and porta[2] == "45.9.9.9"


def test_motor_idempotente_e_risco(cenario_anomalias):
    cfg = cenario_anomalias
    antes = len(_alertas(cfg))
    m = Motor(cfg)
    assert m.executar_uma_vez() == 0          # nada pendente: não reanalisa
    m.conn.close()
    assert len(_alertas(cfg)) == antes
    with psycopg.connect(cfg["banco"]["dsn"]) as c:
        risco = dict(c.execute("SELECT host(ip), risco FROM ativos WHERE risco > 0").fetchall())
        horas = c.execute("SELECT count(DISTINCT hora) FROM host_hora").fetchone()[0]
    assert horas == 4 * 24 + 1
    assert risco["10.0.0.6"] > 0 and risco["10.0.0.5"] > 0 and "10.0.0.2" not in risco


def test_correlacao(cfg, logs):
    t = T0
    logs.escrever("notice", [
        {"ts": t, "note": "Alertas::Varredura_Horizontal", "src": "10.0.0.5", "severidade": "alta"},
        {"ts": t + 60, "note": "Alertas::Credencial_Texto_Claro", "src": "10.0.0.5", "dst": "10.0.0.9",
         "severidade": "media"},
        {"ts": t + 120, "note": "Intel::Notice", "src": "10.0.0.5", "dst": "45.1.1.1", "severidade": "critica"},
        {"ts": t + 130, "note": "Alertas::Telnet_Em_Uso", "src": "10.0.0.6", "dst": "10.0.0.9",
         "severidade": "media"},
    ])
    logs.escrever("conn", [conn(t, "10.0.0.5", "1.1.1.1", 443), conn(t + 3 * 3600, "10.0.0.5", "1.1.1.1", 443)])
    _rodar(cfg)
    m = Motor(cfg)
    while m.executar_uma_vez():
        pass
    m.conn.close()
    cor = _alertas(cfg, "NDR::Correlacao_Multiplas_Deteccoes")
    assert [(a[1], a[4]) for a in cor] == [("10.0.0.5", "critica")]
    assert len(cor[0][6][0]["regras"]) == 3
