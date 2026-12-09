"""Gera um conjunto de dados de demonstração (3 dias até agora) e roda ingestor + motor.

Uso (banco vazio):  python3 tests/dados_demo.py /tmp/demo postgresql://...
Serve para testar a console e a interface com dados realistas e todos os tipos de detecção.
"""
import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ndr.config import PADRAO, _mesclar  # noqa: E402
from ndr.motor import Motor  # noqa: E402
from ndr.servico import Servico  # noqa: E402

base = Path(sys.argv[1])
dsn = sys.argv[2]
rnd = random.Random(42)
agora = time.time()
T0 = agora - 3 * 86400
(base / "logs" / "current").mkdir(parents=True, exist_ok=True)
(base / "intel").mkdir(parents=True, exist_ok=True)
EXT = ["8.8.8.8", "1.1.1.1", "142.250.79.14", "13.107.42.14", "52.96.164.82", "104.18.32.7", "151.101.1.69",
       "31.13.85.36", "185.199.108.153", "200.147.67.142", "23.215.0.136", "20.42.65.92", "35.186.224.25"]
HOSTS = [f"10.100.20.{i}" for i in range(10, 40)]
SERV = {"10.100.1.10": "DC01", "10.100.1.20": "FS01", "10.100.1.30": "SQL01"}
regs = {k: [] for k in ("conn", "dns", "dhcp", "notice", "smb_files", "ssh", "ssl", "software")}
uid = 0


def c(t, o, d, p, proto="tcp", svc=None, st="SF", ob=500, rb=4000):
    global uid
    uid += 1
    r = {"ts": t, "uid": f"C{uid}", "id.orig_h": o, "id.orig_p": rnd.randint(40000, 60000), "id.resp_h": d,
         "id.resp_p": p, "proto": proto, "conn_state": st, "duration": rnd.uniform(0.1, 30), "orig_bytes": ob,
         "resp_bytes": rb, "orig_pkts": 5, "resp_pkts": 5 if st == "SF" else 0}
    if svc:
        r["service"] = svc
    regs["conn"].append(r)
    return r


for i, h in enumerate(HOSTS):
    regs["dhcp"].append({"ts": T0 + i, "uid": f"D{i}", "assigned_addr": h, "client_addr": h,
                         "mac": f"3c:18:a0:15:{i:02x}:01", "host_name": f"NB-{i:03d}"})
    regs["software"].append({"ts": T0 + i, "host": h, "software_type": "HTTP::BROWSER", "name": "Chrome",
                             "version.major": 120, "unparsed_version": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
for ip, nome in SERV.items():
    regs["dns"].append({"ts": T0, "uid": "DP", "id.orig_h": HOSTS[0], "query": ".".join(reversed(ip.split("."))) +
                        ".in-addr.arpa", "qtype_name": "PTR", "rcode_name": "NOERROR",
                        "answers": [nome.lower() + ".empresa.local"]})
hora = 0
while T0 + hora * 3600 < agora - 600:
    t = T0 + hora * 3600
    for h in HOSTS:
        for _ in range(rnd.randint(3, 8)):
            d = rnd.choice(EXT)
            c(t + rnd.uniform(0, 3500), h, d, rnd.choice([443, 443, 443, 80]), svc="ssl", ob=rnd.randint(500, 90000),
              rb=rnd.randint(5000, 900000))
        c(t + rnd.uniform(0, 3500), h, "10.100.1.10", 53, "udp", "dns", ob=60, rb=120)
        c(t + rnd.uniform(0, 3500), h, "10.100.1.20", 445, svc="smb", ob=20000, rb=200000)
        c(t + rnd.uniform(0, 3500), h, "10.100.1.30", 1433, ob=3000, rb=30000)
        c(t + rnd.uniform(0, 3500), h, "10.100.1.10", 88, svc="krb", ob=1500, rb=1500)
    for s in SERV:
        c(t + rnd.uniform(0, 3500), s, "13.107.42.14", 443, svc="ssl", ob=5000, rb=50000)
    for _ in range(40):                                                 # ruído da internet batendo no firewall
        c(t + rnd.uniform(0, 3500), f"45.{rnd.randint(1, 200)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}",
          "10.100.1.20", rnd.choice([22, 3389, 445, 23]), st="S0", ob=0, rb=0)
    hora += 1
ultimo = T0 + (hora - 1) * 3600
# beaconing nas últimas 3 h
for i in range(170):
    t = agora - 3 * 3600 + i * 60 + rnd.uniform(-2, 2)
    if t < agora - 300:
        r = c(t, "10.100.20.17", "45.33.32.156", 443, svc="ssl", ob=512 + rnd.randint(-6, 6), rb=1024)
        if i == 2:
            regs["ssl"].append({"ts": t, "uid": r["uid"], "id.orig_h": "10.100.20.17", "id.resp_h": "45.33.32.156",
                                "id.resp_p": 443, "server_name": "update-cdn-check.top"})
regs["dns"].append({"ts": agora - 3 * 3600, "uid": "DQ", "id.orig_h": "10.100.20.17", "query": "update-cdn-check.top",
                    "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["45.33.32.156"]})
# exfiltração (hora anômala)
for i in range(8):
    c(ultimo + 600 + i, "10.100.20.17", "185.244.25.11", 443, svc="ssl", ob=400_000_000, rb=10000)
# lateral: RDP novo e ransomware
c(agora - 5400, "10.100.20.17", "10.100.20.33", 3389, svc="rdp", ob=90000, rb=900000)
for i in range(40):
    regs["smb_files"].append({"ts": agora - 4000 + i, "uid": "CS", "id.orig_h": "10.100.20.33", "id.orig_p": 50000,
                              "id.resp_h": "10.100.1.20", "id.resp_p": 445, "action": "SMB::FILE_RENAME",
                              "path": r"\\FS01\financeiro", "name": f"fechamento\\planilha{i}.xlsx.akira",
                              "prev_name": f"fechamento\\planilha{i}.xlsx"})
for i in range(14):
    regs["smb_files"].append({"ts": agora - 3900 + i, "uid": "CS", "id.orig_h": "10.100.20.33", "id.orig_p": 50000,
                              "id.resp_h": "10.100.1.20", "id.resp_p": 445, "action": "SMB::FILE_OPEN",
                              "path": r"\\FS01\financeiro", "name": f"pasta{i}\\akira_readme.txt"})
# SSH: força bruta vinda da internet com sucesso
for i in range(30):
    regs["ssh"].append({"ts": agora - 7000 + i * 5, "uid": "SS", "id.orig_h": "91.240.118.9", "id.orig_p": 40000,
                        "id.resp_h": "10.100.1.30", "id.resp_p": 22, "auth_success": i == 29, "auth_attempts": 1,
                        "client": "SSH-2.0-libssh2_1.10", "server": "SSH-2.0-OpenSSH_9.6"})
# alertas do Zeek (pacote de alertas) espalhados no período
NOTAS = [("Alertas::Varredura_Horizontal", "media", "reconhecimento", "45.155.205.233", None, "varreu 312 máquinas na porta 445"),
         ("Alertas::Credencial_Texto_Claro", "media", "credenciais", "10.100.20.12", "10.100.1.30", "enviou usuário e senha (HTTP Basic)"),
         ("Alertas::DNS_Externo_Direto", "baixa", "dns", "10.100.20.21", "8.8.8.8", "DNS direto para servidor externo"),
         ("Alertas::Kerberoasting_Suspeito", "alta", "credenciais", "10.100.20.17", "10.100.1.10", "pediu 14 tickets de serviço"),
         ("Alertas::Servico_Sensivel_Exposto", "alta", "exposicao", "185.220.101.4", "10.100.1.20", "acessou SMB exposto"),
         ("Alertas::SMB1_Em_Uso", "media", "protocolo-inseguro", "10.100.20.25", "10.100.1.20", "servidor respondeu em SMBv1"),
         ("Intel::Notice", "critica", "ameaca-conhecida", "10.100.20.17", "45.33.32.156", "contato com servidor de C2 (feodo)"),
         ("SSL::Invalid_Server_Cert", "baixa", "tls", "10.100.20.14", "10.100.1.30", "certificado autoassinado")]
for k in range(60):
    n, sev, cat, s, d, msg = NOTAS[k % len(NOTAS)]
    t = agora - rnd.uniform(600, 2.5 * 86400)
    regs["notice"].append({"ts": t, "note": n, "msg": f"{s} {msg}", "src": s, "dst": d, "severidade": sev,
                           "categoria": cat, "uid": f"C{rnd.randint(1, uid)}"})
for k, v in regs.items():
    v.sort(key=lambda r: r["ts"])
    with open(base / "logs" / "current" / f"{k}.log", "w") as f:
        for r in v:
            f.write(json.dumps(r) + "\n")
(base / "intel" / "ameacas.dat").write_text(
    "#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.do_notice\n"
    "45.33.32.156\tIntel::ADDR\tfeodo\tServidor de comando de botnet (Feodo)\tT\n"
    "185.244.25.11\tIntel::ADDR\tthreatfox\tThreatFox: servidor de exfiltração\tT\n"
    "update-cdn-check.top\tIntel::DOMAIN\tthreatfox\tThreatFox: Cobalt Strike\tT\n"
    "91.240.118.0/24\tIntel::SUBNET\tdshield\tRede atacante (DShield)\tT\n")
(base / "networks.cfg").write_text("10.100.0.0/16 rede interna\n")
cfg = _mesclar(PADRAO, {"zeek": {"logs": str(base / "logs"), "networks_cfg": str(base / "networks.cfg")},
                        "banco": {"dsn": dsn}, "ingestao": {"gravar_a_cada": 5.0},
                        "intel": {"intel_dir": str(base / "intel"), "dominios_internos": ["empresa.local"]},
                        "deteccao": {"aprendizado_dias": 1, "anomalias": {"min_horas_historico": 24}}})
Servico(cfg).rodar(ate_alcancar=True)
m = Motor(cfg)
while m.executar_uma_vez():
    pass
m.conn.close()
print("ok", uid, "conexões")
