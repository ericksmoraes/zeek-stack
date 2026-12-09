"""Lista de exceções (whitelist): IP, rede e hostname deixam de gerar alertas."""
from __future__ import annotations

import time

from ndr.alertas import GestorAlertas
from ndr.db import conectar, migrar


def _prep(banco):
    c = conectar(banco, autocommit=True)
    migrar(c)
    c.execute("INSERT INTO ativos (ip, hostname, primeiro, ultimo) VALUES "
              "('10.0.0.50', 'SRV-BACKUP01', now(), now()), ('10.0.0.51', 'srv-backup02', now(), now()), "
              "('10.0.0.60', 'pc-financeiro', now(), now())")
    return c


def _gravar(c, g, alertas):
    for kw in alertas:
        g.adicionar(origem="zeek", ts=time.time(), **kw)
    with c.transaction(), c.cursor() as cur:
        g.gravar(cur)
    g.limpar()


def _regras(c):
    return sorted((r[0], r[1]) for r in c.execute("SELECT regra, host(src) FROM alertas"))


def test_excecoes(cfg, banco):
    c = _prep(banco)
    c.execute("""INSERT INTO supressoes (tipo, valor, regra, direcao, motivo, criado_por) VALUES
        ('hostname', 'srv-backup*', NULL, 'origem', 'backup noturno', 't'),
        ('ip', '10.0.9.0/24', 'Alertas::Varredura*', 'qualquer', 'scanner autorizado', 't'),
        ('hostname', '*.windowsupdate.com', NULL, 'qualquer', 'atualização', 't'),
        ('ip', '10.0.0.77', NULL, 'qualquer', 'desligada', 't')""")
    c.execute("UPDATE supressoes SET ativo = false WHERE valor = '10.0.0.77'")
    g = GestorAlertas(cfg)
    _gravar(c, g, [
        dict(regra="Alertas::Exfiltracao", src="10.0.0.50", dst="45.9.9.9"),          # suprimido (hostname, origem)
        dict(regra="Alertas::Exfiltracao", src="10.0.0.51", dst="45.9.9.9"),          # suprimido
        dict(regra="Alertas::Exfiltracao", src="45.9.9.9", dst="10.0.0.50"),          # NÃO: backup é destino
        dict(regra="Alertas::Varredura_Horizontal", src="10.0.9.15", dst=None),       # suprimido (rede + regra)
        dict(regra="Alertas::Porta_Desconhecida", src="10.0.9.15", dst="8.8.8.8"),    # NÃO: outra regra
        dict(regra="Alertas::Executavel_Baixado", src="10.0.0.60", dst="13.107.4.50",
             evidencia={"host": "Download.WindowsUpdate.com"}),                        # suprimido (domínio)
        dict(regra="Alertas::Executavel_Baixado", src="10.0.0.60", dst="66.6.6.6",
             evidencia={"host": "malware.example"}),                                   # NÃO
        dict(regra="Alertas::Exfiltracao", src="10.0.0.77", dst="45.9.9.9"),          # NÃO: exceção desativada
    ])
    assert _regras(c) == [("Alertas::Executavel_Baixado", "10.0.0.60"), ("Alertas::Exfiltracao", "10.0.0.77"),
                          ("Alertas::Exfiltracao", "45.9.9.9"), ("Alertas::Porta_Desconhecida", "10.0.9.15")]
    ac = dict(c.execute("SELECT valor, acertos FROM supressoes").fetchall())
    assert ac == {"srv-backup*": 2, "10.0.9.0/24": 1, "*.windowsupdate.com": 1, "10.0.0.77": 0}

    # exceção nova vale no próximo recarregamento (1 min); aqui força
    c.execute("INSERT INTO supressoes (tipo, valor, motivo, criado_por) VALUES ('ip', '66.6.6.6', 'teste', 't')")
    g.supressor.carregado = -1e18
    _gravar(c, g, [dict(regra="Alertas::Executavel_Baixado", src="10.0.0.60", dst="66.6.6.6",
                        evidencia={"host": "malware.example"})])
    assert c.execute("SELECT contagem FROM alertas WHERE host(dst) = '66.6.6.6'").fetchone()[0] == 1
    c.close()


def test_sem_tabela_nao_quebra(cfg, banco):
    c = _prep(banco)
    c.execute("DROP TABLE supressoes")
    g = GestorAlertas(cfg)
    _gravar(c, g, [dict(regra="Alertas::Exfiltracao", src="10.0.0.50", dst="45.9.9.9")])
    assert len(_regras(c)) == 1
    c.close()


def test_regras_criticas_protegidas(cfg, banco):
    c = _prep(banco)
    c.execute("""INSERT INTO supressoes (tipo, valor, regra, direcao, motivo, criado_por) VALUES
        ('hostname', 'srv-backup01', NULL, 'qualquer', 'backup', 't'),
        ('hostname', 'srv-backup02', 'NDR::*', 'qualquer', 'backup', 't'),
        ('ip', '10.0.0.60', 'NDR::Beaconing', 'qualquer', 'aceito pelo admin', 't')""")
    g = GestorAlertas(cfg)
    _gravar(c, g, [
        dict(regra="Alertas::Exfiltracao_Volume_Alto", src="10.0.0.50", dst="45.9.9.9"),        # suprimido
        dict(regra="NDR::Ransomware_Nota_De_Resgate", src="10.0.0.50", dst=None),                # protegida: alerta
        dict(regra="Intel::Notice", src="10.0.0.50", dst="45.9.9.9"),                            # protegida: alerta
        dict(regra="Alertas::DCSync_Suspeito", src="10.0.0.50", dst="10.0.0.2"),                 # crítica no catálogo
        dict(regra="NDR::Beaconing", src="10.0.0.51", dst="45.9.9.9"),                           # glob NDR::* não vale
        dict(regra="NDR::SSH_Saida_Internet", src="10.0.0.51", dst="45.9.9.9"),                  # não protegida: suprimido
        dict(regra="NDR::Beaconing", src="10.0.0.60", dst="45.9.9.9"),                           # nome exato: suprimido
    ])
    assert sorted(r[0] for r in c.execute("SELECT regra FROM alertas")) == [
        "Alertas::DCSync_Suspeito", "Intel::Notice", "NDR::Beaconing", "NDR::Ransomware_Nota_De_Resgate"]
    assert c.execute("SELECT host(src) FROM alertas WHERE regra = 'NDR::Beaconing'").fetchone()[0] == "10.0.0.51"
    c.close()
