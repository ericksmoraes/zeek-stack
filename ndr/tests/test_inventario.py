"""Inventário autorizado: dispositivo novo fora da lista alerta ao aparecer; visto em vários dias
vira "conhecido" e para de alertar, sem entrar no inventário."""
from __future__ import annotations

from ndr.config import _mesclar
from ndr.db import conectar, migrar
from ndr.motor import Motor


def _alertas(c):
    return sorted(r[0] for r in c.execute(
        "SELECT host(src) FROM alertas WHERE regra = 'NDR::Ativo_Nao_Autorizado'"))


def _ver(c, ip, mac, nome, dias_atras=0):
    c.execute("""INSERT INTO ativos (ip, mac, hostname, primeiro, ultimo)
                 VALUES (%s, %s, %s, now() - make_interval(days => %s), now() - make_interval(days => %s))
                 ON CONFLICT (ip) DO UPDATE SET ultimo = excluded.ultimo, mac = excluded.mac, hostname = excluded.hostname""",
              (ip, mac, nome, dias_atras, dias_atras))


def _estado(c, chave):
    r = c.execute("SELECT estado, dias FROM dispositivos_vistos WHERE chave = %s", (chave,)).fetchone()
    return tuple(r) if r else None


def test_inventario(cfg, banco):
    c = conectar(banco, autocommit=True)
    migrar(c)
    _ver(c, "10.0.0.5", "aa:bb:cc:00:00:05", "NB-JOAO.empresa.local")    # MAC na lista
    _ver(c, "10.0.0.6", "aa:bb:cc:00:00:06", "srv-backup01")             # hostname pelo padrão srv-*
    _ver(c, "10.0.0.7", "aa:bb:cc:00:00:07", "notebook-velho")           # fora da lista, já estava na rede
    _ver(c, "10.0.0.8", None, None)                                      # sem identificação
    _ver(c, "10.50.0.4", "aa:bb:cc:00:50:04", "celular-x")               # rede ignorada
    # roteador: o mesmo MAC em muitos IPs não identifica máquina
    c.execute("""INSERT INTO ativos (ip, mac, primeiro, ultimo)
                 SELECT ('10.1.0.' || g)::inet, 'aa:bb:cc:ff:ff:ff', now(), now() FROM generate_series(1, 25) g""")
    cfg = _mesclar(cfg, {"deteccao": {"inventario": {"ignorar_redes": ["10.50.0.0/16"], "dias_para_conhecido": 3}}})
    m = Motor(cfg)
    assert m.inventario() == 0                       # lista vazia: desligado
    c.execute("""INSERT INTO ativos_autorizados (mac, hostname, criado_por) VALUES
        ('aa:bb:cc:00:00:05', NULL, 't'), (NULL, 'srv-*', 't'), ('aa:bb:cc:ff:ff:ff', NULL, 't')""")

    # 1º ciclo: só registra o que já estava na rede, sem alertar de novo
    assert m.inventario() == 0 and _alertas(c) == []
    assert _estado(c, "mac:aa:bb:cc:00:00:07") == ("novo", 1)
    assert _estado(c, "mac:aa:bb:cc:00:00:05") is None              # autorizado não entra

    # celular novo aparece: alerta uma vez
    _ver(c, "10.0.0.40", "da:11:22:33:44:55", "Galaxy-S23")
    assert m.inventario() == 1 and _alertas(c) == ["10.0.0.40"]
    ev = c.execute("SELECT evidencias->0 FROM alertas WHERE host(src) = '10.0.0.40'").fetchone()[0]
    assert ev["hostname"] == "Galaxy-S23" and ev["dias_visto"] == 1
    assert m.inventario() == 0                       # mesmo dia: não repete

    # aparece em outros dias (até em outro IP): conta dias; no 3º dia vira conhecido
    c.execute("UPDATE dispositivos_vistos SET ultimo_dia = current_date - 2 WHERE chave = 'mac:da:11:22:33:44:55'")
    _ver(c, "10.0.0.41", "da:11:22:33:44:55", "Galaxy-S23")
    m.inventario()
    assert _estado(c, "mac:da:11:22:33:44:55") == ("novo", 2)
    c.execute("UPDATE dispositivos_vistos SET ultimo_dia = current_date - 1 WHERE chave = 'mac:da:11:22:33:44:55'")
    m.inventario()
    assert _estado(c, "mac:da:11:22:33:44:55") == ("conhecido", 3)
    assert _alertas(c) == ["10.0.0.40"]              # nenhum alerta a mais; e não entrou no inventário
    assert not c.execute("SELECT EXISTS (SELECT 1 FROM ativos_autorizados WHERE mac = 'da:11:22:33:44:55')").fetchone()[0]

    # alertar_ate_conhecido: repete uma vez por dia enquanto for novo
    m.d["inventario"]["alertar_ate_conhecido"] = True
    c.execute("UPDATE dispositivos_vistos SET alertado = now() - interval '1 day' WHERE chave = 'mac:aa:bb:cc:00:00:07'")
    m.inventario()
    assert "10.0.0.7" in _alertas(c)

    # critério "ambos": a linha precisa bater MAC e hostname
    c.execute("DELETE FROM ativos_autorizados")
    c.execute("""INSERT INTO ativos_autorizados (mac, hostname, criado_por) VALUES
        ('aa:bb:cc:00:00:05', 'nb-joao', 't'), ('aa:bb:cc:00:00:99', 'srv-backup01', 't')""")
    m.d["inventario"]["criterio"] = "ambos"
    m._salvar_estado(m.conn.cursor(), "inventario_desde", 0)
    m.inventario()
    assert _estado(c, "mac:aa:bb:cc:00:00:05") is None and _estado(c, "mac:aa:bb:cc:00:00:06") is not None
    m.conn.close()
    c.close()


def test_motor_sinal_de_vida_com_etapa_falhando(cfg, banco):
    c = conectar(banco, autocommit=True)
    migrar(c)
    m = Motor(cfg)

    def quebra():
        raise RuntimeError("tabela sumiu")
    m.inventario = quebra
    m.executar_uma_vez()
    ts, info = c.execute("SELECT ts, info FROM servico_status WHERE nome = 'motor'").fetchone()
    assert info["etapa"] == "aguardando" and any("inventário: tabela sumiu" in e for e in info["erros"])
    m.conn.close()
    c.close()
