"""Leitura incremental, linhas incompletas, rotação e recuperação após reinício."""
import os
from datetime import date, datetime, timezone

from conftest import conn, ts
from ndr.coletor import Estado, Leitor


def _todos(leitor, limite=1000):
    out = []
    while True:
        r = leitor.ler(limite)
        if not r:
            return out
        out.extend(r)


def test_incremental_e_linha_incompleta(logs):
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", [conn(t + i, "10.0.0.1", "8.8.8.8", 53, uid=f"A{i}") for i in range(5)],
                  parcial='{"ts": 1, "uid": "PARC')
    l = Leitor("conn", logs.base)
    assert [r["uid"] for r in _todos(l)] == [f"A{i}" for i in range(5)]
    # o Zeek termina a linha
    with open(logs.base / "current" / "conn.log", "a") as f:
        f.write('IAL"}\n')
    assert [r["uid"] for r in _todos(l)] == ["PARCIAL"]
    assert _todos(l) == []


def test_limite_por_leitura_nao_perde_linhas(logs):
    logs.escrever("conn", [conn(1.0 + i, "10.0.0.1", "1.1.1.1", 443, uid=f"U{i}") for i in range(2500)])
    l = Leitor("conn", logs.base)
    lidos = []
    while True:
        r = l.ler(333)
        if not r:
            break
        assert len(r) <= 333
        lidos += r
    assert [r["uid"] for r in lidos] == [f"U{i}" for i in range(2500)]
    assert l.estado.offset == os.path.getsize(logs.base / "current" / "conn.log")


def test_rotacao_com_servico_rodando(logs):
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", [conn(t, "10.0.0.1", "1.1.1.1", 443, uid="ANTES1")])
    l = Leitor("conn", logs.base)
    assert [r["uid"] for r in _todos(l)] == ["ANTES1"]
    # chegam linhas e o Zeek rotaciona antes de o leitor vê-las
    logs.escrever("conn", [conn(t + 1, "10.0.0.1", "1.1.1.1", 443, uid="ANTES2")])
    logs.rotacionar("conn", datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
    logs.escrever("conn", [conn(t + 3600, "10.0.0.1", "1.1.1.1", 443, uid="DEPOIS")])
    assert [r["uid"] for r in _todos(l)] == ["ANTES2", "DEPOIS"]


def test_recuperacao_apos_reinicio_com_rotacoes(logs):
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", [conn(t + i, "10.0.0.1", "1.1.1.1", 443, uid=f"H10_{i}") for i in range(10)])
    l = Leitor("conn", logs.base)
    assert len(l.ler(4)) == 4
    salvo = Estado(**l.estado.como_dict(), atualizado=datetime(2026, 12, 1, 10, 30, tzinfo=timezone.utc))
    l.fechar()
    # serviço parado: duas rotações acontecem
    logs.rotacionar("conn", datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
    logs.escrever("conn", [conn(t + 3600 + i, "10.0.0.1", "1.1.1.1", 443, uid=f"H11_{i}") for i in range(3)])
    logs.rotacionar("conn", datetime(2026, 12, 1, 11, tzinfo=timezone.utc))
    logs.escrever("conn", [conn(t + 7200, "10.0.0.1", "1.1.1.1", 443, uid="H12_0")])
    l2 = Leitor("conn", logs.base, salvo)
    uids = [r["uid"] for r in _todos(l2, 3)]
    assert uids == [f"H10_{i}" for i in range(4, 10)] + [f"H11_{i}" for i in range(3)] + ["H12_0"]


def test_reinicio_durante_leitura_de_arquivo_rotacionado(logs):
    """O checkpoint aponta para o .gz enquanto ele é lido; reinício continua dele."""
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", [conn(t + i, "10.0.0.1", "1.1.1.1", 443, uid=f"G{i}") for i in range(10)])
    logs.rotacionar("conn", datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
    logs.escrever("conn", [conn(t + 3600, "10.0.0.1", "1.1.1.1", 443, uid="ATUAL")])
    l = Leitor("conn", logs.base)
    l.importar_desde(date(2026, 12, 1))
    assert [r["uid"] for r in l.ler(4)] == ["G0", "G1", "G2", "G3"]
    salvo = Estado(**l.estado.como_dict(), atualizado=datetime.now(timezone.utc))
    assert salvo.arquivo and salvo.arquivo.endswith(".gz")
    l.fechar()
    l2 = Leitor("conn", logs.base, salvo)
    assert [r["uid"] for r in _todos(l2)] == [f"G{i}" for i in range(4, 10)] + ["ATUAL"]


def test_json_invalido_e_contado(logs):
    (logs.base / "current" / "dns.log").write_text('{"ts": 1, "uid": "ok"}\n{quebrado\n#comentario\n')
    l = Leitor("dns", logs.base)
    assert [r["uid"] for r in _todos(l)] == ["ok"]
    assert l.descartadas == 1


def test_inicio_pelo_fim(logs):
    logs.escrever("conn", [conn(1.0, "10.0.0.1", "1.1.1.1", 443, uid="VELHO")])
    l = Leitor("conn", logs.base, inicio="fim")
    assert _todos(l) == []
    logs.escrever("conn", [conn(2.0, "10.0.0.1", "1.1.1.1", 443, uid="NOVO")])
    assert [r["uid"] for r in _todos(l)] == ["NOVO"]


def _truncar(caminho, fracao=0.6):
    """Simula um .gz cortado no meio (Zeek/compactação interrompidos)."""
    dados = caminho.read_bytes()
    caminho.write_bytes(dados[: int(len(dados) * fracao)])
    antigo = os.path.getmtime(caminho) - 3600
    os.utime(caminho, (antigo, antigo))


def _muitos(prefixo, t, n):
    import random
    rnd = random.Random(1)
    # conteúdo pouco compressível para o corte cair no meio das linhas
    return [dict(conn(t + i, "10.0.0.1", "1.1.1.1", 443, uid=f"{prefixo}{i}"), lixo=rnd.randbytes(40).hex())
            for i in range(n)]


def test_gz_truncado_na_importacao(logs):
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", _muitos("A", t, 2000))
    gz = logs.rotacionar("conn", datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
    logs.escrever("conn", _muitos("B", t + 3600, 50))
    logs.rotacionar("conn", datetime(2026, 12, 1, 11, tzinfo=timezone.utc))
    logs.escrever("conn", [conn(t + 7200, "10.0.0.1", "1.1.1.1", 443, uid="ATUAL")])
    _truncar(gz)
    l = Leitor("conn", logs.base)
    l.importar_desde(date(2026, 12, 1))
    uids = [r["uid"] for r in _todos(l, 300)]
    a = [u for u in uids if u[0] == "A" and u[1:].isdigit()]
    assert 0 < len(a) < 2000 and a == [f"A{i}" for i in range(len(a))]    # lido até o corte, sem buracos
    assert uids[len(a):] == [f"B{i}" for i in range(50)] + ["ATUAL"]       # segue para os próximos
    assert l.arquivos_com_erro == 1


def test_reinicio_com_checkpoint_em_gz_truncado(logs):
    """Caso real: a importação parou num .gz truncado e o checkpoint ficou apontando para ele."""
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", _muitos("A", t, 2000))
    gz = logs.rotacionar("conn", datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
    logs.escrever("conn", [conn(t + 3600, "10.0.0.1", "1.1.1.1", 443, uid="ATUAL")])
    _truncar(gz)
    l = Leitor("conn", logs.base)
    l.importar_desde(date(2026, 12, 1))
    primeiro = l.ler(100)
    salvo = Estado(**l.estado.como_dict(), atualizado=datetime.now(timezone.utc))
    l.fechar()
    l2 = Leitor("conn", logs.base, salvo)
    uids = [r["uid"] for r in _todos(l2, 300)]
    assert uids[0] == "A100" and uids[-1] == "ATUAL" and len(primeiro) == 100


def test_gz_sendo_compactado_espera(logs):
    """.gz recente e incompleto: o Zeek ainda está compactando; não pode ser descartado."""
    import gzip, shutil
    t = ts("2026-12-01 10:00:00")
    logs.escrever("conn", _muitos("A", t, 2000))
    atual = logs.base / "current" / "conn.log"
    dia = logs.base / "2026-12-01"; dia.mkdir()
    gz = dia / "conn.10:00:00-10:59:59.log.gz"
    with open(atual, "rb") as fi, gzip.open(gz, "wb") as fo:
        shutil.copyfileobj(fi, fo)
    completo = gz.read_bytes()
    gz.write_bytes(completo[: len(completo) // 2])          # metade escrita, mtime = agora
    atual.unlink()
    l = Leitor("conn", logs.base)
    l.importar_desde(date(2026, 12, 1))
    parte1 = [r["uid"] for r in _todos(l, 300)]
    assert l.arquivos_com_erro == 0 and len(parte1) < 2000
    gz.write_bytes(completo)                                 # compactação terminou
    parte2 = [r["uid"] for r in _todos(l, 300)]
    assert parte1 + parte2 == [f"A{i}" for i in range(2000)]
