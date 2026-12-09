"""Infra dos testes: banco PostgreSQL descartável e diretório de logs no formato do Zeek.

Defina NDR_TEST_DSN apontando para um PostgreSQL onde o usuário pode criar bancos, ex.:
    NDR_TEST_DSN="postgresql://postgres@/postgres?host=/tmp/pg&port=5433" pytest
"""
from __future__ import annotations

import gzip
import json
import os
import secrets
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import psycopg
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ndr.config import PADRAO, _mesclar  # noqa: E402

DSN_ADMIN = os.environ.get("NDR_TEST_DSN", "postgresql://postgres@/postgres?host=/tmp/pg&port=5433")


def _dsn_para(banco: str) -> str:
    base, _, qs = DSN_ADMIN.partition("?")
    base = base.rsplit("/", 1)[0] + "/" + banco
    return base + ("?" + qs if qs else "")


@pytest.fixture
def banco():
    nome = "ndr_teste_" + secrets.token_hex(4)
    with psycopg.connect(DSN_ADMIN, autocommit=True) as c:
        c.execute(f"CREATE DATABASE {nome}")
    try:
        yield _dsn_para(nome)
    finally:
        with psycopg.connect(DSN_ADMIN, autocommit=True) as c:
            c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s", (nome,))
            c.execute(f"DROP DATABASE IF EXISTS {nome}")


class LogsZeek:
    """Simula o diretório de logs do Zeek: current/<log>.log + AAAA-MM-DD/<log>.HH:MM:SS-HH:MM:SS.log.gz"""

    def __init__(self, base: Path):
        self.base = base
        (base / "current").mkdir(parents=True, exist_ok=True)

    def escrever(self, log: str, registros: list[dict], parcial: str = ""):
        with open(self.base / "current" / f"{log}.log", "a") as f:
            for r in registros:
                f.write(json.dumps(r) + "\n")
            if parcial:
                f.write(parcial)

    def rotacionar(self, log: str, quando: datetime, apagar_atual=True):
        atual = self.base / "current" / f"{log}.log"
        dia = self.base / quando.strftime("%Y-%m-%d")
        dia.mkdir(exist_ok=True)
        destino = dia / f"{log}.{quando:%H:%M:%S}-{quando.replace(minute=59, second=59):%H:%M:%S}.log.gz"
        with open(atual, "rb") as fi, gzip.open(destino, "wb") as fo:
            shutil.copyfileobj(fi, fo)
        if apagar_atual:
            atual.unlink()
        return destino


@pytest.fixture
def logs(tmp_path):
    return LogsZeek(tmp_path / "logs")


@pytest.fixture
def cfg(banco, logs, tmp_path):
    nets = tmp_path / "networks.cfg"
    nets.write_text("10.0.0.0/8  rede interna\n")
    return _mesclar(PADRAO, {
        "zeek": {"logs": str(logs.base), "networks_cfg": str(nets)},
        "banco": {"dsn": banco},
        "ingestao": {"gravar_a_cada": 0.0, "intervalo": 0.01},
    })


def ts(dia_hora: str) -> float:
    return datetime.strptime(dia_hora, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def conn(t, o, d, dp, proto="tcp", servico=None, estado="SF", ob=100, rb=200, uid=None, op=50000):
    r = {"ts": t, "uid": uid or "C" + secrets.token_hex(8), "id.orig_h": o, "id.orig_p": op,
         "id.resp_h": d, "id.resp_p": dp, "proto": proto, "conn_state": estado, "duration": 1.5,
         "orig_bytes": ob, "resp_bytes": rb, "orig_pkts": 3, "resp_pkts": 3 if estado == "SF" else 0}
    if servico:
        r["service"] = servico
    return r
