"""Conexão e migrações do PostgreSQL."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg

log = logging.getLogger("ndr.db")
SQL_DIR = Path(__file__).parent / "sql"


def conectar(dsn: str, **kw) -> psycopg.Connection:
    """lock_timeout / statement_timeout (ex.: "2min") evitam que um serviço fique parado para sempre
    atrás de um bloqueio (backup, DROP de partição) ou de uma consulta que não termina."""
    opcoes = []
    for k in ("lock_timeout", "statement_timeout"):
        v = kw.pop(k, None)
        if v:
            opcoes.append(f"-c {k}={v}")
    if opcoes:
        kw["options"] = " ".join(opcoes)
    return psycopg.connect(dsn, application_name=kw.pop("app", "zeek-ndr"), **kw)


def migrar(conn: psycopg.Connection) -> list[int]:
    """Aplica os arquivos sql/NNN_*.sql ainda não aplicados, em ordem."""
    """Cada tentativa desiste se não conseguir os bloqueios em 15 s (em vez de enfileirar todas as
    leituras atrás de um ALTER TABLE) e tenta de novo."""
    import time
    pendentes = [a for a in sorted(SQL_DIR.glob("[0-9][0-9][0-9]_*.sql"))]
    for tentativa in range(1, 21):
        aplicadas = []
        try:
            with conn.transaction():
                conn.execute("SET LOCAL lock_timeout = '15s'")
                conn.execute("CREATE TABLE IF NOT EXISTS schema_versao (versao int PRIMARY KEY, "
                             "aplicado timestamptz NOT NULL DEFAULT now())")
                conn.execute("SELECT pg_advisory_xact_lock(4242001)")
                feitas = {r[0] for r in conn.execute("SELECT versao FROM schema_versao")}
                for arq in pendentes:
                    v = int(arq.name[:3])
                    if v in feitas:
                        continue
                    log.info("aplicando migração %s", arq.name)
                    conn.execute(arq.read_text())
                    conn.execute("INSERT INTO schema_versao (versao) VALUES (%s)", (v,))
                    aplicadas.append(v)
            return aplicadas
        except psycopg.errors.LockNotAvailable:
            log.warning("migração esperando bloqueio (tentativa %d); tentando de novo", tentativa)
            time.sleep(5)
    raise RuntimeError("não foi possível aplicar as migrações: tabelas ocupadas")


def garantir_particoes(cur, tabela: str, dias: set) -> None:
    """Cria as partições diárias (UTC) que faltam para a tabela particionada por hora."""
    for d in sorted(dias):
        nome = f"{tabela}_{d:%Y%m%d}"
        ini = datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
        cur.execute(
            f"CREATE TABLE IF NOT EXISTS {nome} PARTITION OF {tabela} "
            f"FOR VALUES FROM ('{ini.isoformat()}') TO ('{(ini + timedelta(days=1)).isoformat()}')")


def apagar_particoes_antigas(conn, tabela: str, dias: int) -> list[str]:
    limite = (datetime.now(timezone.utc) - timedelta(days=dias)).strftime("%Y%m%d")
    apagadas = []
    rows = conn.execute(
        "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
        "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = %s", (tabela,)).fetchall()
    for (nome,) in rows:
        sufixo = nome.rsplit("_", 1)[-1]
        if sufixo.isdigit() and sufixo < limite:
            # o DROP pede bloqueio exclusivo da tabela-mãe: se o backup ou uma consulta longa estiver
            # lendo, desiste em 5 s e tenta na próxima manutenção (sem enfileirar todo o resto atrás)
            try:
                with conn.transaction():
                    conn.execute("SET LOCAL lock_timeout = '5s'")
                    conn.execute(f"DROP TABLE IF EXISTS {nome}")
                apagadas.append(nome)
            except psycopg.errors.LockNotAvailable:
                break
    return apagadas
