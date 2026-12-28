"""Vigia (watchdog) dos serviços de longa duração.

Se o serviço passar `limite` segundos sem uma batida (sinal de vida gravado com
sucesso no banco), o vigia grava no journal onde cada thread estava parada e
encerra o processo; o systemd (Restart=always) sobe de novo com conexão nova.
Também encerra na hora se a conexão com o PostgreSQL caiu (ex.: o banco foi
reiniciado por uma atualização automática), em vez de ficar tentando para
sempre com uma conexão morta.
"""
from __future__ import annotations

import faulthandler
import logging
import os
import sys
import threading
import time

log = logging.getLogger("ndr.vigia")


class Vigia:
    def __init__(self, nome: str, limite: float):
        self.nome = nome
        self.limite = limite
        self.ultimo = time.monotonic()
        threading.Thread(target=self._loop, name=f"vigia-{nome}", daemon=True).start()

    def batida(self):
        self.ultimo = time.monotonic()

    def _loop(self):
        while True:
            time.sleep(15)
            parado = time.monotonic() - self.ultimo
            if parado > self.limite:
                log.critical("%s sem sinal de vida há %.0f min: reiniciando o serviço. Onde estava parado:",
                             self.nome, parado / 60)
                try:
                    faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
                    sys.stderr.flush()
                except Exception:
                    pass
                os._exit(70)


def conexao_morta(conn) -> bool:
    return bool(getattr(conn, "closed", False) or getattr(conn, "broken", False))


def sair_se_conexao_morta(conn, nome: str):
    if conexao_morta(conn):
        log.error("%s: conexão com o PostgreSQL caiu; reiniciando o serviço para reconectar", nome)
        os._exit(75)
