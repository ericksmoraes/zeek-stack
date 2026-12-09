"""Processadores: transformam os registros do Zeek em dados da plataforma.

Cada processador acumula em memória (`consumir`) e grava tudo de uma vez (`gravar`),
dentro da mesma transação que salva os checkpoints: ou entra tudo, ou nada.
"""
from __future__ import annotations


class Processador:
    logs: tuple[str, ...] = ()

    def __init__(self, ctx):
        self.ctx = ctx

    def consumir(self, log: str, registros: list[dict]) -> None:
        raise NotImplementedError

    def pendentes(self) -> int:
        return 0

    def gravar(self, cur) -> None:
        pass

    def limpar(self) -> None:
        pass
