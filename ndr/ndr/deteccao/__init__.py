"""Engine de detecção da plataforma.

Detectores de fluxo (rodam dentro do ingestor, sobre cada registro, no tempo do log):
  beaconing, lateral (comunicação interna nova), ransomware (SMB), ssh.
Detectores periódicos (serviço zeek-ndr-motor, sobre o banco):
  anomalias por baseline de cada máquina, risco por host e correlação.

As janelas usam o horário dos eventos (ts do Zeek), não o relógio: a carga histórica
gera os mesmos alertas que o tempo real.
"""
from __future__ import annotations

import ipaddress


class ListaRedes:
    """Testa se um IP pertence a uma lista de redes/IPs da configuração."""

    def __init__(self, itens):
        self.redes = [ipaddress.ip_network(i, strict=False) for i in (itens or [])]
        self._cache: dict[str, bool] = {}

    def __contains__(self, ip) -> bool:
        if not self.redes or not ip:
            return False
        r = self._cache.get(ip)
        if r is None:
            try:
                a = ipaddress.ip_address(ip)
                r = any(a.version == n.version and a in n for n in self.redes)
            except ValueError:
                r = False
            if len(self._cache) > 100000:
                self._cache.clear()
            self._cache[ip] = r
        return r


def mediana(v: list[float]) -> float:
    s = sorted(v)
    n = len(s)
    if not n:
        return 0.0
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2
