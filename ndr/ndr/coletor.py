"""Leitura incremental dos logs JSON do Zeek, com checkpoint e suporte à rotação.

Estado de cada log = (inode, offset, cabeca). `cabeca` é o hash da primeira linha do
arquivo e identifica o mesmo arquivo depois que o Zeek o move/compacta para
logs/AAAA-MM-DD/<log>.HH:MM:SS-HH:MM:SS.log.gz. Assim:

* rodando: o descritor aberto continua válido após o rename, e o fim do arquivo
  antigo é lido antes de passar para o novo;
* depois de um reinício: se o arquivo atual não é mais o do checkpoint, o arquivo
  antigo é localizado no arquivo morto pela cabeça e lido a partir do offset, seguido
  dos arquivos mortos posteriores e só então do atual;
* linhas incompletas (o Zeek ainda escrevendo) nunca são consumidas.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

log = logging.getLogger("ndr.coletor")
BLOCO = 1 << 20
ERROS_LEITURA = (EOFError, OSError, zlib.error)   # .gz truncado/corrompido, disco etc.
ARQ_MORTO = re.compile(r"^(?P<log>[a-z0-9_]+)\.(?P<ini>\d\d:\d\d:\d\d)-(?P<fim>\d\d:\d\d:\d\d)\.log(\.gz)?$")


class GzLeitor:
    """Leitura de .gz em fluxo que, ao contrário do gzip.open, entrega tudo o que foi
    possível descompactar de um arquivo truncado (em vez de perder o bloco inteiro) e
    marca `truncado`. Suporta arquivos com vários membros gzip concatenados."""

    def __init__(self, caminho: Path):
        self.f = open(caminho, "rb")
        self.d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.buf = b""
        self.fim = False
        self.truncado = False

    def read(self, n: int) -> bytes:
        while len(self.buf) < n and not self.fim:
            c = self.f.read(256 * 1024)
            if not c:
                self.fim = True
                self.truncado = not self.d.eof
                try:
                    self.buf += self.d.flush()
                except zlib.error:
                    pass
                break
            self.buf += self.d.decompress(c)
            while self.d.eof and self.d.unused_data:      # próximo membro gzip
                resto = self.d.unused_data
                self.d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                self.buf += self.d.decompress(resto)
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def seek(self, offset: int) -> None:
        while offset > 0:
            r = self.read(min(offset, BLOCO))
            if not r:
                raise EOFError(f"arquivo termina antes do byte {offset}")
            offset -= len(r)

    def close(self):
        self.f.close()


def _abrir(caminho: Path):
    return GzLeitor(caminho) if caminho.suffix == ".gz" else open(caminho, "rb")


def hash_cabeca(linha: bytes) -> str:
    return hashlib.sha1(linha.rstrip(b"\n")).hexdigest()[:20]


def _primeira_linha(caminho: Path) -> bytes | None:
    try:
        f = _abrir(caminho)
        try:
            bloco = f.read(1 << 16)
        finally:
            f.close()
        i = bloco.find(b"\n")
        return bloco[: i + 1] if i >= 0 else None
    except ERROS_LEITURA:
        return None


@dataclass
class Estado:
    inode: int | None = None
    offset: int = 0
    cabeca: str | None = None
    atualizado: datetime | None = None
    arquivo: str | None = None       # arquivo rotacionado sendo lido (carga/recuperação)

    def como_dict(self) -> dict:
        return {"inode": self.inode, "offset": self.offset, "cabeca": self.cabeca, "arquivo": self.arquivo}


@dataclass
class _Pendente:
    caminho: Path
    offset: int = 0
    fh: object = None
    resto: bytes = b""
    cabeca: str | None = None
    terminar: bool = False           # arquivo corrompido: entrega o que deu para ler e segue


@dataclass
class Leitor:
    nome: str
    base: Path
    estado: Estado = field(default_factory=Estado)
    inicio: str = "arquivo_atual"
    descartadas: int = 0             # linhas inválidas (JSON quebrado)
    arquivos_com_erro: int = 0       # .gz truncados/corrompidos (lidos até onde foi possível)
    _fh: object = None
    _ino: int | None = None
    _resto: bytes = b""
    _fila: list = field(default_factory=list)
    _restaurado: bool = False
    _erro: Exception | None = None

    # ------------------------------------------------------------------ caminhos
    @property
    def atual(self) -> Path:
        return self.base / "current" / f"{self.nome}.log"

    def arquivos_mortos(self, desde: date | None = None) -> list[Path]:
        """Arquivos rotacionados deste log, em ordem cronológica."""
        out = []
        if not self.base.is_dir():
            return out
        for d in sorted(self.base.iterdir()):
            if not (d.is_dir() and re.match(r"^\d{4}-\d{2}-\d{2}$", d.name)):
                continue
            if desde and d.name < desde.isoformat():
                continue
            for f in sorted(d.glob(f"{self.nome}.*.log*")):
                if ARQ_MORTO.match(f.name):
                    out.append(f)
        return out

    # ------------------------------------------------------------------ restauração
    def _restaurar(self):
        self._restaurado = True
        cab_atual = _primeira_linha(self.atual) if self.atual.exists() else None
        if self.estado.cabeca is None:
            if self.inicio == "fim" and self.atual.exists():
                st = self.atual.stat()
                self._abrir_atual(posicao=st.st_size)
            return
        if cab_atual is not None and hash_cabeca(cab_atual) == self.estado.cabeca:
            self.estado.inode = self.atual.stat().st_ino   # segue do offset neste arquivo
            return
        # o arquivo do checkpoint já foi rotacionado: procura no arquivo morto
        desde = (self.estado.atualizado or datetime.now(timezone.utc)).date() - timedelta(days=1)
        if self.estado.arquivo:
            m = re.search(r"(\d{4}-\d{2}-\d{2})", self.estado.arquivo)
            if m:
                desde = min(desde, date.fromisoformat(m.group(1)))
        mortos = self.arquivos_mortos(desde)
        for i, m in enumerate(mortos):
            c = _primeira_linha(m)
            if c is not None and hash_cabeca(c) == self.estado.cabeca:
                self._fila = [_Pendente(m, self.estado.offset)] + [_Pendente(x) for x in mortos[i + 1:]]
                log.info("%s: retomando de %s (offset %d) + %d arquivo(s) rotacionado(s)",
                         self.nome, m, self.estado.offset, len(mortos) - i - 1)
                break
        else:
            log.warning("%s: arquivo do checkpoint não encontrado (apagado?); seguindo pelo arquivo atual",
                        self.nome)
        self.estado = Estado()

    def importar_desde(self, desde: date):
        """Enfileira os arquivos rotacionados a partir de `desde` (carga histórica)."""
        self._restaurado = True
        self._fila = [_Pendente(m) for m in self.arquivos_mortos(desde)]
        self.estado = Estado()

    # ------------------------------------------------------------------ leitura
    def _abrir_atual(self, posicao: int | None = None) -> bool:
        try:
            fh = open(self.atual, "rb")
        except FileNotFoundError:
            return False
        st = os.fstat(fh.fileno())
        if posicao is None:
            if self.estado.inode == st.st_ino and self.estado.offset <= st.st_size:
                posicao = self.estado.offset
            else:
                posicao = 0
        if posicao > st.st_size:
            posicao = 0
        fh.seek(posicao)
        self._fh, self._ino, self._resto = fh, st.st_ino, b""
        cab = _primeira_linha(self.atual)
        self.estado = Estado(st.st_ino, posicao, hash_cabeca(cab) if cab else None)
        return True

    def _linhas(self, fh, limite: int, resto: bytes) -> tuple[list[bytes], bytes, int]:
        """Lê até `limite` linhas completas. Devolve (linhas, resto incompleto, bytes consumidos)."""
        linhas: list[bytes] = []
        consumido = 0
        while True:
            pos = 0
            while len(linhas) < limite:
                i = resto.find(b"\n", pos)
                if i < 0:
                    break
                linhas.append(resto[pos:i])
                consumido += i + 1 - pos
                pos = i + 1
            resto = resto[pos:]
            if len(linhas) >= limite:
                break
            try:
                dado = fh.read(BLOCO)
            except ERROS_LEITURA as e:
                self._erro = e
                break
            if not dado:
                break
            resto += dado
        return linhas, resto, consumido

    def _decodificar(self, linhas: list[bytes]) -> list[dict]:
        out = []
        for l in linhas:
            if not l or l[:1] != b"{":
                continue
            try:
                out.append(json.loads(l))
            except ValueError:
                self.descartadas += 1
        return out

    def ler(self, limite: int = 20000) -> list[dict]:
        if not self._restaurado:
            self._restaurar()
        # 1) arquivos rotacionados pendentes
        while self._fila:
            p = self._fila[0]
            if p.fh is None:
                try:
                    p.fh = _abrir(p.caminho)
                    if p.offset:
                        p.fh.seek(p.offset)
                except ERROS_LEITURA as e:
                    log.warning("%s: não foi possível ler %s a partir do byte %d (%s); arquivo ignorado",
                                self.nome, p.caminho, p.offset, e)
                    self.arquivos_com_erro += 1
                    if p.fh:
                        p.fh.close()
                    p.fh, p.terminar = None, True
                    linhas = []
                else:
                    c = _primeira_linha(p.caminho)
                    p.cabeca = hash_cabeca(c) if c else None
            if not p.terminar:
                self._erro = None
                linhas, p.resto, consumido = self._linhas(p.fh, limite, p.resto)
                p.offset += consumido
                if self._erro is None and not linhas and getattr(p.fh, "truncado", False):
                    self._erro = EOFError("o .gz termina antes do marcador de fim")
                if self._erro is not None:
                    try:
                        recente = time.time() - p.caminho.stat().st_mtime < 120
                    except OSError:
                        recente = False
                    if recente:
                        # o Zeek ainda pode estar compactando o arquivo: tenta de novo depois
                        p.fh.close()
                        p.fh, p.resto = None, b""
                        if not linhas:
                            return []
                    else:
                        log.warning("%s: %s está truncado/corrompido (%s); lidas as linhas até o byte %d, "
                                    "o restante do arquivo foi ignorado", self.nome, p.caminho, self._erro, p.offset)
                        self.arquivos_com_erro += 1
                        p.terminar = True
                    self._erro = None
                if linhas:
                    # checkpoint aponta para o arquivo rotacionado até ele acabar
                    self.estado = Estado(None, p.offset, p.cabeca, arquivo=str(p.caminho))
                    return self._decodificar(linhas)
            if p.fh:
                p.fh.close()
            self._fila.pop(0)
            if self._fila:
                prox = self._fila[0]
                c = _primeira_linha(prox.caminho)
                self.estado = Estado(None, 0, hash_cabeca(c) if c else None, arquivo=str(prox.caminho))
            else:
                self.estado = Estado()
        # 2) arquivo atual
        if self._fh is None and not self._abrir_atual():
            return []
        linhas, self._resto, consumido = self._linhas(self._fh, limite, self._resto)
        self.estado.offset += consumido
        if self.estado.cabeca is None and linhas:
            self.estado.cabeca = hash_cabeca(linhas[0]) if self.estado.offset == consumido else None
        if linhas:
            return self._decodificar(linhas)
        # 3) fim do arquivo: houve rotação?
        try:
            st = os.stat(self.atual)
            rodou = st.st_ino != self._ino or st.st_size < self.estado.offset
            if not rodou and self.estado.cabeca:
                # o inode pode ser reaproveitado pelo arquivo novo: confere a primeira linha
                c = _primeira_linha(self.atual)
                rodou = c is not None and hash_cabeca(c) != self.estado.cabeca
        except FileNotFoundError:
            rodou = False   # entre o rename e a criação do novo: espera
            if not self.atual.parent.exists():
                rodou = True
        if rodou:
            # termina o arquivo antigo pelo descritor ainda aberto
            linhas, _, _ = self._linhas(self._fh, 10 ** 9, self._resto)
            self._fh.close()
            self._fh = None
            self.estado = Estado()
            if linhas:
                log.debug("%s: %d linha(s) finais do arquivo rotacionado", self.nome, len(linhas))
                return self._decodificar(linhas)
            return self.ler(limite)      # segue direto para o arquivo novo
        return []

    def atraso_bytes(self) -> int:
        """Quanto falta ler do arquivo atual (para monitoramento)."""
        try:
            st = os.stat(self.atual)
        except FileNotFoundError:
            return 0
        if st.st_ino != self.estado.inode:
            return st.st_size
        return max(0, st.st_size - self.estado.offset)

    def fechar(self):
        if self._fh:
            self._fh.close()
        for p in self._fila:
            if p.fh:
                p.fh.close()


def campos_comuns(r: dict) -> dict:
    """Nomes normalizados dos campos de conexão (sem inventar o que não existe)."""
    out = {"ts": r.get("ts"), "uid": r.get("uid")}
    for de, para in (("id.orig_h", "src"), ("id.orig_p", "sport"), ("id.resp_h", "dst"),
                     ("id.resp_p", "dport"), ("proto", "proto")):
        if de in r:
            out[para] = r[de]
    return out
