#!/usr/bin/env python3
"""
zeek2graylog — envia os logs JSON do Zeek para o Graylog em formato GELF.

- Lê os logs de /opt/zeek/logs/current em tempo real (como um "tail -F").
- Não perde linhas na rotação de hora em hora: termina de ler o arquivo antigo
  antes de abrir o novo.
- Guarda a posição de cada log; ao reiniciar, continua de onde parou.
- Se o Graylog ficar fora do ar, guarda as mensagens em memória (limite em
  fila_max) e reenvia quando ele voltar.
- Cada campo do Zeek vira um campo do Graylog (id.orig_h -> id_orig_h).

Só usa a biblioteca padrão do Python 3.

Uso:
  zeek2graylog.py [-c /etc/zeek-graylog.conf]          # roda (serviço)
  zeek2graylog.py [-c ...] --teste                      # envia 1 mensagem de teste
"""
import argparse
import collections
import configparser
import json
import os
import random
import re
import select
import signal
import socket
import ssl
import sys
import time
import zlib

PADRAO = {
    "graylog": {"servidor": "", "porta": "12201", "protocolo": "tcp", "tls": "nao",
                "verificar_certificado": "sim"},
    "zeek": {"pasta": "/opt/zeek/logs/current",
             "logs": "notice,intel,signatures,dns,http,ssl,files,ssh,ftp,smtp,smb_files,"
                     "smb_mapping,dce_rpc,kerberos,ntlm,rdp,dhcp,snmp,software,weird",
             "inicio": "fim"},
    "envio": {"fila_max": "200000", "nome_sensor": "", "estado": "/var/lib/zeek-graylog/posicoes.json"},
}
NIVEL_SEV = {"critica": 2, "alta": 3, "media": 4, "baixa": 6}
CAMPO_RE = re.compile(r"[^\w\-]")


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


# ---------------------------------------------------------------------- GELF
def resumo(nome, r):
    g = r.get
    o, p_o, d, p_d = g("id.orig_h"), g("id.orig_p"), g("id.resp_h"), g("id.resp_p")
    if nome == "notice":
        return f"[{g('severidade') or 'media'}] {g('note')}: {g('msg')}"
    if nome == "intel":
        return f"Lista de ameaças: {g('seen.indicator')} visto em {g('seen.where')} ({','.join(g('sources') or [])})"
    if nome == "conn":
        return f"{o}:{p_o} -> {d}:{p_d}/{g('proto')} {g('service') or ''} {g('conn_state') or ''}".strip()
    if nome == "dns":
        return f"DNS {o} -> {g('query')} {g('qtype_name') or ''} {g('rcode_name') or ''}".strip()
    if nome == "http":
        return f"HTTP {o} {g('method') or ''} {g('host') or d}{g('uri') or ''} {g('status_code') or ''}".strip()
    if nome == "ssl":
        return f"TLS {o} -> {g('server_name') or d} {g('version') or ''}".strip()
    if nome == "files":
        return f"Arquivo {g('mime_type') or '?'} {g('filename') or ''} via {g('source') or '?'}".strip()
    if o:
        return f"{nome} {o} -> {d}:{p_d}"
    return nome


def nivel(nome, r):
    if nome == "notice":
        return NIVEL_SEV.get(r.get("severidade") or "media", 4)
    if nome in ("intel",):
        return 3
    if nome in ("signatures",):
        return 4
    return 6


def para_gelf(nome, r, host):
    ts = r.get("ts")
    m = {"version": "1.1", "host": host,
         "timestamp": round(ts, 6) if isinstance(ts, (int, float)) else time.time(),
         "short_message": (resumo(nome, r) or nome)[:1000],
         "level": nivel(nome, r), "_zeek_log": nome}
    for k, v in r.items():
        if v is None:
            continue
        chave = "_" + CAMPO_RE.sub("_", k)
        if chave in ("_id", "_ts"):
            continue
        if isinstance(v, bool):
            v = "true" if v else "false"
        elif isinstance(v, (int, float)):
            pass
        elif isinstance(v, list):
            v = ",".join(str(x) for x in v)
        elif isinstance(v, dict):
            v = json.dumps(v, ensure_ascii=False)
        else:
            v = str(v)
        m[chave] = v
    return json.dumps(m, ensure_ascii=False, separators=(",", ":")).encode()


# ---------------------------------------------------------------------- envio
class Envio:
    def __init__(self, cfg):
        g = cfg["graylog"]
        self.servidor, self.porta = g["servidor"], int(g["porta"])
        self.proto = g["protocolo"].lower()
        self.tls = g["tls"].lower() in ("sim", "yes", "true", "1")
        self.verificar = g["verificar_certificado"].lower() in ("sim", "yes", "true", "1")
        self.sock = None
        self.proxima_tentativa = 0.0
        self.espera = 1.0
        self.conectado_antes = False

    def _conectar(self):
        if self.proto == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.connect((self.servidor, self.porta))
            return
        s = socket.create_connection((self.servidor, self.porta), timeout=10)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if self.tls:
            ctx = ssl.create_default_context()
            if not self.verificar:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=self.servidor)
        s.settimeout(30)
        self.sock = s

    def _fechar(self):
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass
        self.sock = None

    def _viva(self):
        """O Graylog nunca envia dados numa conexão GELF TCP: se o socket ficou
        "legível", a conexão foi fechada do outro lado. Detectar isso ANTES de
        enviar evita perder a mensagem que seria gravada num socket morto."""
        if self.proto == "udp":
            return True
        try:
            r, _, _ = select.select([self.sock], [], [], 0)
            if not r:
                return True
            if isinstance(self.sock, ssl.SSLSocket):
                self.sock.setblocking(False)
                try:
                    return self.sock.recv(1) != b""
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    return True       # só mensagens internas do TLS
                finally:
                    self.sock.settimeout(30)
            return self.sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) != b""
        except (BlockingIOError, InterruptedError):
            return True
        except OSError:
            return False

    def pronto(self):
        """Garante a conexão (com espera crescente entre tentativas)."""
        if self.sock and not self._viva():
            log("o Graylog fechou a conexão; reconectando")
            self._fechar()
        if self.sock:
            return True
        if time.time() < self.proxima_tentativa:
            return False
        try:
            self._conectar()
            log(f"conectado ao Graylog {self.servidor}:{self.porta} ({self.proto}{' + TLS' if self.tls else ''})")
            self.espera = 1.0
            self.conectado_antes = True
            return True
        except OSError as e:
            log(f"sem conexão com o Graylog {self.servidor}:{self.porta}: {e} — nova tentativa em {self.espera:.0f}s")
            self.proxima_tentativa = time.time() + self.espera
            self.espera = min(self.espera * 2, 60)
            return False

    def enviar(self, dado: bytes) -> bool:
        try:
            if self.proto == "udp":
                self._udp(dado)
            else:
                self.sock.sendall(dado + b"\0")
            return True
        except OSError as e:
            log(f"falha ao enviar ({e}); reconectando")
            self._fechar()
            self.proxima_tentativa = time.time() + self.espera
            return False

    def _udp(self, dado: bytes):
        z = zlib.compress(dado)
        if len(z) <= 8000:
            self.sock.send(z)
            return
        partes = [z[i:i + 8000] for i in range(0, len(z), 8000)]
        if len(partes) > 128:
            raise OSError("mensagem grande demais para GELF UDP")
        mid = random.getrandbits(64).to_bytes(8, "big")
        for i, p in enumerate(partes):
            self.sock.send(b"\x1e\x0f" + mid + bytes([i, len(partes)]) + p)


# ---------------------------------------------------------------------- leitura
class Arquivo:
    """Acompanha um log do Zeek como 'tail -F', sobrevivendo à rotação."""

    def __init__(self, nome, pasta, inicio_fim, salvo):
        self.nome = nome
        self.caminho = os.path.join(pasta, f"{nome}.log")
        self.inicio_fim = inicio_fim
        self.salvo = salvo           # (inode, offset) da última execução
        self.fh = None
        self.inode = None
        self.resto = b""
        self.aviso_tsv = False

    def _abrir(self, primeira=False):
        try:
            fh = open(self.caminho, "rb")
        except FileNotFoundError:
            return False
        st = os.fstat(fh.fileno())
        self.fh, self.inode, self.resto = fh, st.st_ino, b""
        if primeira and self.salvo:
            if self.salvo[0] == st.st_ino and self.salvo[1] <= st.st_size:
                fh.seek(self.salvo[1])        # continua de onde parou
            # senão o log foi rotacionado enquanto estava parado: lê o novo desde o início
        elif primeira and self.inicio_fim:
            fh.seek(0, os.SEEK_END)           # 1ª execução: só o que chegar daqui pra frente
        return True

    def posicao(self):
        return (self.inode, self.fh.tell() - len(self.resto)) if self.fh else None

    def ler(self, limite=20000):
        """Devolve [(linha, (inode, posição_depois_da_linha))]."""
        if self.fh is None and not self._abrir(primeira=True):
            return []
        out = self._consumir(limite)
        # rotação: o arquivo do caminho mudou -> termina o antigo e abre o novo do início
        try:
            st = os.stat(self.caminho)
            trocou = st.st_ino != self.inode
        except FileNotFoundError:
            trocou = False
        if trocou and len(out) < limite:
            out += self._consumir(limite - len(out))
            self.fh.close()
            self.fh = None
            self.salvo = None
            if self._abrir(primeira=False):
                out += self._consumir(limite - len(out))
        elif not trocou and self.fh is not None:
            # arquivo truncado
            if os.fstat(self.fh.fileno()).st_size < self.fh.tell():
                self.fh.seek(0)
                self.resto = b""
        return out

    def _consumir(self, limite):
        out = []
        while len(out) < limite:
            bloco = self.fh.read(1 << 20)
            if not bloco:
                break
            dados = self.resto + bloco
            linhas = dados.split(b"\n")
            self.resto = linhas.pop()
            pos = self.fh.tell() - len(self.resto)
            # posição exata depois de cada linha
            fim_bloco = pos
            tam = [len(l) + 1 for l in linhas]
            acumulado = fim_bloco - sum(tam)
            for l, t in zip(linhas, tam):
                acumulado += t
                if not l or l.startswith(b"#"):
                    continue
                out.append((l, (self.inode, acumulado)))
        return out


# ---------------------------------------------------------------------- principal
def carregar_config(caminho):
    cfg = configparser.ConfigParser(inline_comment_prefixes=("#", ";"))
    cfg.read_dict(PADRAO)
    if not cfg.read(caminho, encoding="utf-8"):
        sys.exit(f"configuração não encontrada: {caminho}")
    if not cfg["graylog"]["servidor"]:
        sys.exit("defina 'servidor' na seção [graylog]")
    return cfg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", default="/etc/zeek-graylog.conf")
    ap.add_argument("--teste", action="store_true", help="envia uma mensagem de teste e sai")
    a = ap.parse_args()
    cfg = carregar_config(a.config)
    host = cfg["envio"]["nome_sensor"] or socket.gethostname()
    envio = Envio(cfg)

    if a.teste:
        msg = {"version": "1.1", "host": host, "timestamp": time.time(), "level": 6,
               "short_message": "Teste da Zeek Console: o Graylog está recebendo os logs do Zeek",
               "_zeek_log": "teste"}
        if not envio.pronto():
            sys.exit(1)
        ok = envio.enviar(json.dumps(msg).encode())
        if ok and envio.proto == "tcp":
            time.sleep(0.5)
        print("mensagem de teste enviada" if ok else "falha ao enviar")
        sys.exit(0 if ok else 1)

    estado = cfg["envio"]["estado"]
    os.makedirs(os.path.dirname(estado), exist_ok=True)
    try:
        salvo = json.load(open(estado))
    except (OSError, ValueError):
        salvo = {}
    pasta = cfg["zeek"]["pasta"]
    inicio_fim = cfg["zeek"]["inicio"].lower() != "inicio"
    nomes = [n.strip() for n in cfg["zeek"]["logs"].split(",") if n.strip()]
    arquivos = [Arquivo(n, pasta, inicio_fim, tuple(salvo[n]) if n in salvo else None) for n in nomes]
    fila = collections.deque()
    fila_max = int(cfg["envio"]["fila_max"])
    enviados = descartados = invalidas = 0
    confirmado = dict(salvo)
    ultimo_salvo = ultimo_status = time.time()
    rodando = True

    def salvar():
        tmp = estado + ".tmp"
        with open(tmp, "w") as f:
            json.dump(confirmado, f)
        os.replace(tmp, estado)

    def parar(*_):
        nonlocal rodando
        rodando = False
    signal.signal(signal.SIGTERM, parar)
    signal.signal(signal.SIGINT, parar)
    log(f"enviando {', '.join(nomes)} de {pasta} para {cfg['graylog']['servidor']}:{cfg['graylog']['porta']}")

    while rodando:
        lidas = 0
        for arq in arquivos:
            for linha, pos in arq.ler():
                lidas += 1
                if not linha.startswith(b"{"):
                    if not arq.aviso_tsv:
                        log(f"{arq.nome}.log não está em JSON — ative 'policy/tuning/json-logs' no local.zeek")
                        arq.aviso_tsv = True
                    continue
                try:
                    rec = json.loads(linha)
                except ValueError:
                    invalidas += 1
                    continue
                if len(fila) >= fila_max:
                    fila.popleft()
                    descartados += 1
                fila.append((para_gelf(arq.nome, rec, host), arq.nome, pos))

        while fila and envio.pronto():
            dado, nome, pos = fila[0]
            if not envio.enviar(dado):
                break
            fila.popleft()
            enviados += 1
            confirmado[nome] = list(pos)

        agora = time.time()
        if agora - ultimo_salvo > 5:
            salvar()
            ultimo_salvo = agora
        if agora - ultimo_status > 60:
            log(f"enviadas={enviados} na_fila={len(fila)} descartadas_fila_cheia={descartados} linhas_invalidas={invalidas}")
            ultimo_status = agora
        if lidas == 0 and not fila:
            time.sleep(0.3)
        elif fila and not envio.sock:
            time.sleep(0.5)

    salvar()
    log(f"encerrando: enviadas={enviados} na_fila={len(fila)} (as da fila serão relidas na próxima execução)")


if __name__ == "__main__":
    main()
