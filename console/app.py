"""
Zeek Console — console web de gerenciamento e apoio para o Zeek.

Funções: status e controle (zeekctl), navegação nos logs, dashboard/alertas
e edição de configuração com backup.

Configuração por variáveis de ambiente (ver /etc/zeek-console.env):
  ZEEK_PREFIX            /opt/zeek
  ZEEKCTL                comando do zeekctl (padrão: "sudo -n /opt/zeek/bin/zeekctl")
  SNIFF_IFACE            placa de captura (para estatísticas)
  CONSOLE_USER           usuário de login
  CONSOLE_PASSWORD_HASH  hash gerado com:  python3 app.py hash-password
  CONSOLE_SECRET         segredo aleatório para assinar a sessão
  CONSOLE_DATA           diretório de dados (backups, auditoria)
"""
from __future__ import annotations

import base64
import collections
import fnmatch
import glob
import gzip
import hashlib
import hmac
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

# --------------------------------------------------------------------------
# Configuração
# --------------------------------------------------------------------------
PREFIX = Path(os.environ.get("ZEEK_PREFIX", "/opt/zeek"))
ZEEKCTL = shlex.split(os.environ.get("ZEEKCTL", f"sudo -n {PREFIX}/bin/zeekctl"))
ZEEK_BIN = os.environ.get("ZEEK_BIN", str(PREFIX / "bin" / "zeek"))
IFACE = os.environ.get("SNIFF_IFACE", "")
USER = os.environ.get("CONSOLE_USER", "admin")
PW_HASH = os.environ.get("CONSOLE_PASSWORD_HASH", "")
SECRET = os.environ.get("CONSOLE_SECRET", "") or secrets.token_hex(32)
DATA = Path(os.environ.get("CONSOLE_DATA", "/opt/zeek-console/data"))
SESSION_HOURS = int(os.environ.get("CONSOLE_SESSION_HOURS", "12"))
SCAN_CAP = int(os.environ.get("CONSOLE_SCAN_CAP", "2000000"))  # linhas máx. por consulta

LOGS = PREFIX / "logs"
CURRENT = LOGS / "current"
BACKUPS = DATA / "backups"
AUDIT = DATA / "audit.log"
STATIC = Path(__file__).parent / "static"
GEOIP_DIR = Path(os.environ.get("GEOIP_DIR", "/opt/zeek-console/geoip"))

CONFIG_FILES = {
    "node.cfg": PREFIX / "etc" / "node.cfg",
    "networks.cfg": PREFIX / "etc" / "networks.cfg",
    "zeekctl.cfg": PREFIX / "etc" / "zeekctl.cfg",
    "local.zeek": PREFIX / "share" / "zeek" / "site" / "local.zeek",
}
CONTROL_ACTIONS = {"start", "stop", "restart", "deploy", "check"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ARCHIVE_RE = re.compile(r"^(?P<type>[\w-]+)\.(?P<start>\d\d:\d\d:\d\d)-(?P<end>\d\d:\d\d:\d\d)\.log(\.gz)?$")

app = FastAPI(title="Zeek Console", docs_url=None, redoc_url=None)
app.add_middleware(GZipMiddleware, minimum_size=2048)
_ctl_lock = threading.Lock()


# --------------------------------------------------------------------------
# Autenticação (sessão assinada com HMAC em cookie HttpOnly)
# --------------------------------------------------------------------------
def hash_password(pw: str, iterations: int = 260_000) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), iterations)
    return f"pbkdf2_sha256:{iterations}:{salt}:{dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        algo, it, salt, digest = stored.split(":")
        assert algo == "pbkdf2_sha256"
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), int(it))
        return hmac.compare_digest(dk.hex(), digest)
    except Exception:
        return False


def _sign(payload: str) -> str:
    return hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()


# Usuários: o administrador do ambiente (CONSOLE_USER/CONSOLE_PASSWORD_HASH) é o acesso de
# emergência (perfil admin, funciona mesmo sem o banco). Os demais ficam na tabela `usuarios`
# da plataforma NDR; o módulo ndr_acesso preenche ACESSO["buscar"] e ACESSO["login"].
ACESSO: dict = {"buscar": None, "login": None}

# Rotas por perfil. "leitura" só consulta; "analista" trata alertas/investigações;
# "admin" também controla o Zeek, edita configuração, usuários, chaves e aprova respostas.
SO_ADMIN = (("POST", "/api/control/"), ("PUT", "/api/config/"), ("*", "/api/ndr/admin/"),
            ("POST", "/api/ndr/resposta/acoes/*/aprovar"), ("POST", "/api/ndr/resposta/acoes/*/rejeitar"),
            ("GET", "/api/audit"), ("GET", "/api/config/backup"))
LEITURA_POST_OK = ("/api/logout", "/api/minha-senha", "/api/ndr/hunting/buscar")
LIVRE_TROCA = ("/api/me", "/api/minha-senha", "/api/logout")


def _casa(padrao: str, caminho: str) -> bool:
    if "*" in padrao:
        a, b = padrao.split("*", 1)
        return caminho.startswith(a) and caminho.endswith(b) and "/" not in caminho[len(a):len(caminho) - len(b)]
    return caminho.startswith(padrao)


def permitido(perfil: str, metodo: str, caminho: str, query: dict | None = None) -> bool:
    if caminho.startswith("/unidade/"):
        return True        # o RBAC real é aplicado pelo proxy sobre o caminho de destino
    if perfil == "admin":
        return True
    if any((m == "*" or m == metodo) and _casa(p, caminho) for m, p in SO_ADMIN):
        return False
    if perfil == "analista":
        return True
    # leitura
    if metodo not in ("GET", "HEAD") and caminho not in LEITURA_POST_OK:
        return False
    if caminho.startswith("/api/pcap/") and caminho != "/api/pcap/status":
        return False
    if caminho == "/api/ndr/intel" and str((query or {}).get("externa", "")).lower() in ("1", "true"):
        return False
    return perfil == "leitura"


def make_session(user: str, versao: int = 0) -> str:
    payload = f"{user}|{int(time.time()) + SESSION_HOURS * 3600}|{versao}"
    raw = f"{payload}|{_sign(payload)}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def _sessao(token: str | None):
    if not token:
        return None
    try:
        user, exp, ver, sig = base64.urlsafe_b64decode(token.encode()).decode().split("|")
    except Exception:
        return None
    if not hmac.compare_digest(sig, _sign(f"{user}|{exp}|{ver}")) or int(exp) < time.time():
        return None
    return user, int(ver)


def conta(user: str, versao: int) -> dict | None:
    """Perfil da sessão, ou None se a conta não vale mais (desativada, senha trocada)."""
    if user == USER and versao == 0 and PW_HASH:
        return {"login": USER, "perfil": "admin", "trocar_senha": False, "emergencia": True}
    if ACESSO["buscar"] and user != USER:
        u = ACESSO["buscar"](user)
        if u and u["ativo"] and u["sessao_versao"] == versao:
            return {"login": user, "perfil": u["perfil"], "trocar_senha": u["trocar_senha"], "emergencia": False,
                    "nome": u.get("nome")}
    return None


def read_session(token: str | None) -> str | None:
    s = _sessao(token)
    if not s:
        return None
    c = conta(*s)
    return c["login"] if c else None


def require_user(request: Request) -> str:
    s = _sessao(request.cookies.get("zc_session"))
    c = conta(*s) if s else None
    via_chave = False
    if not c:
        # Chave de API (Bearer): usada pela console concentradora ao encaminhar para esta unidade.
        try:
            from ndr_api import verificar_chave_api
            k = verificar_chave_api(request)
        except Exception:
            k = None
        if k:
            via_chave = True
            # a trilha mostra quem agiu pela central, se o cabeçalho vier
            origem = request.headers.get("x-central-usuario", "").strip()[:64]
            login = f"central:{origem}" if origem else f"chave:{k['nome']}"[:64]
            c = {"login": login, "perfil": k["perfil"], "trocar_senha": False}
        else:
            raise HTTPException(401, "não autenticado")
    # Proteção CSRF: só a sessão de cookie é vulnerável; a chave de API (sem cookie) não precisa
    if not via_chave and request.method not in ("GET", "HEAD") and request.headers.get("x-zc") != "1":
        raise HTTPException(403, "cabeçalho ausente")
    caminho = request.url.path
    if c["trocar_senha"] and caminho not in LIVRE_TROCA:
        raise HTTPException(403, "troque a sua senha antes de continuar")
    if not permitido(c["perfil"], request.method, caminho, dict(request.query_params)):
        raise HTTPException(403, f"seu perfil ({c['perfil']}) não permite esta ação")
    request.state.conta = c
    return c["login"]


_fails: dict[str, list[float]] = collections.defaultdict(list)


class LoginIn(BaseModel):
    user: str
    password: str


@app.post("/api/login")
def login(body: LoginIn, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    now = time.time()
    _fails[ip] = [t for t in _fails[ip] if now - t < 300]
    if len(_fails[ip]) >= 5:
        raise HTTPException(429, "muitas tentativas; aguarde 5 minutos")
    conta_ok, versao = None, 0
    if hmac.compare_digest(body.user, USER):
        if PW_HASH and verify_password(body.password, PW_HASH):
            conta_ok = {"login": USER, "perfil": "admin", "trocar_senha": False}
    elif ACESSO["login"]:
        try:
            u = ACESSO["login"](body.user, body.password)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(503, "banco de usuários indisponível; use o administrador de emergência")
        if u:
            conta_ok, versao = u, u["sessao_versao"]
    else:
        verify_password(body.password, PW_HASH or "x:1:x:x")   # tempo parecido para usuário inexistente
    if not conta_ok:
        _fails[ip].append(now)
        audit("-", "login_falhou", f"{body.user}@{ip}")
        raise HTTPException(401, "usuário ou senha inválidos")
    response.set_cookie(
        "zc_session", make_session(conta_ok["login"], versao), httponly=True, samesite="strict",
        secure=request.url.scheme == "https", max_age=SESSION_HOURS * 3600,
    )
    audit(conta_ok["login"], "login", ip)
    return {"user": conta_ok["login"], "perfil": conta_ok["perfil"], "trocar_senha": conta_ok["trocar_senha"]}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("zc_session")
    return {"ok": True}


@app.get("/api/me")
def me(request: Request, user: str = Depends(require_user)):
    c = request.state.conta
    return {"user": user, "perfil": c["perfil"], "trocar_senha": c["trocar_senha"],
            "emergencia": c["emergencia"], "nome": c.get("nome")}


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------
def audit(user: str, action: str, detail: str = "") -> None:
    try:
        DATA.mkdir(parents=True, exist_ok=True)
        with AUDIT.open("a") as f:
            f.write(f"{datetime.now().isoformat(timespec='seconds')}\t{user}\t{action}\t{detail}\n")
    except OSError:
        pass


def run(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, f"comando não encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"tempo esgotado após {timeout}s"


_cache: dict[str, tuple[float, object]] = {}


def cached(key: str, ttl: float, fn):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    val = fn()
    _cache[key] = (time.time(), val)
    return val


def dir_size(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


# --------------------------------------------------------------------------
# Leitura de logs do Zeek (JSON ou TSV, .log ou .log.gz)
# --------------------------------------------------------------------------
def _open(path: Path):
    return gzip.open(path, "rt", errors="replace") if path.suffix == ".gz" else open(path, errors="replace")


class TsvParser:
    """Converte linhas TSV do Zeek em dicts usando o cabeçalho #fields."""

    def __init__(self):
        self.fields: list[str] = []
        self.sep = "\t"
        self.set_sep = ","
        self.unset = "-"
        self.empty = "(empty)"

    def header(self, line: str) -> None:
        if line.startswith("#separator"):
            self.sep = line.split(" ", 1)[1].strip().encode().decode("unicode_escape")
        elif line.startswith("#set_separator"):
            self.set_sep = line.split(self.sep, 1)[1].strip()
        elif line.startswith("#unset_field"):
            self.unset = line.split(self.sep, 1)[1].strip()
        elif line.startswith("#empty_field"):
            self.empty = line.split(self.sep, 1)[1].strip()
        elif line.startswith("#fields"):
            self.fields = line.rstrip("\n").split(self.sep)[1:]

    def parse(self, line: str) -> dict | None:
        if not self.fields:
            return None
        rec = {}
        for k, v in zip(self.fields, line.rstrip("\n").split(self.sep)):
            if v == self.unset:
                continue
            if v == self.empty:
                rec[k] = []
                continue
            if k == "ts":
                try:
                    v = float(v)
                except ValueError:
                    pass
            rec[k] = v
        return rec


def iter_file(path: Path, reverse: bool = False) -> Iterator[tuple[str, dict | None]]:
    """Gera (linha_bruta, parser) — o parse é adiado para depois do pré-filtro."""
    tsv = TsvParser()
    try:
        f = _open(path)
    except OSError:
        return
    with f:
        if not reverse or path.suffix == ".gz":
            lines = f
            for line in lines:
                if line.startswith("#"):
                    tsv.header(line)
                    continue
                yield line, tsv
            return
    # leitura reversa (arquivo atual, sem compressão): cabeçalho primeiro
    with open(path, errors="replace") as f:
        for _ in range(10):
            line = f.readline()
            if line.startswith("#"):
                tsv.header(line)
            else:
                break
    for line in reverse_lines(path):
        if line and not line.startswith("#"):
            yield line, tsv


def reverse_lines(path: Path, block: int = 1 << 16) -> Iterator[str]:
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        rest = b""
        while pos > 0:
            step = min(block, pos)
            pos -= step
            f.seek(pos)
            chunk = f.read(step) + rest
            parts = chunk.split(b"\n")
            rest = parts[0]
            for p in reversed(parts[1:]):
                if p:
                    yield p.decode(errors="replace")
        if rest:
            yield rest.decode(errors="replace")


def parse_line(line: str, tsv: TsvParser) -> dict | None:
    if line.startswith("{"):
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            return None
    return tsv.parse(line)


def archive_dirs() -> list[str]:
    return sorted(
        (p.name for p in LOGS.glob("*") if p.is_dir() and DATE_RE.match(p.name)), reverse=True
    )


def files_for(log_type: str, date: str) -> list[tuple[Path, bool]]:
    """Arquivos de um tipo de log, do mais recente para o mais antigo. (path, é_atual)"""
    if date == "current":
        p = CURRENT / f"{log_type}.log"
        return [(p, True)] if p.exists() else []
    if not DATE_RE.match(date):
        raise HTTPException(400, "data inválida")
    out = []
    for p in (LOGS / date).glob(f"{log_type}.*.log*"):
        m = ARCHIVE_RE.match(p.name)
        if m and m["type"] == log_type:
            out.append((m["start"], p))
    return [(p, False) for _, p in sorted(out, reverse=True)]


def archive_files_since(log_type: str, cutoff: float) -> list[Path]:
    """Arquivos arquivados cujo intervalo termina depois do corte."""
    out = []
    cut_day = datetime.fromtimestamp(cutoff).date()
    for d in archive_dirs():
        day = datetime.strptime(d, "%Y-%m-%d").date()
        if day < cut_day - timedelta(days=1):
            break
        for p in (LOGS / d).glob(f"{log_type}.*.log*"):
            m = ARCHIVE_RE.match(p.name)
            if not m or m["type"] != log_type:
                continue
            end = datetime.strptime(f"{d} {m['end']}", "%Y-%m-%d %H:%M:%S")
            start = datetime.strptime(f"{d} {m['start']}", "%Y-%m-%d %H:%M:%S")
            if end < start:  # atravessa a meia-noite
                end += timedelta(days=1)
            if end.timestamp() >= cutoff:
                out.append(p)
    return out


# ---- Consulta: "campo=valor campo!=valor campo>10 texto livre" ----------
COND_RE = re.compile(r"^([\w.\-]+)(!=|>=|<=|=|>|<)(.*)$")


def compile_query(q: str):
    words, conds = [], []
    for tok in shlex.split(q or ""):
        m = COND_RE.match(tok)
        if m:
            conds.append((m[1], m[2], m[3]))
        else:
            words.append(tok.lower())
    # pré-filtro barato na linha bruta antes do parse
    pre = words + [v.lower().strip("*") for _, op, v in conds if op == "=" and v.strip("*")]

    def num(x):
        try:
            return float(x)
        except (TypeError, ValueError):
            return None

    def match(rec: dict) -> bool:
        for field, op, val in conds:
            got = rec.get(field)
            if isinstance(got, list):
                got = ",".join(map(str, got))
            if op in ("=", "!="):
                hit = got is not None and fnmatch.fnmatch(str(got).lower(), val.lower())
                if (op == "=") != hit:
                    return False
            else:
                a, b = num(got), num(val)
                if a is None or b is None:
                    return False
                if not {">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}[op]:
                    return False
        return True

    return pre, match


@app.get("/api/logs")
def list_logs(user: str = Depends(require_user)):
    current = []
    if CURRENT.exists():
        for p in sorted(CURRENT.glob("*.log")):
            st = p.stat()
            current.append({"type": p.stem, "size": st.st_size, "mtime": st.st_mtime})
    return {"current": current, "dates": archive_dirs()}


@app.get("/api/logs/{log_type}")
def query_logs(log_type: str, date: str = "current", q: str = "", limit: int = 200,
               user: str = Depends(require_user)):
    if not re.match(r"^[\w-]+$", log_type):
        raise HTTPException(400, "tipo inválido")
    limit = max(1, min(limit, 2000))
    try:
        pre, match = compile_query(q)
    except ValueError as e:
        raise HTTPException(400, f"consulta inválida: {e}")
    rows, scanned, truncated = [], 0, False
    for path, is_current in files_for(log_type, date):
        need = limit - len(rows)
        if need <= 0:
            break
        if is_current:  # do fim para o começo: já sai em ordem decrescente
            for line, tsv in iter_file(path, reverse=True):
                scanned += 1
                if scanned > SCAN_CAP:
                    truncated = True
                    break
                low = line.lower()
                if pre and not all(w in low for w in pre):
                    continue
                rec = parse_line(line, tsv)
                if rec is not None and match(rec):
                    rows.append(rec)
                    if len(rows) >= limit:
                        break
        else:  # .gz: lê para frente e guarda só os últimos N
            buf: collections.deque = collections.deque(maxlen=need)
            for line, tsv in iter_file(path):
                scanned += 1
                if scanned > SCAN_CAP:
                    truncated = True
                    break
                low = line.lower()
                if pre and not all(w in low for w in pre):
                    continue
                rec = parse_line(line, tsv)
                if rec is not None and match(rec):
                    buf.append(rec)
            rows.extend(reversed(buf))
        if truncated:
            break
    cols: list[str] = []
    for r in rows[:50]:
        for k in r:
            if k not in cols:
                cols.append(k)
    return {"rows": rows, "columns": cols, "scanned": scanned, "truncated": truncated}


# --------------------------------------------------------------------------
# Status e controle
# --------------------------------------------------------------------------
def parse_status(out: str) -> list[dict]:
    nodes, header_seen = [], False
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "Name" and "Status" in parts:
            header_seen = True
            continue
        if header_seen and len(parts) >= 4:
            nodes.append({
                "name": parts[0], "type": parts[1], "host": parts[2], "status": parts[3],
                "pid": parts[4] if len(parts) > 4 else "",
                "started": " ".join(parts[5:]),
            })
    return nodes


def iface_stats() -> dict | None:
    if not IFACE:
        return None
    base = Path("/sys/class/net") / IFACE
    if not base.exists():
        return {"name": IFACE, "error": "placa não encontrada"}
    st = {}
    for k in ("rx_packets", "rx_bytes", "rx_dropped", "rx_errors", "rx_missed_errors"):
        try:
            st[k] = int((base / "statistics" / k).read_text())
        except OSError:
            pass
    try:
        st["operstate"] = (base / "operstate").read_text().strip()
        st["promisc"] = bool(int((base / "flags").read_text(), 16) & 0x100)
    except (OSError, ValueError):
        pass
    return {"name": IFACE, **st}


def last_record(path: Path) -> dict | None:
    if not path.exists():
        return None
    for line, tsv in iter_file(path, reverse=True):
        rec = parse_line(line, tsv)
        if rec:
            return rec
    return None


@app.get("/api/status")
def status(user: str = Depends(require_user)):
    rc, out = run(ZEEKCTL + ["status"], timeout=30)
    rc2, net = run(ZEEKCTL + ["netstats"], timeout=30)
    netstats = []
    for line in net.splitlines():
        m = re.match(r"^\s*([\w-]+):\s+[\d.]+\s+(.*)$", line)
        if m:
            kv = dict(x.split("=", 1) for x in m[2].split() if "=" in x)
            netstats.append({"node": m[1], **{k: int(v) for k, v in kv.items() if v.isdigit()}})
    version = cached("version", 3600, lambda: run([ZEEK_BIN, "--version"])[1])
    disk = None
    if LOGS.exists():
        du = shutil.disk_usage(LOGS)
        disk = {"total": du.total, "used": du.used, "free": du.free,
                "logs_bytes": cached("logsize", 120, lambda: dir_size(LOGS))}
    last_log = None
    if CURRENT.exists():
        mt = [p.stat().st_mtime for p in CURRENT.glob("*.log")]
        last_log = max(mt) if mt else None
    return {
        "version": version,
        "zeekctl_rc": rc,
        "zeekctl_output": out,
        "nodes": parse_status(out),
        "netstats": netstats,
        "iface": iface_stats(),
        "disk": disk,
        "last_log_write": last_log,
        "capture_loss": last_record(CURRENT / "capture_loss.log"),
        "now": time.time(),
    }


@app.post("/api/control/{action}")
def control(action: str, user: str = Depends(require_user)):
    if action not in CONTROL_ACTIONS:
        raise HTTPException(400, "ação inválida")
    if not _ctl_lock.acquire(blocking=False):
        raise HTTPException(409, "já existe uma operação do zeekctl em andamento")
    try:
        audit(user, f"zeekctl {action}")
        rc, out = run(ZEEKCTL + [action], timeout=600)
        audit(user, f"zeekctl {action} -> rc={rc}")
        return {"action": action, "rc": rc, "output": out}
    finally:
        _ctl_lock.release()


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------
def records_since(log_type: str, cutoff: float, cap: int, contains: str | None = None):
    """Registros com ts >= corte, do atual + arquivados. Gera None se passar do limite."""
    paths = archive_files_since(log_type, cutoff)
    cur = CURRENT / f"{log_type}.log"
    if cur.exists():
        paths.append(cur)
    n = 0
    for p in paths:
        for line, tsv in iter_file(p):
            if contains and contains not in line:
                continue
            rec = parse_line(line, tsv)
            if not rec:
                continue
            ts = rec.get("ts")
            if not isinstance(ts, (int, float)) or ts < cutoff:
                continue
            n += 1
            if n > cap:
                yield None
                return
            yield rec


def _n(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def top(counter: collections.Counter, n: int = 10) -> list[dict]:
    return [{"key": str(k), "value": v} for k, v in counter.most_common(n)]


def build_dashboard(minutes: int) -> dict:
    now = time.time()
    cutoff = now - minutes * 60
    bucket = max(60, minutes * 60 // 60)  # ~60 barras
    nb = int((now - cutoff) // bucket) + 1
    timeline_c = [0] * nb
    timeline_b = [0] * nb

    conns = bytes_total = 0
    src, dst, src_bytes = collections.Counter(), collections.Counter(), collections.Counter()
    ports, services, states = collections.Counter(), collections.Counter(), collections.Counter()
    hosts: set[str] = set()
    sampled = False
    for rec in records_since("conn", cutoff, cap=1_500_000):
        if rec is None:
            sampled = True
            break
        conns += 1
        b = _n(rec.get("orig_bytes")) + _n(rec.get("resp_bytes"))
        bytes_total += b
        o, r = rec.get("id.orig_h"), rec.get("id.resp_h")
        src[o] += 1
        dst[r] += 1
        src_bytes[o] += b
        hosts.add(o)
        hosts.add(r)
        ports[f"{rec.get('id.resp_p')}/{rec.get('proto')}"] += 1
        services[rec.get("service") or "(desconhecido)"] += 1
        states[rec.get("conn_state") or "-"] += 1
        i = int((rec["ts"] - cutoff) // bucket)
        if 0 <= i < nb:
            timeline_c[i] += 1
            timeline_b[i] += b

    notices = []
    for rec in records_since("notice", cutoff, cap=50_000):
        if rec is None:
            break
        notices.append({k: rec.get(k) for k in ("ts", "note", "msg", "src", "dst", "p", "sub", "uid",
                                                 "severidade", "categoria")})
    notices.sort(key=lambda x: x["ts"] or 0, reverse=True)
    notice_types = collections.Counter(n["note"] for n in notices)
    notice_sev = collections.Counter(n.get("severidade") or "media" for n in notices)
    notice_cat = collections.Counter(n.get("categoria") or "outros" for n in notices)

    weird = collections.Counter()
    for rec in records_since("weird", cutoff, cap=200_000):
        if rec is None:
            break
        weird[rec.get("name")] += 1

    dns_q, nx = collections.Counter(), 0
    for rec in records_since("dns", cutoff, cap=500_000):
        if rec is None:
            break
        if rec.get("query"):
            dns_q[rec["query"]] += 1
        if rec.get("rcode_name") == "NXDOMAIN":
            nx += 1

    tls = collections.Counter()
    for rec in records_since("ssl", cutoff, cap=300_000):
        if rec is None:
            break
        if rec.get("server_name"):
            tls[rec["server_name"]] += 1

    http = collections.Counter()
    for rec in records_since("http", cutoff, cap=300_000):
        if rec is None:
            break
        if rec.get("host"):
            http[rec["host"]] += 1

    return {
        "minutes": minutes, "generated": now, "sampled": sampled,
        "totals": {"conns": conns, "bytes": bytes_total, "hosts": len(hosts - {None}),
                   "notices": len(notices), "weird": sum(weird.values()), "nxdomain": nx},
        "timeline": {"start": cutoff, "bucket": bucket, "conns": timeline_c, "bytes": timeline_b},
        "top_src": top(src), "top_dst": top(dst),
        "top_src_bytes": top(src_bytes), "top_ports": top(ports),
        "services": top(services, 12), "conn_states": top(states, 12),
        "notices": notices[:100], "notice_types": top(notice_types),
        "notice_sev": dict(notice_sev), "notice_cat": top(notice_cat, 15),
        "weird": top(weird), "dns": top(dns_q), "tls": top(tls), "http": top(http),
    }


@app.get("/api/dashboard")
def dashboard(minutes: int = 60, user: str = Depends(require_user)):
    minutes = max(5, min(minutes, 7 * 24 * 60))
    return cached(f"dash{minutes}", 20, lambda: build_dashboard(minutes))


# --------------------------------------------------------------------------
# Configuração
# --------------------------------------------------------------------------
def config_map() -> dict[str, Path]:
    files = dict(CONFIG_FILES)
    site = CONFIG_FILES["local.zeek"].parent
    for p in sorted(site.glob("*.zeek")):
        files.setdefault(f"site/{p.name}", p)
    files.pop("site/local.zeek", None)
    alertas = site / "alertas"
    for nome, p in (("alertas/alertas.cfg", alertas / "alertas.cfg"),
                    ("alertas/intel/manual.dat", alertas / "intel" / "manual.dat")):
        if p.exists():
            files[nome] = p
    return files


def cfg_path(name: str) -> Path:
    files = config_map()
    if name not in files:
        raise HTTPException(404, "arquivo não gerenciado")
    return files[name]


def backup_name(name: str) -> str:
    return name.replace("/", "__")


@app.get("/api/config")
def list_config(user: str = Depends(require_user)):
    out = []
    for name, p in config_map().items():
        out.append({"name": name, "path": str(p), "exists": p.exists(),
                    "writable": os.access(p, os.W_OK) if p.exists() else False,
                    "mtime": p.stat().st_mtime if p.exists() else None})
    return out


@app.get("/api/config/file")
def get_config(name: str, user: str = Depends(require_user)):
    p = cfg_path(name)
    if not p.exists():
        raise HTTPException(404, "arquivo não existe")
    return {"name": name, "path": str(p), "content": p.read_text(errors="replace"),
            "mtime": p.stat().st_mtime}


class ConfigIn(BaseModel):
    name: str
    content: str
    mtime: float | None = None  # para detectar edição concorrente


@app.put("/api/config/file")
def put_config(body: ConfigIn, user: str = Depends(require_user)):
    p = cfg_path(body.name)
    if len(body.content.encode()) > 1_000_000:
        raise HTTPException(413, "arquivo muito grande")
    if body.mtime and p.exists() and abs(p.stat().st_mtime - body.mtime) > 0.001:
        raise HTTPException(409, "o arquivo foi alterado por outra pessoa; recarregue antes de salvar")
    BACKUPS.mkdir(parents=True, exist_ok=True)
    if p.exists():
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest = BACKUPS / f"{backup_name(body.name)}.{stamp}"
        n = 1
        while dest.exists():  # dois salvamentos no mesmo segundo
            n += 1
            dest = BACKUPS / f"{backup_name(body.name)}.{stamp}-{n}"
        shutil.copy2(p, dest)
    try:
        with open(p, "w") as f:  # escreve no lugar para preservar dono/permissões
            f.write(body.content)
    except PermissionError:
        raise HTTPException(403, f"sem permissão de escrita em {p}")
    audit(user, "config_salva", body.name)
    return {"ok": True, "mtime": p.stat().st_mtime}


@app.get("/api/config/backups")
def list_backups(name: str, user: str = Depends(require_user)):
    cfg_path(name)
    pref = backup_name(name) + "."
    items = sorted((b for b in BACKUPS.glob(pref + "*")), reverse=True) if BACKUPS.exists() else []
    return [{"id": b.name, "stamp": b.name[len(pref):], "size": b.stat().st_size} for b in items[:50]]


@app.get("/api/config/backup")
def get_backup(name: str, id: str, user: str = Depends(require_user)):
    cfg_path(name)
    if "/" in id or not id.startswith(backup_name(name) + "."):
        raise HTTPException(400, "backup inválido")
    b = BACKUPS / id
    if not b.exists():
        raise HTTPException(404, "backup não encontrado")
    return {"content": b.read_text(errors="replace")}


@app.get("/api/audit")
def get_audit(user: str = Depends(require_user)):
    if not AUDIT.exists():
        return []
    lines = list(reverse_lines(AUDIT))[:200]
    return [dict(zip(("ts", "user", "action", "detail"), (l.split("\t") + ["", "", "", ""])[:4]))
            for l in lines]


# --------------------------------------------------------------------------
# Alertas (notice.log): filtros por categoria/severidade/tipo e registros relacionados
# --------------------------------------------------------------------------
SEV_ORDEM = {"critica": 0, "alta": 1, "media": 2, "baixa": 3}
TIPOS_RELACIONADOS = ["conn", "dns", "http", "ssl", "files", "ssh", "ftp", "smtp", "smb_files", "smb_mapping",
                      "dce_rpc", "kerberos", "ntlm", "rdp", "dhcp", "snmp", "irc", "socks", "weird", "intel",
                      "signatures", "x509", "software"]


def files_between(log_type: str, start: float, end: float) -> list[Path]:
    """Arquivos (arquivados + atual) que podem ter registros entre start e end."""
    out = []
    d0 = datetime.fromtimestamp(start).date() - timedelta(days=1)
    d1 = datetime.fromtimestamp(end).date() + timedelta(days=1)
    for d in archive_dirs():
        day = datetime.strptime(d, "%Y-%m-%d").date()
        if day < d0 or day > d1:
            continue
        for p in (LOGS / d).glob(f"{log_type}.*.log*"):
            m = ARCHIVE_RE.match(p.name)
            if not m or m["type"] != log_type:
                continue
            fs = datetime.strptime(f"{d} {m['start']}", "%Y-%m-%d %H:%M:%S").timestamp()
            fe = datetime.strptime(f"{d} {m['end']}", "%Y-%m-%d %H:%M:%S").timestamp()
            if fe < fs:
                fe += 86400
            if fs <= end and fe >= start:
                out.append(p)
    cur = CURRENT / f"{log_type}.log"
    if cur.exists() and end >= time.time() - 3 * 3600:
        out.append(cur)
    return out


def records_between(log_type: str, start: float, end: float, contains: str | None = None,
                    limit: int = 200, match=None) -> list[dict]:
    rows = []
    for p in files_between(log_type, start, end):
        for line, tsv in iter_file(p):
            if contains and contains not in line:
                continue
            rec = parse_line(line, tsv)
            if not rec:
                continue
            ts = rec.get("ts")
            if not isinstance(ts, (int, float)) or ts < start or ts > end:
                continue
            if match and not match(rec):
                continue
            rows.append(rec)
            if len(rows) >= limit:
                return rows
    return rows


def _alertas_janela(minutes: int) -> list[dict]:
    cutoff = time.time() - minutes * 60
    out = []
    for rec in records_since("notice", cutoff, cap=200_000):
        if rec is None:
            break
        out.append(rec)
    out.sort(key=lambda r: r.get("ts") or 0, reverse=True)
    return out


@app.get("/api/alertas")
def list_alertas(minutes: int = 1440, categoria: str = "", severidade: str = "", tipo: str = "",
                 q: str = "", limit: int = 500, user: str = Depends(require_user)):
    minutes = max(5, min(minutes, 31 * 24 * 60))
    limit = max(1, min(limit, 5000))
    todos = cached(f"alertas{minutes}", 20, lambda: _alertas_janela(minutes))

    def cat(r):
        return r.get("categoria") or "outros"

    def sev(r):
        return r.get("severidade") or "media"

    # contagens da janela inteira (para os botões de filtro)
    por_cat = collections.Counter(cat(r) for r in todos)
    por_sev = collections.Counter(sev(r) for r in todos)
    sevs = {s for s in severidade.split(",") if s}
    cats = {c for c in categoria.split(",") if c}

    rows = todos
    if sevs:
        rows = [r for r in rows if sev(r) in sevs]
    if cats:
        rows = [r for r in rows if cat(r) in cats]
    # tipos disponíveis depois dos filtros de severidade/categoria
    por_tipo = collections.Counter(r.get("note") or "?" for r in rows)
    if tipo:
        rows = [r for r in rows if r.get("note") == tipo]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in " ".join(str(r.get(k) or "") for k in
                                                  ("note", "msg", "sub", "src", "dst", "uid", "id.orig_h", "id.resp_h")).lower()]
    return {
        "minutes": minutes, "total": len(todos), "matched": len(rows),
        "rows": rows[:limit],
        "categorias": [{"key": k, "value": v} for k, v in por_cat.most_common()],
        "severidades": dict(por_sev),
        "tipos": [{"key": k, "value": v} for k, v in por_tipo.most_common()],
    }


@app.get("/api/alerta/relacionados")
def alerta_relacionados(ts: float, uid: str = "", src: str = "", dst: str = "",
                        user: str = Depends(require_user)):
    """Registros dos logs ligados a um alerta: pela conexão (uid) ou, sem uid,
    pela atividade da origem/destino nos minutos em volta do alerta."""
    for a in (src, dst):
        if a:
            try:
                ipaddress.ip_address(a)
            except ValueError:
                raise HTTPException(400, "IP inválido")
    if uid and not re.match(r"^[A-Za-z0-9]{6,40}$", uid):
        raise HTTPException(400, "uid inválido")

    out: dict[str, list] = {}
    modo = ""
    if uid:
        # acha a conexão para saber quando ela começou (pode ter começado bem antes do alerta)
        conn = records_between("conn", ts - 6 * 3600, ts + 3600, contains=uid, limit=1,
                               match=lambda r: r.get("uid") == uid)
        if conn:
            ini = conn[0]["ts"] - 60
            fim = conn[0]["ts"] + float(conn[0].get("duration") or 0) + 120
        else:
            ini, fim = ts - 900, ts + 300
        for t in TIPOS_RELACIONADOS:
            def tem_uid(r, u=uid):
                if r.get("uid") == u:
                    return True
                v = r.get("uids") or r.get("conn_uids") or []
                return u in v if isinstance(v, list) else u in str(v)
            recs = records_between(t, ini, fim, contains=uid, limit=100, match=tem_uid)
            if recs:
                out[t] = recs
        modo = "uid"
    if not out and (src or dst):
        ini, fim = ts - 300, ts + 120
        ips = [a for a in (src, dst) if a]

        def envolve(r):
            campos = (r.get("id.orig_h"), r.get("id.resp_h"))
            if src and dst:
                return src in campos and dst in campos
            return any(a in campos for a in ips)

        for t in ("conn", "dns", "http", "ssl", "files", "kerberos", "ntlm", "smb_mapping", "dce_rpc", "weird"):
            recs = records_between(t, ini, fim, contains=ips[0], limit=100, match=envolve)
            if recs:
                out[t] = recs
        modo = "atividade"
    return {"modo": modo, "logs": out}


# --------------------------------------------------------------------------
# IPs e origens (geolocalização offline com bases .mmdb: DB-IP Lite ou MaxMind)
# --------------------------------------------------------------------------
try:
    import maxminddb  # type: ignore
except ImportError:  # a console funciona sem geolocalização
    maxminddb = None

GEO_CANDIDATES = {
    "city": ["dbip-city-lite.mmdb", "GeoLite2-City.mmdb", "city.mmdb"],
    "asn": ["dbip-asn-lite.mmdb", "GeoLite2-ASN.mmdb", "asn.mmdb"],
}
GEO_SEARCH = [GEOIP_DIR, Path("/usr/share/GeoIP"), Path("/var/lib/GeoIP")]


class GeoDB:
    """Abre as bases sob demanda e recarrega quando o arquivo é atualizado."""

    def __init__(self):
        self.readers: dict[str, tuple[Path, float, object]] = {}
        self.cache: dict[str, dict] = {}
        self.checked = 0.0
        self.lock = threading.Lock()

    def _find(self, kind: str) -> Path | None:
        for d in GEO_SEARCH:
            for name in GEO_CANDIDATES[kind]:
                p = d / name
                if p.exists():
                    return p
        return None

    def _refresh(self) -> None:
        if time.time() - self.checked < 60:
            return
        self.checked = time.time()
        if maxminddb is None:
            return
        with self.lock:
            for kind in GEO_CANDIDATES:
                p = self._find(kind)
                cur = self.readers.get(kind)
                if p is None:
                    self.readers.pop(kind, None)
                    continue
                mt = p.stat().st_mtime
                if cur and cur[0] == p and cur[1] == mt:
                    continue
                try:
                    self.readers[kind] = (p, mt, maxminddb.open_database(str(p)))
                    self.cache.clear()
                except Exception:
                    self.readers.pop(kind, None)

    def info(self) -> dict:
        self._refresh()
        out = {"available": maxminddb is not None}
        for kind in GEO_CANDIDATES:
            r = self.readers.get(kind)
            out[kind] = {"path": str(r[0]), "updated": r[1],
                         "build": getattr(r[2].metadata(), "build_epoch", None)} if r else None
        return out

    def lookup(self, ip: str) -> dict:
        self._refresh()
        hit = self.cache.get(ip)
        if hit is not None:
            return hit
        g: dict = {}
        r = self.readers.get("city")
        if r:
            try:
                d = r[2].get(ip) or {}
                c = d.get("country") or d.get("registered_country") or {}
                names = c.get("names") or {}
                g["country"] = c.get("iso_code")
                g["country_name"] = names.get("pt-BR") or names.get("en")
                sub = (d.get("subdivisions") or [{}])[0].get("names") or {}
                g["region"] = sub.get("pt-BR") or sub.get("en")
                cn = (d.get("city") or {}).get("names") or {}
                g["city"] = cn.get("pt-BR") or cn.get("en")
                loc = d.get("location") or {}
                if loc.get("latitude") is not None:
                    g["lat"], g["lon"] = loc["latitude"], loc["longitude"]
            except (ValueError, TypeError):
                pass
        r = self.readers.get("asn")
        if r:
            try:
                d = r[2].get(ip) or {}
                g["asn"] = d.get("autonomous_system_number")
                g["org"] = d.get("autonomous_system_organization")
            except (ValueError, TypeError):
                pass
        g = {k: v for k, v in g.items() if v is not None}
        if len(self.cache) > 300_000:
            self.cache.clear()
        self.cache[ip] = g
        return g


GEO = GeoDB()


def local_networks() -> list:
    p = CONFIG_FILES["networks.cfg"]

    def load():
        nets = []
        if p.exists():
            for line in p.read_text(errors="replace").splitlines():
                tok = line.split("#", 1)[0].split()
                if tok:
                    try:
                        nets.append(ipaddress.ip_network(tok[0], strict=False))
                    except ValueError:
                        pass
        return nets

    mt = p.stat().st_mtime if p.exists() else 0
    return cached(f"nets{mt}", 3600, load)


def classify(ip: str) -> str:
    """interno (networks.cfg) | privado (RFC1918 etc. fora do networks.cfg) | externo"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalido"
    if any(a in n for n in local_networks()):
        return "interno"
    if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
        return "privado"
    return "externo"


def build_ip_index(minutes: int) -> dict:
    cutoff = time.time() - minutes * 60
    ips: dict[str, dict] = {}

    def get(ip):
        r = ips.get(ip)
        if r is None:
            r = ips[ip] = {"ip": ip, "conns_out": 0, "conns_in": 0, "bytes_out": 0, "bytes_in": 0,
                           "first": None, "last": None, "_peers": set(), "notices": 0,
                           "_names": collections.Counter()}
        return r

    sampled = False
    for rec in records_since("conn", cutoff, cap=2_000_000):
        if rec is None:
            sampled = True
            break
        o, d, ts = rec.get("id.orig_h"), rec.get("id.resp_h"), rec["ts"]
        if not o or not d:
            continue
        ob, rb = _n(rec.get("orig_bytes")), _n(rec.get("resp_bytes"))
        for ip, peer, out in ((o, d, True), (d, o, False)):
            r = get(ip)
            if out:
                r["conns_out"] += 1
                r["bytes_out"] += ob
                r["bytes_in"] += rb
            else:
                r["conns_in"] += 1
                r["bytes_out"] += rb
                r["bytes_in"] += ob
            if r["first"] is None or ts < r["first"]:
                r["first"] = ts
            if r["last"] is None or ts > r["last"]:
                r["last"] = ts
            if len(r["_peers"]) < 5000:
                r["_peers"].add(peer)

    # nomes: respostas de DNS (domínio -> IP) e SNI/Host de quem responde
    for rec in records_since("dns", cutoff, cap=1_000_000):
        if rec is None:
            break
        q, ans = rec.get("query"), rec.get("answers")
        if not q or not ans:
            continue
        if isinstance(ans, str):
            ans = ans.split(",")
        for a in ans:
            if a in ips:
                ips[a]["_names"][q] += 1
    for log, field in (("ssl", "server_name"), ("http", "host")):
        for rec in records_since(log, cutoff, cap=500_000):
            if rec is None:
                break
            name, d = rec.get(field), rec.get("id.resp_h")
            if name and d in ips:
                ips[d]["_names"][name] += 1
    for rec in records_since("notice", cutoff, cap=100_000):
        if rec is None:
            break
        for k in ("src", "dst"):
            if rec.get(k) in ips:
                ips[rec[k]]["notices"] += 1

    for r in ips.values():
        r["peers"] = len(r.pop("_peers"))
        r["names"] = [n for n, _ in r.pop("_names").most_common(5)]
        r["kind"] = classify(r["ip"])
    return {"ips": ips, "sampled": sampled, "generated": time.time()}


SORT_KEYS = {"conns": lambda r: r["conns_out"] + r["conns_in"], "bytes": lambda r: r["bytes_out"] + r["bytes_in"],
             "bytes_out": lambda r: r["bytes_out"], "bytes_in": lambda r: r["bytes_in"],
             "peers": lambda r: r["peers"], "last": lambda r: r["last"] or 0,
             "notices": lambda r: r["notices"], "ip": None}


@app.get("/api/ips")
def list_ips(minutes: int = 60, scope: str = "externo", q: str = "", country: str = "", asn: int = 0, city: str = "",
             sort: str = "conns", limit: int = 500, user: str = Depends(require_user)):
    minutes = max(5, min(minutes, 7 * 24 * 60))
    limit = max(1, min(limit, 5000))
    idx = cached(f"ips{minutes}", 30, lambda: build_ip_index(minutes))
    rows = []
    for r in idx["ips"].values():
        if scope == "externo" and r["kind"] != "externo":
            continue
        if scope == "interno" and r["kind"] not in ("interno", "privado"):
            continue
        rows.append({**r, **GEO.lookup(r["ip"])})

    # agregados (antes dos filtros de país/ASN/busca, para o mapa ficar completo)
    countries: dict[str, dict] = {}
    asns: dict[int, dict] = {}
    points: dict[tuple, dict] = {}
    for r in rows:
        c = r.get("country") or "??"
        a = countries.setdefault(c, {"iso": c, "name": r.get("country_name"), "ips": 0, "conns": 0, "bytes": 0})
        a["ips"] += 1
        a["conns"] += r["conns_out"] + r["conns_in"]
        a["bytes"] += r["bytes_out"] + r["bytes_in"]
        if r.get("asn"):
            b = asns.setdefault(r["asn"], {"asn": r["asn"], "org": r.get("org"), "ips": 0, "conns": 0, "bytes": 0})
            b["ips"] += 1
            b["conns"] += r["conns_out"] + r["conns_in"]
            b["bytes"] += r["bytes_out"] + r["bytes_in"]
        if "lat" in r:
            key = (round(r["lat"], 1), round(r["lon"], 1))
            pt = points.setdefault(key, {"lat": key[0], "lon": key[1], "city": r.get("city"),
                                         "iso": r.get("country"), "ips": 0, "conns": 0})
            pt["ips"] += 1
            pt["conns"] += r["conns_out"] + r["conns_in"]

    total_ips = len(rows)
    with_notices = sum(1 for r in rows if r["notices"])
    if country:
        rows = [r for r in rows if (r.get("country") or "??") == country.upper()]
    if city:
        rows = [r for r in rows if (r.get("city") or "") == city]
    if asn:
        rows = [r for r in rows if r.get("asn") == asn]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in " ".join(str(v) for v in (
            r["ip"], r.get("country"), r.get("country_name"), r.get("city"), r.get("region"),
            r.get("org"), r.get("asn"), " ".join(r["names"]))).lower()]
    key = SORT_KEYS.get(sort, SORT_KEYS["conns"])
    if key is None:
        rows.sort(key=lambda r: ipaddress.ip_address(r["ip"]).packed if ":" not in r["ip"] else b"\xff" + ipaddress.ip_address(r["ip"]).packed)
    else:
        rows.sort(key=key, reverse=True)
    return {
        "minutes": minutes, "scope": scope, "generated": idx["generated"], "sampled": idx["sampled"],
        "total_ips": total_ips, "matched": len(rows), "rows": rows[:limit],
        "countries": sorted(countries.values(), key=lambda x: x["conns"], reverse=True),
        "asns": sorted(asns.values(), key=lambda x: x["conns"], reverse=True)[:50],
        "asn_total": len(asns), "with_notices": with_notices,
        "points": sorted(points.values(), key=lambda x: x["conns"], reverse=True)[:400],
        "geo": GEO.info(),
    }


@app.get("/api/ip/{ip}")
def ip_detail(ip: str, minutes: int = 1440, user: str = Depends(require_user)):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(400, "IP inválido")
    minutes = max(5, min(minutes, 7 * 24 * 60))
    cutoff = time.time() - minutes * 60
    now = time.time()
    bucket = max(60, minutes * 60 // 60)
    nb = int((now - cutoff) // bucket) + 1
    tl = [0] * nb
    st = {"conns_out": 0, "conns_in": 0, "bytes_out": 0, "bytes_in": 0, "first": None, "last": None}
    peers: dict[str, list] = {}
    ports_out, ports_in = collections.Counter(), collections.Counter()
    services, states = collections.Counter(), collections.Counter()
    for rec in records_since("conn", cutoff, cap=2_000_000, contains=ip):
        if rec is None:
            break
        o, d = rec.get("id.orig_h"), rec.get("id.resp_h")
        if ip not in (o, d):
            continue
        ob, rb = _n(rec.get("orig_bytes")), _n(rec.get("resp_bytes"))
        out = o == ip
        peer = d if out else o
        port = f"{rec.get('id.resp_p')}/{rec.get('proto')}"
        if out:
            st["conns_out"] += 1
            st["bytes_out"] += ob
            st["bytes_in"] += rb
            ports_out[port] += 1
        else:
            st["conns_in"] += 1
            st["bytes_out"] += rb
            st["bytes_in"] += ob
            ports_in[port] += 1
        services[rec.get("service") or "(desconhecido)"] += 1
        states[rec.get("conn_state") or "-"] += 1
        ts = rec["ts"]
        st["first"] = ts if st["first"] is None else min(st["first"], ts)
        st["last"] = ts if st["last"] is None else max(st["last"], ts)
        p = peers.setdefault(peer, [0, 0])
        p[0] += 1
        p[1] += ob + rb
        i = int((ts - cutoff) // bucket)
        if 0 <= i < nb:
            tl[i] += 1

    names, queries = collections.Counter(), collections.Counter()
    for rec in records_since("dns", cutoff, cap=1_000_000, contains=ip):
        if rec is None:
            break
        ans = rec.get("answers") or []
        if isinstance(ans, str):
            ans = ans.split(",")
        if ip in ans and rec.get("query"):
            names[rec["query"]] += 1
        if rec.get("id.orig_h") == ip and rec.get("query"):
            queries[rec["query"]] += 1
    sni_served, sni_visited = collections.Counter(), collections.Counter()
    for log, field in (("ssl", "server_name"), ("http", "host")):
        for rec in records_since(log, cutoff, cap=500_000, contains=ip):
            if rec is None:
                break
            n = rec.get(field)
            if not n:
                continue
            if rec.get("id.resp_h") == ip:
                sni_served[n] += 1
            elif rec.get("id.orig_h") == ip:
                sni_visited[n] += 1
    notices = []
    for rec in records_since("notice", cutoff, cap=100_000, contains=ip):
        if rec is None:
            break
        if ip in (rec.get("src"), rec.get("dst"), rec.get("id.orig_h"), rec.get("id.resp_h")):
            notices.append({k: rec.get(k) for k in ("ts", "note", "msg", "src", "dst", "p", "uid")})
    notices.sort(key=lambda x: x["ts"] or 0, reverse=True)

    top_peers = sorted(peers.items(), key=lambda kv: kv[1][0], reverse=True)[:20]
    return {
        "ip": ip, "kind": classify(ip), "geo": GEO.lookup(ip), "minutes": minutes, **st,
        "peers_total": len(peers),
        "peers": [{"ip": p, "conns": v[0], "bytes": v[1], "kind": classify(p), **GEO.lookup(p)} for p, v in top_peers],
        "ports_out": top(ports_out), "ports_in": top(ports_in),
        "services": top(services), "conn_states": top(states),
        "names": top(names), "dns_queries": top(queries),
        "sni_served": top(sni_served), "sni_visited": top(sni_visited),
        "notices": notices[:50],
        "timeline": {"start": cutoff, "bucket": bucket, "conns": tl},
    }


_ptr_pool = ThreadPoolExecutor(max_workers=4)


@app.get("/api/ip/{ip}/ptr")
def ip_ptr(ip: str, user: str = Depends(require_user)):
    """DNS reverso sob demanda (gera uma consulta DNS a partir do servidor)."""
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(400, "IP inválido")

    def look():
        return cached(f"ptr{ip}", 3600, lambda: socket.gethostbyaddr(ip)[0])

    try:
        return {"ip": ip, "ptr": _ptr_pool.submit(look).result(timeout=4)}
    except Exception:
        return {"ip": ip, "ptr": None}


# --------------------------------------------------------------------------
# Pacotes (pcap): recorte da gravação contínua, download e análise
# --------------------------------------------------------------------------
PCAP_DIR = Path(os.environ.get("PCAP_DIR", "/var/lib/zeek-pcap"))
PCAP_WORK = DATA / "pcap"
PCAP_MAX_BYTES = 500 * 1024 * 1024        # tamanho máximo de um recorte
PCAP_MAX_PACOTES = 20000                  # pacotes analisados na tela
PCAP_ROTACAO = int(os.environ.get("PCAP_ROTACAO", "60"))
_pcap_lock = threading.Lock()
_pcap_cache: "collections.OrderedDict[str, list]" = collections.OrderedDict()


def _pcap_arquivos() -> list[tuple[float, Path, int]]:
    out = []
    if PCAP_DIR.is_dir():
        for p in PCAP_DIR.glob("[0-9]*.pcap"):
            try:
                out.append((float(p.stem), p, p.stat().st_size))
            except (ValueError, OSError):
                pass
    out.sort()
    return out


def _pcap_cobertura(ini: float, fim: float) -> list[Path]:
    arqs = _pcap_arquivos()
    sel = []
    for i, (ts, p, _) in enumerate(arqs):
        prox = arqs[i + 1][0] if i + 1 < len(arqs) else time.time() + 1
        # um arquivo cobre no máximo o tempo da rotação (se a gravação parou, não "cobre" o buraco)
        if ts <= fim and min(prox, ts + 2 * PCAP_ROTACAO) >= ini:
            sel.append(p)
    return sel


def _pcap_limpar_trabalho():
    if not PCAP_WORK.exists():
        return
    limite = time.time() - 24 * 3600
    for p in PCAP_WORK.glob("*"):
        try:
            if p.stat().st_mtime < limite:
                p.unlink()
        except OSError:
            pass


def _ler_registros(caminho: Path):
    """Lê um pcap clássico: devolve (cabeçalho_global, iterador de (ts, bytes_do_registro))."""
    import struct
    f = open(caminho, "rb")
    cab = f.read(24)
    if len(cab) < 24:
        f.close()
        return None, iter(())
    magic = cab[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        fmt, nano = "<IIII", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        fmt, nano = ">IIII", magic == b"\xa1\xb2\x3c\x4d"
    else:
        f.close()
        raise HTTPException(400, "arquivo não é pcap")

    def it():
        with f:
            while True:
                h = f.read(16)
                if len(h) < 16:
                    return
                s, frac, incl, _ = struct.unpack(fmt, h)
                dado = f.read(incl)
                if len(dado) < incl:
                    return
                yield s + frac / (1e9 if nano else 1e6), h + dado
    return cab, it()


def _bpf_com_vlan(f: str) -> str:
    # a porta espelhada pode trazer quadros com tag de VLAN: o filtro precisa das duas formas
    return f"({f}) or (vlan and ({f}))"


def _recortar(arquivos: list[Path], filtro: str, ini: float, fim: float, saida: Path) -> tuple[int, int]:
    """Aplica o filtro BPF em cada arquivo (tcpdump) e junta o resultado, limitado ao intervalo."""
    PCAP_WORK.mkdir(parents=True, exist_ok=True)
    pacotes = total = 0
    cab_saida = None
    with open(saida, "wb") as out:
        for i, arq in enumerate(arquivos):
            parcial = PCAP_WORK / f"{saida.stem}.parte{i}.pcap"
            try:
                p = subprocess.run(["tcpdump", "-n", "-r", str(arq), "-w", str(parcial), filtro],
                                   capture_output=True, text=True, timeout=300)
            except FileNotFoundError:
                raise HTTPException(500, "tcpdump não está instalado no servidor")
            except subprocess.TimeoutExpired:
                raise HTTPException(504, "o recorte demorou demais; tente um intervalo menor")
            if p.returncode != 0 and not parcial.exists():
                raise HTTPException(500, f"tcpdump: {p.stderr.strip()[:300]}")
            try:
                cab, regs = _ler_registros(parcial)
                if cab is None:
                    continue
                if cab_saida is None:
                    cab_saida = cab
                    out.write(cab)
                for ts, reg in regs:
                    if ts < ini or ts > fim:
                        continue
                    out.write(reg)
                    pacotes += 1
                    total += len(reg)
                    if total > PCAP_MAX_BYTES:
                        break
            finally:
                parcial.unlink(missing_ok=True)
            if total > PCAP_MAX_BYTES:
                break
        if cab_saida is None:
            # nenhum pacote: grava um pcap vazio válido (Ethernet)
            out.write(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    return pacotes, total


def _salvar_meta(pid: str, meta: dict):
    (PCAP_WORK / f"{pid}.json").write_text(json.dumps(meta, ensure_ascii=False))


def _meta(pid: str) -> dict:
    if not re.match(r"^[0-9a-f]{16}$", pid):
        raise HTTPException(400, "id inválido")
    p = PCAP_WORK / f"{pid}.json"
    if not p.exists() or not (PCAP_WORK / f"{pid}.pcap").exists():
        raise HTTPException(404, "recorte não encontrado (os recortes ficam disponíveis por 24 horas)")
    return json.loads(p.read_text())


@app.get("/api/pcap/status")
def pcap_status(user: str = Depends(require_user)):
    _pcap_limpar_trabalho()
    arqs = _pcap_arquivos()
    disco = None
    if PCAP_DIR.is_dir():
        du = shutil.disk_usage(PCAP_DIR)
        disco = {"total": du.total, "livre": du.free}
    recentes = []
    if PCAP_WORK.exists():
        for m in sorted(PCAP_WORK.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:20]:
            try:
                recentes.append(json.loads(m.read_text()))
            except ValueError:
                pass
    ultimo_mtime = arqs[-1][1].stat().st_mtime if arqs else None
    return {
        "pasta": str(PCAP_DIR), "existe": PCAP_DIR.is_dir(),
        "gravando": bool(ultimo_mtime and time.time() - ultimo_mtime < 3 * PCAP_ROTACAO),
        "arquivos": len(arqs), "bytes": sum(a[2] for a in arqs),
        "desde": arqs[0][0] if arqs else None, "ate": ultimo_mtime,
        "disco": disco, "recortes": recentes,
    }


class PedidoRecorte(BaseModel):
    uid: str | None = None
    ts: float | None = None
    host: str | None = None
    host2: str | None = None
    porta: int | None = None
    inicio: float | None = None
    fim: float | None = None
    descricao: str | None = None


@app.post("/api/pcap/extrair")
def pcap_extrair(b: PedidoRecorte, user: str = Depends(require_user)):
    if not _pcap_lock.acquire(timeout=1):
        raise HTTPException(409, "já existe um recorte em andamento; aguarde")
    try:
        origem = b.descricao or ""
        conn = None
        if b.uid:
            if not re.match(r"^[A-Za-z0-9]{6,40}$", b.uid):
                raise HTTPException(400, "uid inválido")
            ref = b.ts or time.time()
            conn = records_between("conn", ref - 6 * 3600, ref + 3600, contains=b.uid, limit=1,
                                   match=lambda r: r.get("uid") == b.uid)
            if not conn and not b.host:
                raise HTTPException(404, "conexão não encontrada no conn.log (ela pode ainda estar aberta: tente pelo IP)")
        if b.uid and conn:
            c = conn[0]
            o, r = c["id.orig_h"], c["id.resp_h"]
            op, rp, proto = int(c["id.orig_p"]), int(c["id.resp_p"]), c.get("proto", "tcp")
            if proto == "icmp":
                f = f"host {o} and host {r} and (icmp or icmp6)"
            else:
                f = f"host {o} and host {r} and {proto} and port {op} and port {rp}"
            filtro = _bpf_com_vlan(f)
            ini = float(c["ts"]) - 2
            fim = float(c["ts"]) + float(c.get("duration") or 0) + 3
            if fim - ini > 3600:   # conexão longa: 1 hora em torno do momento pedido
                ini = max(ini, ref - 1800)
                fim = ini + 3600
            origem = f"conexão {b.uid} ({o}:{op} → {r}:{rp}/{proto})" + (f" · {origem}" if origem else "")
        elif b.host:
            ips = [b.host] + ([b.host2] if b.host2 else [])
            for a in ips:
                try:
                    ipaddress.ip_address(a)
                except ValueError:
                    raise HTTPException(400, f"IP inválido: {a}")
            if b.porta is not None and not (0 <= b.porta <= 65535):
                raise HTTPException(400, "porta inválida")
            f = " and ".join(f"host {a}" for a in ips)
            if b.porta is not None:
                f += f" and port {b.porta}"
            filtro = _bpf_com_vlan(f)
            ref = b.ts or time.time()
            ini = b.inicio or ref - 300
            fim = b.fim or min(ref + 120, time.time())
            origem = origem or f"{' ↔ '.join(ips)}{f' porta {b.porta}' if b.porta is not None else ''}"
        else:
            raise HTTPException(400, "informe a conexão (uid) ou um IP")
        if fim - ini > 3600:
            raise HTTPException(400, "intervalo máximo de 1 hora por recorte")

        arquivos = _pcap_cobertura(ini, fim)
        if not arquivos:
            st = _pcap_arquivos()
            desde = datetime.fromtimestamp(st[0][0]).strftime("%d/%m %H:%M") if st else None
            raise HTTPException(404, "não há pacotes gravados desse horário" +
                                (f" (a gravação guarda desde {desde}; o mais antigo é apagado pela limpeza)" if desde
                                 else " — a gravação de pacotes não está instalada ou ativa"))
        pid = secrets.token_hex(8)
        saida = PCAP_WORK / f"{pid}.pcap"
        PCAP_WORK.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        n, tam = _recortar(arquivos, filtro, ini, fim, saida)
        aviso = None
        if n == 0:
            # nada com o filtro exato: tenta só o IP principal num intervalo um pouco maior
            principal = (conn[0]["id.orig_h"] if (b.uid and conn) else b.host)
            if principal:
                ini2, fim2 = ini - 300, fim + 120
                arq2 = _pcap_cobertura(ini2, fim2)
                f2 = _bpf_com_vlan(f"host {principal}")
                n2, tam2 = _recortar(arq2, f2, ini2, fim2, saida) if arq2 else (0, 0)
                if n2:
                    aviso = (f"a conexão exata não foi encontrada na gravação; o recorte mostra todo o tráfego de "
                             f"{principal} de {datetime.fromtimestamp(ini2):%H:%M:%S} a {datetime.fromtimestamp(fim2):%H:%M:%S}")
                    n, tam, ini, fim, filtro, arquivos = n2, tam2, ini2, fim2, f2, arq2
                else:
                    vazios = sum(1 for a in arquivos if a.stat().st_size <= 24)
                    aviso = (f"nenhum pacote de {principal} na gravação entre "
                             f"{datetime.fromtimestamp(ini2):%d/%m %H:%M} e {datetime.fromtimestamp(fim2):%H:%M}. "
                             "Possíveis causas: a porta espelhada não traz o tráfego dessa máquina (outra VLAN ou "
                             "outro switch), o FILTRO do /etc/zeek-pcap.conf exclui esse tráfego, ou a gravação "
                             "estava parada nesse horário" + (f" ({vazios} arquivo(s) vazio(s) no período)" if vazios else ""))
        meta = {"id": pid, "origem": origem, "criado": time.time(), "pacotes": n, "bytes": tam,
                "inicio": ini, "fim": fim, "filtro": filtro, "arquivos_lidos": len(arquivos),
                "segundos": round(time.time() - t0, 1), "truncado": tam > PCAP_MAX_BYTES, "usuario": user,
                "aviso": aviso}
        _salvar_meta(pid, meta)
        audit(user, "pcap_recorte", origem)
        return meta
    finally:
        _pcap_lock.release()


@app.post("/api/pcap/enviar")
async def pcap_enviar(request: Request, user: str = Depends(require_user)):
    """Recebe um .pcap/.pcapng enviado pelo navegador (corpo bruto) para análise."""
    nome = re.sub(r"[^\w.\- ]", "_", request.headers.get("x-nome-arquivo", "arquivo.pcap"))[:80]
    PCAP_WORK.mkdir(parents=True, exist_ok=True)
    pid = secrets.token_hex(8)
    bruto = PCAP_WORK / f"{pid}.envio.pcap"
    tam = 0
    with open(bruto, "wb") as f:
        async for parte in request.stream():
            tam += len(parte)
            if tam > 200 * 1024 * 1024:
                f.close()
                bruto.unlink(missing_ok=True)
                raise HTTPException(413, "arquivo maior que 200 MB")
            f.write(parte)
    saida = PCAP_WORK / f"{pid}.pcap"
    # normaliza (pcapng -> pcap) com o tcpdump
    p = subprocess.run(["tcpdump", "-n", "-r", str(bruto), "-w", str(saida)], capture_output=True, text=True, timeout=300)
    bruto.unlink(missing_ok=True)
    if not saida.exists() or saida.stat().st_size < 24:
        saida.unlink(missing_ok=True)
        raise HTTPException(400, f"não foi possível ler o arquivo: {p.stderr.strip()[:200]}")
    n = sum(1 for _ in _ler_registros(saida)[1])
    meta = {"id": pid, "origem": f"arquivo enviado: {nome}", "criado": time.time(), "pacotes": n,
            "bytes": saida.stat().st_size, "usuario": user}
    _salvar_meta(pid, meta)
    audit(user, "pcap_envio", nome)
    return meta


@app.get("/api/pcap/{pid}/download")
def pcap_download(pid: str, user: str = Depends(require_user)):
    m = _meta(pid)
    import unicodedata
    nome = unicodedata.normalize("NFKD", m.get("origem", "recorte")).encode("ascii", "ignore").decode()
    nome = re.sub(r"[^A-Za-z0-9.\-]+", "_", nome)[:60].strip("_") or "recorte"
    return FileResponse(PCAP_WORK / f"{pid}.pcap", media_type="application/vnd.tcpdump.pcap",
                        filename=f"zeek-{nome}-{pid[:6]}.pcap")


# ---- análise (Scapy) -------------------------------------------------------
def _scapy():
    try:
        import logging
        logging.getLogger("scapy").setLevel(logging.ERROR)
        from scapy.all import conf, rdpcap, hexdump, Raw, Padding  # noqa: F401
        conf.verb = 0
        for camada in ("http", "tls"):
            try:
                from scapy.all import load_layer
                load_layer(camada)
            except Exception:
                pass
        import scapy.all as s
        return s
    except ImportError:
        raise HTTPException(500, "a biblioteca scapy não está instalada na console: "
                                 "/opt/zeek-console/venv/bin/pip install scapy")


def _pacotes(pid: str) -> list:
    if pid in _pcap_cache:
        _pcap_cache.move_to_end(pid)
        return _pcap_cache[pid]
    _meta(pid)
    s = _scapy()
    pk = list(s.PcapReader(str(PCAP_WORK / f"{pid}.pcap")).read_all(count=PCAP_MAX_PACOTES))
    _pcap_cache[pid] = pk
    while len(_pcap_cache) > 4:
        _pcap_cache.popitem(last=False)
    return pk


def _ends(p):
    """(origem, destino, protocolo de transporte, porta origem, porta destino)."""
    s = _scapy()
    for L in (s.IP, s.IPv6):
        if p.haslayer(L):
            ip = p[L]
            src, dst = ip.src, ip.dst
            for T, nome in ((s.TCP, "tcp"), (s.UDP, "udp")):
                if p.haslayer(T):
                    return src, dst, nome, p[T].sport, p[T].dport
            return src, dst, "ip", None, None
    if p.haslayer(s.ARP):
        return p[s.ARP].psrc, p[s.ARP].pdst, "arp", None, None
    if p.haslayer(s.Ether):
        return p[s.Ether].src, p[s.Ether].dst, "eth", None, None
    return "?", "?", "?", None, None


def _protocolo(p) -> str:
    s = _scapy()
    nomes = []
    c = p
    while c and not isinstance(c, (s.Raw, s.Padding, s.NoPayload)):
        nomes.append(c.name)
        c = c.payload
    if p.haslayer(s.Raw) and nomes and nomes[-1] in ("TCP", "UDP"):
        porta = {80: "HTTP", 443: "TLS", 445: "SMB", 22: "SSH", 25: "SMTP", 21: "FTP", 3389: "RDP", 53: "DNS"}
        _, _, _, sp, dp = _ends(p)
        return porta.get(dp) or porta.get(sp) or nomes[-1]
    nome = nomes[-1] if nomes else "?"
    if nome.startswith("HTTP"):
        return "HTTP"
    return {"TLS Handshake": "TLS", "TLS 1.3": "TLS", "SSL/TLS": "TLS"}.get(nome, nome)


def _info(p) -> str:
    s = _scapy()
    try:
        if p.haslayer(s.DNS):
            d = p[s.DNS]
            q = d.qd[0].qname.decode(errors="replace").rstrip(".") if d.qdcount and d.qd else ""
            if d.qr:
                res = []
                for i in range(min(d.ancount or 0, 4)):
                    rr = d.an[i]
                    res.append(str(getattr(rr, "rdata", "")))
                return f"Resposta {q} → {', '.join(res) or s.dnsrcodes.get(d.rcode, d.rcode) if hasattr(s, 'dnsrcodes') else ''}".strip()
            return f"Consulta {q}"
        if p.haslayer(s.TCP):
            t = p[s.TCP]
            flags = str(t.flags)
            carga = len(t.payload) if t.payload else 0
            texto = ""
            if carga:
                cru = bytes(t.payload)[:120]
                linha = cru.split(b"\r\n", 1)[0]
                if re.match(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|HTTP/1\.[01]) ", linha):
                    texto = " · " + linha.decode(errors="replace")
                elif cru[:1] == b"\x16" and len(cru) > 5:
                    texto = " · TLS handshake"
                elif cru[:1] == b"\x17":
                    texto = " · TLS dados cifrados"
            return f"{t.sport} → {t.dport} [{flags}] seq={t.seq} ack={t.ack} len={carga}{texto}"
        if p.haslayer(s.UDP):
            u = p[s.UDP]
            return f"{u.sport} → {u.dport} len={len(u.payload)}"
        if p.haslayer(s.ICMP):
            i = p[s.ICMP]
            return i.sprintf("%ICMP.type% %ICMP.code%")
        if p.haslayer(s.ARP):
            a = p[s.ARP]
            return f"Quem tem {a.pdst}? Avisar {a.psrc}" if a.op == 1 else f"{a.psrc} está em {a.hwsrc}"
    except Exception:
        pass
    return p.summary()


@app.get("/api/pcap/{pid}/pacotes")
def pcap_pacotes(pid: str, offset: int = 0, limit: int = 500, q: str = "", user: str = Depends(require_user)):
    meta = _meta(pid)
    pk = _pacotes(pid)
    t0 = float(pk[0].time) if pk else 0
    ql = q.lower().strip()
    linhas = []
    for i, p in enumerate(pk):
        src, dst, _, sp, dp = _ends(p)
        item = {"n": i + 1, "ts": float(p.time), "rel": round(float(p.time) - t0, 6),
                "src": src, "dst": dst, "sport": sp, "dport": dp,
                "proto": _protocolo(p), "len": len(p), "info": _info(p)}
        if ql and ql not in " ".join(str(v) for v in item.values()).lower():
            continue
        linhas.append(item)
    total = len(linhas)
    return {"meta": meta, "total": total, "analisados": len(pk),
            "limite_atingido": meta.get("pacotes", 0) > len(pk),
            "linhas": linhas[max(0, offset): max(0, offset) + max(1, min(limit, 2000))]}


@app.get("/api/pcap/{pid}/pacote/{n}")
def pcap_pacote(pid: str, n: int, user: str = Depends(require_user)):
    s = _scapy()
    pk = _pacotes(pid)
    if not 1 <= n <= len(pk):
        raise HTTPException(404, "pacote inexistente")
    p = pk[n - 1]
    camadas = []
    c = p
    while c and not isinstance(c, s.NoPayload):
        campos = []
        for fd in c.fields_desc:
            try:
                v = c.getfieldval(fd.name)
                rep = fd.i2repr(c, v)
            except Exception:
                rep = "?"
            if isinstance(c, (s.Raw, s.Padding)):
                bruto = bytes(c.load) if hasattr(c, "load") else b""
                rep = f"{len(bruto)} bytes"
            campos.append([fd.name, str(rep)[:500]])
        camadas.append({"nome": c.name, "campos": campos})
        c = c.payload
    return {"n": n, "ts": float(p.time), "len": len(p), "camadas": camadas,
            "hex": s.hexdump(p, dump=True)}


@app.get("/api/pcap/{pid}/conversa/{n}")
def pcap_conversa(pid: str, n: int, user: str = Depends(require_user)):
    """Remonta o conteúdo da conversa (TCP ou UDP) do pacote n, nos dois sentidos."""
    s = _scapy()
    pk = _pacotes(pid)
    if not 1 <= n <= len(pk):
        raise HTTPException(404, "pacote inexistente")
    a, b, proto, pa, pb = _ends(pk[n - 1])
    if proto not in ("tcp", "udp"):
        raise HTTPException(400, "só dá para seguir conversas TCP ou UDP")
    cliente = (a, pa)
    # o cliente é quem mandou o primeiro pacote da conversa
    T = s.TCP if proto == "tcp" else s.UDP
    blocos, vistos, total = [], set(), 0
    for p in pk:
        if not p.haslayer(T):
            continue
        src, dst, _, sp, dp = _ends(p)
        if {(src, sp), (dst, dp)} != {(a, pa), (b, pb)}:
            continue
        if not blocos and not vistos:
            cliente = (src, sp)
        dado = bytes(p[T].payload) if p[T].payload else b""
        if proto == "tcp":
            if p.haslayer(s.Padding):
                dado = dado[: len(dado) - len(bytes(p[s.Padding]))]
            chave = (src, sp, p[s.TCP].seq, len(dado))
            if not dado or chave in vistos:      # sem carga ou retransmissão
                vistos.add(chave)
                continue
            vistos.add(chave)
        if not dado:
            continue
        lado = "c" if (src, sp) == cliente else "s"
        if blocos and blocos[-1]["lado"] == lado:
            blocos[-1]["bytes"] += dado
        else:
            blocos.append({"lado": lado, "bytes": dado})
        total += len(dado)
        if total > 2 * 1024 * 1024:
            break

    def texto(bt: bytes) -> str:
        return "".join(ch if (32 <= ord(ch) < 127 or ch in "\r\n\t") else "." for ch in bt.decode("latin-1"))

    return {"proto": proto, "cliente": f"{cliente[0]}:{cliente[1]}",
            "servidor": f"{b}:{pb}" if cliente == (a, pa) else f"{a}:{pa}",
            "total_bytes": total, "truncado": total > 2 * 1024 * 1024,
            "blocos": [{"lado": x["lado"], "tamanho": len(x["bytes"]), "texto": texto(x["bytes"][:200000])} for x in blocos]}


# --------------------------------------------------------------------------
# Front-end
# --------------------------------------------------------------------------
@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/static/world.json")
def world():
    return FileResponse(STATIC / "world.json", headers={"Cache-Control": "max-age=86400"})


# ---------------------------------------------------------------- plataforma NDR (PostgreSQL)
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ndr_api  # noqa: E402

ndr_api.registrar(app, require_user, audit, read_session, GEO)
import ndr_inv  # noqa: E402

ndr_inv.registrar(app, require_user, audit, GEO,
                  {"files_between": files_between, "iter_file": iter_file, "parse_line": parse_line})
import ndr_acesso  # noqa: E402

ndr_acesso.registrar(app, require_user, audit, ACESSO, make_session, SESSION_HOURS, USER)
import ndr_unidades  # noqa: E402
try:
    ndr_unidades.registrar(app, require_user, audit, permitido, SECRET)
except Exception as _e:   # ex.: biblioteca 'cryptography' ausente — a console sobe sem multi-unidade
    import sys as _sys
    print(f"[aviso] recurso de unidades (concentradora) desativado: {_e}", file=_sys.stderr, flush=True)
import ndr_inventario  # noqa: E402

ndr_inventario.registrar(app, require_user, audit)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
    )
    return resp


@app.exception_handler(HTTPException)
async def http_err(request: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "hash-password":
        import getpass
        pw = sys.argv[2] if len(sys.argv) > 2 else getpass.getpass("Senha: ")
        print(hash_password(pw))
    else:
        print("uso: python3 app.py hash-password [senha]")
