"""Senhas e chaves de API (mesmo formato de hash da console: pbkdf2_sha256:iter:sal:hex)."""
from __future__ import annotations

import hashlib
import hmac
import secrets

PERFIS = ("admin", "analista", "leitura")


def hash_senha(pw: str, iteracoes: int = 310_000) -> str:
    sal = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), sal.encode(), iteracoes)
    return f"pbkdf2_sha256:{iteracoes}:{sal}:{dk.hex()}"


def conferir_senha(pw: str, guardado: str) -> bool:
    try:
        algo, it, sal, dig = guardado.split(":")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), sal.encode(), int(it))
        return hmac.compare_digest(dk.hex(), dig)
    except Exception:
        return False


def senha_fraca(pw: str) -> str | None:
    """Motivo pelo qual a senha é fraca, ou None."""
    if len(pw) < 10:
        return "a senha precisa ter pelo menos 10 caracteres"
    classes = sum(any(f(c) for c in pw) for f in (str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum()))
    if classes < 3:
        return "use ao menos 3 tipos: minúsculas, maiúsculas, números, símbolos"
    if pw.lower() in ("senha12345", "password123", "admin12345", "zeekndr123"):
        return "senha muito comum"
    return None


def senha_temporaria() -> str:
    return secrets.token_urlsafe(9) + "a1!"


def nova_chave() -> tuple[str, str, str]:
    """(chave completa, prefixo, hash). A chave só é mostrada uma vez."""
    prefixo = secrets.token_hex(4)
    chave = f"ndr_{prefixo}_{secrets.token_urlsafe(32)}"
    return chave, prefixo, hash_chave(chave)


def hash_chave(chave: str) -> str:
    return hashlib.sha256(chave.encode()).hexdigest()
