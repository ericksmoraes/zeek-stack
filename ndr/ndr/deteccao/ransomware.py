"""Propagação de ransomware por compartilhamentos SMB (smb_files.log).

Por máquina de origem, numa janela deslizante:
  * muitas renomeações para a MESMA extensão incomum  -> NDR::Ransomware_Renomeacao_Em_Massa (crítica)
  * a mesma "nota de resgate" criada em muitas pastas -> NDR::Ransomware_Nota_De_Resgate (crítica)
  * renomeações/exclusões em vários servidores        -> NDR::Ransomware_Propagacao_SMB (alta)
  * volume alto de renomeações                         -> NDR::SMB_Renomeacao_Em_Massa (alta)

Obs.: por padrão o Zeek registra abertura, renomeação e exclusão em smb_files.log
(escritas não), o que basta para estes padrões.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath

from ..processadores import Processador
from . import ListaRedes

EXT_COMUNS = {
    "", ".tmp", ".bak", ".old", ".txt", ".log", ".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx",
    ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".csv", ".xml", ".json", ".zip", ".rar",
    ".7z", ".msg", ".eml", ".pst", ".ost", ".mp4", ".mp3", ".wav", ".avi", ".mov", ".exe", ".dll", ".lnk",
    ".ini", ".dat", ".db", ".sqlite", ".dwg", ".dxf", ".psd", ".ai", ".odt", ".ods", ".rtf", ".html", ".htm",
    ".js", ".css", ".py", ".sql", ".vsdx", ".one", ".ps1", ".bat", ".cmd", ".iso", ".vhd", ".vhdx", ".part",
    ".crdownload", ".partial", ".lock", ".swp",
}
NOTA = re.compile(r"(read[\s_-]?me|how[\s_-]?to|decrypt|restore|recover|ransom|instruction|help[\s_-]?your"
                  r"|your[\s_-]?files|unlock)[^\\/]*\.(txt|html?|hta|url|rtf)$", re.I)


def _ext(nome: str) -> str:
    return PurePosixPath(nome.replace("\\", "/")).suffix.lower()


class Ransomware(Processador):
    logs = ("smb_files",)

    def __init__(self, ctx):
        super().__init__(ctx)
        self.c = ctx.cfg["deteccao"]["ransomware"]
        self.ativo = self.c["ativo"]
        self.ignorar = ListaRedes(ctx.cfg["deteccao"]["ignorar"])
        self.janelas: dict[str, deque] = defaultdict(lambda: deque(maxlen=20000))
        self.alertado: dict[tuple, float] = {}
        self.ultima_avaliacao: dict[str, float] = {}
        self.sem_avaliar: set[str] = set()

    def gravar(self, cur):
        # fecha a avaliação das origens com eventos ainda não avaliados (fim de rajada)
        for src in self.sem_avaliar:
            j = self.janelas.get(src)
            if j:
                self._avaliar(src, j[-1][0], j)
        self.sem_avaliar.clear()
        # esquece origens inativas
        agora = max((j[-1][0] for j in self.janelas.values() if j), default=0)
        for src in [s for s, j in self.janelas.items() if not j or j[-1][0] < agora - self.c["janela_s"]]:
            del self.janelas[src]
            self.ultima_avaliacao.pop(src, None)

    def consumir(self, log, registros):
        if not self.ativo:
            return
        for r in registros:
            src = r.get("id.orig_h")
            acao = (r.get("action") or "").split("::")[-1]
            if not src or src in self.ignorar or acao not in ("FILE_RENAME", "FILE_DELETE", "FILE_OPEN"):
                continue
            try:
                ts = float(r["ts"])
            except (KeyError, TypeError, ValueError):
                continue
            nome = r.get("name") or ""
            pasta = (r.get("path") or "") + "\\" + str(PurePosixPath(nome.replace("\\", "/")).parent)
            j = self.janelas[src]
            j.append((ts, acao, _ext(nome), r.get("id.resp_h"), nome, pasta, r.get("uid")))
            while j and j[0][0] < ts - self.c["janela_s"]:
                j.popleft()
            # avalia no máximo a cada 2 s (tempo do log) ou a cada 25 eventos, por origem
            if len(j) % 25 == 0 or ts - self.ultima_avaliacao.get(src, -1e18) >= 2:
                self.ultima_avaliacao[src] = ts
                self._avaliar(src, ts, j)
                self.sem_avaliar.discard(src)
            else:
                self.sem_avaliar.add(src)

    def _alertar(self, regra, src, ts, sev, desc, ev, dst=None):
        k = (regra, src)
        if self.alertado.get(k, -1e18) > ts - 1800:      # 30 min entre alertas da mesma regra/origem
            return
        self.alertado[k] = ts
        self.ctx.alertas.adicionar(regra=regra, origem="ndr", ts=ts, src=src, dst=dst, porta=445,
                                   proto="tcp", severidade=sev, descricao=desc, evidencia=ev)

    def _avaliar(self, src, ts, j):
        ren = [e for e in j if e[1] == "FILE_RENAME"]
        exts = Counter(e[2] for e in ren if e[2] not in EXT_COMUNS)
        if exts:
            ext, n = exts.most_common(1)[0]
            if n >= self.c["renomeacoes_mesma_ext"]:
                exemplos = [e[4] for e in ren if e[2] == ext][-5:]
                servidores = sorted({e[3] for e in ren if e[2] == ext})
                self._alertar("NDR::Ransomware_Renomeacao_Em_Massa", src, ts, "critica",
                              f"{src} renomeou {n} arquivos para a extensão {ext} em {self.c['janela_s'] // 60} min",
                              {"extensao": ext, "arquivos": n, "servidores": servidores, "exemplos": exemplos},
                              dst=servidores[0] if len(servidores) == 1 else None)
        notas = Counter()
        pastas = defaultdict(set)
        for e in j:
            base = PurePosixPath(e[4].replace("\\", "/")).name
            if e[1] == "FILE_OPEN" and NOTA.search(base):
                notas[base.lower()] += 1
                pastas[base.lower()].add(e[5])
        for nome, _ in notas.most_common(1):
            if len(pastas[nome]) >= self.c["notas_resgate"]:
                self._alertar("NDR::Ransomware_Nota_De_Resgate", src, ts, "critica",
                              f"{src} criou o arquivo '{nome}' em {len(pastas[nome])} pastas (padrão de nota de resgate)",
                              {"arquivo": nome, "pastas": sorted(pastas[nome])[:10]})
        destrutivas = [e for e in j if e[1] in ("FILE_RENAME", "FILE_DELETE")]
        servidores = {e[3] for e in destrutivas}
        if len(servidores) >= self.c["servidores_distintos"] and len(destrutivas) >= 30:
            self._alertar("NDR::Ransomware_Propagacao_SMB", src, ts, "alta",
                          f"{src} renomeou/apagou {len(destrutivas)} arquivos em {len(servidores)} servidores SMB",
                          {"servidores": sorted(servidores), "operacoes": len(destrutivas)})
        if len(ren) >= self.c["renomeacoes_total"]:
            self._alertar("NDR::SMB_Renomeacao_Em_Massa", src, ts, "alta",
                          f"{src} renomeou {len(ren)} arquivos em {self.c['janela_s'] // 60} min",
                          {"renomeacoes": len(ren), "extensoes": dict(Counter(e[2] for e in ren).most_common(5))})
