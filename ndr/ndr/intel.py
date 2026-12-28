"""Inteligência de ameaças.

* Indicadores: importa as listas que o Zeek já usa (ameacas.dat, manual.dat) e, se
  configurado, o MISP, guardando fonte, confiança, primeira/última publicação e validade.
* Correlação retroativa: quando um IP ou domínio entra numa lista, procura contatos
  anteriores nos dados guardados (o Zeek só pega do momento em que a lista é carregada).
* Consulta sob demanda (AbuseIPDB, ThreatFox, URLhaus) com controles de privacidade:
  nunca envia IP interno/reservado nem domínio interno; respeita o modo configurado,
  limite diário por provedor e cache; toda consulta externa fica registrada.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import ssl
import urllib.parse
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import Rede, redes_internas

log = logging.getLogger("ndr.intel")

CONFIANCA_PADRAO = {
    "manual": 100, "feodo": 90, "sslbl-ip": 90, "sslbl-cert": 90, "abuseipdb": 90, "malwarebazaar": 90,
    "urlhaus": 85, "threatfox": 80, "openphish": 80, "et-compromised": 70, "dshield": 60,
    "blocklist-de": 60, "cins-army": 55, "tor-exit": 40, "tor-relay": 30, "misp": 80,
}
TIPOS = {"Intel::ADDR": "ADDR", "Intel::SUBNET": "SUBNET", "Intel::DOMAIN": "DOMAIN", "Intel::URL": "URL",
         "Intel::FILE_HASH": "FILE_HASH", "Intel::CERT_HASH": "CERT_HASH", "Intel::EMAIL": "EMAIL"}
SUFIXOS_INTERNOS = (".local", ".lan", ".internal", ".intranet", ".corp", ".home", ".home.arpa", ".localdomain",
                    ".arpa")
DOMINIO = re.compile(r"^(?=.{4,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,63}$")


class ConsultaNegada(Exception):
    pass


def _agora():
    return datetime.now(timezone.utc)


class Inteligencia:
    def __init__(self, cfg: dict, conn, gestor_alertas=None):
        self.cfg = cfg
        self.c = cfg["intel"]
        self.conn = conn
        self.alertas = gestor_alertas
        self.rede = Rede(redes_internas(cfg))
        self.redes = [str(r) for r in redes_internas(cfg)]
        self.confianca = {**CONFIANCA_PADRAO, **self.c.get("confianca", {})}

    # ================================================================ listas -> banco
    def _estado(self, chave):
        r = self.conn.execute("SELECT valor FROM motor_estado WHERE chave = %s", (chave,)).fetchone()
        return r[0] if r else None

    def _salvar_estado(self, cur, chave, valor):
        cur.execute("INSERT INTO motor_estado VALUES (%s, %s) ON CONFLICT (chave) DO UPDATE SET valor = excluded.valor",
                    (chave, json.dumps(valor)))

    def _linhas_dat(self, caminho: Path):
        campos = None
        with open(caminho, encoding="utf-8", errors="replace") as f:
            for linha in f:
                linha = linha.rstrip("\n")
                if linha.startswith("#fields"):
                    campos = linha.split("\t")[1:]
                    continue
                if not linha or linha.startswith("#") or campos is None:
                    continue
                p = linha.split("\t")
                if len(p) < 2:
                    continue
                yield dict(zip(campos, p))

    def _validade(self, tipo: str) -> timedelta:
        return timedelta(days=self.c["validade_dias"].get(tipo, 30))

    def gravar_indicadores(self, cur, itens: list[tuple]) -> list[tuple]:
        """itens: (valor, tipo, fonte, descricao, confianca). Devolve os indicadores novos."""
        if not itens:
            return []
        agora = _agora()
        cur.execute("CREATE TEMP TABLE IF NOT EXISTS _ind (LIKE indicadores) ON COMMIT DROP")
        cur.execute("TRUNCATE _ind")
        vistos = set()
        with cur.copy("COPY _ind (valor, tipo, fonte, descricao, confianca, rede, primeiro, ultimo, expira) "
                      "FROM STDIN") as cp:
            for valor, tipo, fonte, desc, conf in itens:
                if (valor, tipo, fonte) in vistos:
                    continue
                vistos.add((valor, tipo, fonte))
                rede = None
                if tipo in ("ADDR", "SUBNET"):
                    try:
                        rede = str(ipaddress.ip_network(valor, strict=False))
                    except ValueError:
                        continue
                cp.write_row((valor, tipo, fonte, (desc or "")[:300], conf, rede, agora, agora,
                              agora + self._validade(tipo)))
        cur.execute("""
            INSERT INTO indicadores AS t SELECT * FROM _ind
            ON CONFLICT (valor, tipo, fonte) DO UPDATE SET descricao = excluded.descricao,
                confianca = excluded.confianca, ultimo = excluded.ultimo, expira = excluded.expira
            RETURNING valor, tipo, fonte, confianca, (xmax = 0)""")
        return [r[:4] for r in cur.fetchall() if r[4]]

    def sincronizar_listas(self, forcar: bool = False) -> dict:
        """Importa ameacas.dat/manual.dat quando mudarem. Devolve {arquivo: (lidos, novos)}."""
        out = {}
        d = Path(self.c["intel_dir"])
        for arq in sorted(d.glob("*.dat")) if d.is_dir() else []:
            try:
                mtime = arq.stat().st_mtime
            except OSError:
                continue
            chave = f"intel_mtime:{arq.name}"
            if not forcar and self._estado(chave) == mtime:
                continue
            itens = []
            for r in self._linhas_dat(arq):
                tipo = TIPOS.get(r.get("indicator_type", ""))
                valor = (r.get("indicator") or "").strip()
                if not tipo or not valor:
                    continue
                fonte = "manual" if arq.name == "manual.dat" else (r.get("meta.source") or arq.stem)
                if tipo in ("DOMAIN", "FILE_HASH", "CERT_HASH", "EMAIL"):
                    valor = valor.lower()
                itens.append((valor, tipo, fonte, r.get("meta.desc"), int(self.confianca.get(fonte, 50))))
            with self.conn.transaction():
                cur = self.conn.cursor()
                novos = self.gravar_indicadores(cur, itens)
                self.retroativo(cur, novos)
                self._salvar_estado(cur, chave, mtime)
                if self.alertas:
                    self.alertas.gravar(cur)
            if self.alertas:
                self.alertas.limpar()
            out[arq.name] = (len(itens), len(novos))
            log.info("intel: %s com %d indicadores (%d novos)", arq.name, len(itens), len(novos))
        with self.conn.transaction():
            self.conn.execute("DELETE FROM indicadores WHERE expira < now() - interval '30 days'")
        return out

    # ================================================================ MISP (opcional)
    def importar_misp(self) -> int:
        m = self.c["misp"]
        if not m["ativo"] or not m["url"] or not m["chave"]:
            return 0
        ultimo = self._estado("misp_ultimo") or 0
        if _agora().timestamp() - ultimo < m["a_cada_min"] * 60:
            return 0
        corpo = {"returnFormat": "json", "to_ids": True, "last": f"{m['dias']}d", "limit": 50000,
                 "type": ["ip-dst", "ip-src", "domain", "hostname", "url", "md5", "sha1", "sha256",
                          "ip-dst|port", "domain|ip"]}
        dados = self._http("misp", m["url"].rstrip("/") + "/attributes/restSearch", corpo,
                           {"Authorization": m["chave"], "Accept": "application/json"},
                           verificar_tls=m["verificar_tls"], registrar=False)
        itens = []
        for a in (dados.get("response") or {}).get("Attribute", []):
            t, v = a.get("type", ""), str(a.get("value", "")).strip()
            evento = (a.get("Event") or {}).get("info") or f"evento {a.get('event_id')}"
            desc = f"MISP: {evento}"[:300]
            if t in ("ip-dst|port",):
                v, t = v.split("|")[0], "ip-dst"
            if t == "domain|ip":
                v, t = v.split("|")[0], "domain"
            tipo = {"ip-dst": "ADDR", "ip-src": "ADDR", "domain": "DOMAIN", "hostname": "DOMAIN", "url": "URL",
                    "md5": "FILE_HASH", "sha1": "FILE_HASH", "sha256": "FILE_HASH"}.get(t)
            if tipo == "URL":
                v = re.sub(r"^https?://", "", v)
            if tipo and v:
                itens.append((v.lower() if tipo != "URL" else v, tipo, "misp", desc, int(m["confianca"])))
        with self.conn.transaction():
            cur = self.conn.cursor()
            novos = self.gravar_indicadores(cur, itens)
            self.retroativo(cur, novos)
            self._salvar_estado(cur, "misp_ultimo", _agora().timestamp())
            if self.alertas:
                self.alertas.gravar(cur)
        if self.alertas:
            self.alertas.limpar()
        log.info("intel: MISP com %d atributos (%d novos)", len(itens), len(novos))
        return len(novos)

    # ================================================================ correlação retroativa
    def retroativo(self, cur, novos: list[tuple]):
        """Contatos anteriores com indicadores que acabaram de entrar numa lista."""
        if not self.alertas or not novos:
            return
        minimo = self.c["retro_confianca_min"]
        ips = [(v, f, c) for v, t, f, c in novos if t in ("ADDR", "SUBNET") and c >= minimo]
        doms = [(v, f, c) for v, t, f, c in novos if t == "DOMAIN" and c >= minimo]
        desde = _agora() - timedelta(days=self.c["retro_dias"])
        if ips:
            cur.execute("CREATE TEMP TABLE IF NOT EXISTS _novos_ip (rede cidr, fonte text, conf int) ON COMMIT DROP")
            cur.execute("TRUNCATE _novos_ip")
            with cur.copy("COPY _novos_ip FROM STDIN") as cp:
                for v, f, c in ips:
                    cp.write_row((str(ipaddress.ip_network(v, strict=False)), f, c))
            cur.execute("CREATE INDEX ON _novos_ip USING gist (rede inet_ops)")
            cur.execute("ANALYZE _novos_ip")
            # 1) IPs externos vistos no período que caem num indicador novo (conjunto pequeno)
            cur.execute("DROP TABLE IF EXISTS _achados")
            cur.execute("""
                CREATE TEMP TABLE _achados ON COMMIT DROP AS
                SELECT e.ip, max(n.conf) AS conf, string_agg(DISTINCT n.fonte, ', ') AS fontes
                FROM (SELECT ip FROM ips_externos WHERE ultimo >= %(desde)s
                      UNION   -- horas que o motor ainda não resumiu
                      SELECT dst FROM fluxos_hora WHERE hora >= %(recente)s AND NOT dst <<= ANY(%(r)s::cidr[])
                      UNION
                      SELECT src FROM fluxos_hora WHERE hora >= %(recente)s AND NOT src <<= ANY(%(r)s::cidr[])) e
                JOIN _novos_ip n ON e.ip <<= n.rede
                GROUP BY e.ip""", {"desde": desde, "r": self.redes, "recente": self._recente(cur)})
            # 2) as conversas com esses IPs (usa os índices por origem/destino)
            cur.execute("""
                SELECT host(f.src), host(f.dst), f.dport, f.proto, min(f.hora), max(f.hora), sum(f.conexoes),
                       sum(f.falhas), sum(f.bytes_env), sum(f.bytes_rec), a.conf, a.fontes, true
                FROM fluxos_hora f JOIN _achados a ON f.dst = a.ip
                WHERE f.hora >= %(desde)s AND f.src <<= ANY(%(r)s::cidr[])
                GROUP BY 1, 2, 3, 4, a.conf, a.fontes
                UNION ALL
                SELECT host(f.src), host(f.dst), f.dport, f.proto, min(f.hora), max(f.hora), sum(f.conexoes),
                       sum(f.falhas), sum(f.bytes_env), sum(f.bytes_rec), a.conf, a.fontes, false
                FROM fluxos_hora f JOIN _achados a ON f.src = a.ip
                WHERE f.hora >= %(desde)s AND f.dst <<= ANY(%(r)s::cidr[])
                GROUP BY 1, 2, 3, 4, a.conf, a.fontes
            """, {"desde": desde, "r": self.redes})
            for src, dst, porta, proto, ini, fim, n, falhas, env, rec, conf, fontes, saida in cur.fetchall():
                if not saida and (falhas >= n or conf < 80):
                    continue      # entrada: só se foi respondida e o indicador é de alta confiança
                ext, intn = (dst, src) if saida else (src, dst)
                self.alertas.adicionar(
                    regra="NDR::Intel_Retroativo", origem="ndr", ts=fim.timestamp(), src=src, dst=dst, porta=porta,
                    proto=proto, severidade="alta" if (saida and conf >= 80) else "media",
                    descricao=(f"{intn} {'contatou' if saida else 'recebeu conexão de'} {ext}, que entrou agora na "
                               f"lista de ameaças ({fontes}); {n} conexões entre {ini:%d/%m %H:%M} e {fim:%d/%m %H:%M}"),
                    evidencia={"indicador": ext, "fontes": fontes, "confianca": conf, "conexoes": n,
                               "bytes_enviados": env, "bytes_recebidos": rec, "primeira_hora": ini.isoformat(),
                               "ultima_hora": fim.isoformat(), "sentido": "saida" if saida else "entrada"})
        if doms:
            cur.execute("SELECT nome, primeiro, ultimo, consultas FROM dominios WHERE nome = ANY(%s) AND ultimo >= %s",
                        ([v for v, _, _ in doms], desde))
            info = {v: (f, c) for v, f, c in doms}
            for nome, ini, fim, n in cur.fetchall():
                f, c = info[nome]
                self.alertas.adicionar(
                    regra="NDR::Intel_Dominio_Retroativo", origem="ndr", ts=fim.timestamp(),
                    severidade="alta" if c >= 80 else "media", chave_extra=nome,
                    descricao=f"O domínio {nome}, que entrou agora na lista de ameaças ({f}), foi consultado "
                              f"{n} vez(es) entre {ini:%d/%m %H:%M} e {fim:%d/%m %H:%M}",
                    evidencia={"indicador": nome, "fontes": f, "confianca": c, "consultas": n})

    def _recente(self, cur):
        """Início das horas ainda não resumidas em ips_externos (o motor as processa depois)."""
        cur.execute("SELECT valor FROM motor_estado WHERE chave = 'ultima_hora_perfil'")
        r = cur.fetchone()
        if r is None:
            return datetime(1970, 1, 1, tzinfo=timezone.utc)
        return datetime.fromtimestamp(float(r[0]), timezone.utc) + timedelta(hours=1)

    # ================================================================ consulta sob demanda
    def classificar(self, valor: str) -> str:
        valor = valor.strip().lower()
        try:
            ipaddress.ip_address(valor)
            return "ip"
        except ValueError:
            pass
        if re.match(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", valor):
            return "hash"
        if DOMINIO.match(valor):
            return "dominio"
        raise ConsultaNegada("valor não reconhecido como IP, domínio ou hash")

    def pode_sair(self, valor: str, tipo: str) -> None:
        """Controle de privacidade: levanta ConsultaNegada se o valor não pode sair da empresa."""
        if tipo == "ip":
            a = ipaddress.ip_address(valor)
            if not a.is_global or self.rede.interno(valor):
                raise ConsultaNegada("IP interno ou reservado: não é enviado a serviços externos")
        elif tipo == "dominio":
            v = valor.lower()
            internos = [d.lower().lstrip(".") for d in self.c["dominios_internos"]]
            if v.endswith(SUFIXOS_INTERNOS) or any(v == d or v.endswith("." + d) for d in internos):
                raise ConsultaNegada("domínio interno: não é enviado a serviços externos")

    def locais(self, valor: str, tipo: str) -> list[dict]:
        if tipo == "ip":
            sql = ("SELECT valor, tipo, fonte, descricao, confianca, primeiro, ultimo, expira, expira > now() "
                   "FROM indicadores WHERE rede >>= %s::inet ORDER BY confianca DESC")
        elif tipo == "dominio":
            partes = valor.split(".")
            pais = [".".join(partes[i:]) for i in range(len(partes) - 1)]
            return self._ind_sql("SELECT valor, tipo, fonte, descricao, confianca, primeiro, ultimo, expira, "
                                 "expira > now() FROM indicadores WHERE tipo IN ('DOMAIN', 'URL') AND "
                                 "(valor = ANY(%s) OR valor LIKE %s) ORDER BY confianca DESC LIMIT 50",
                                 (pais, valor + "/%"))
        else:
            sql = ("SELECT valor, tipo, fonte, descricao, confianca, primeiro, ultimo, expira, expira > now() "
                   "FROM indicadores WHERE valor = %s ORDER BY confianca DESC")
        return self._ind_sql(sql, (valor,))

    def _ind_sql(self, sql, args):
        cols = ("valor", "tipo", "fonte", "descricao", "confianca", "primeiro", "ultimo", "expira", "valido")
        return [{k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in zip(cols, r)}
                for r in self.conn.execute(sql, args).fetchall()]

    def _http(self, provedor, url, corpo, cabecalhos, metodo="POST", verificar_tls=True, registrar=True,
              form=False, valor="", motivo="", usuario=None):
        dados = None
        if metodo == "POST":
            dados = urllib.parse.urlencode(corpo).encode() if form else json.dumps(corpo).encode()
            cabecalhos = {**cabecalhos, "Content-Type": "application/x-www-form-urlencoded" if form
                          else "application/json"}
        req = urllib.request.Request(url, data=dados, headers={"User-Agent": "zeek-ndr/1", **cabecalhos},
                                     method=metodo)
        ctx = None if verificar_tls else ssl._create_unverified_context()
        ok, detalhe = False, ""
        try:
            with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
                resp = json.loads(r.read(5_000_000) or b"{}")
            ok = True
            return resp
        except Exception as e:      # registra e repassa como falha de consulta
            detalhe = str(e)[:300]
            raise
        finally:
            if registrar:
                with self.conn.transaction():
                    self.conn.execute("INSERT INTO consultas_externas (provedor, valor, motivo, usuario, sucesso, detalhe) "
                                      "VALUES (%s,%s,%s,%s,%s,%s)", (provedor, valor, motivo, usuario, ok, detalhe or None))

    def _contar(self, provedor, intervalo, motivo_like=None) -> int:
        sql = ("SELECT count(*) FROM consultas_externas WHERE provedor = %s AND ts > now() - %s::interval")
        args = [provedor, intervalo]
        if motivo_like:
            sql += " AND motivo LIKE %s"
            args.append(motivo_like)
        return self.conn.execute(sql, args).fetchone()[0]

    def _cota(self, provedor, auto=False) -> tuple[str, str] | None:
        """None = pode consultar; senão (tipo, mensagem). tipo 'minuto' = tente de novo em instantes."""
        if provedor == "virustotal":
            c = self.c
            if self._contar(provedor, "1 minute") >= c["virustotal_por_minuto"]:
                return ("minuto", f"virustotal: limite de {c['virustotal_por_minuto']} consultas por minuto; "
                                  "tente de novo em instantes")
            if self._contar(provedor, "1 day") >= c["virustotal_por_dia"]:
                return ("dia", "virustotal: limite diário de consultas atingido")
            if self._contar(provedor, "30 days") >= c["virustotal_por_mes"]:
                return ("mes", "virustotal: limite mensal de consultas atingido")
            if auto and self._contar(provedor, "1 day", "enriquecimento automático%") >= c["virustotal_auto_por_dia"]:
                return ("dia", "virustotal: cota diária do enriquecimento automático usada "
                               "(o restante fica para consultas manuais)")
            return None
        if self._contar(provedor, "1 day") >= self.c["limite_diario"]:
            return ("dia", f"{provedor}: limite diário de consultas atingido")
        return None

    def _cota_ok(self, provedor) -> bool:
        return self._cota(provedor) is None

    def _cache(self, valor, provedor):
        r = self.conn.execute("SELECT resposta, ts FROM intel_cache WHERE valor = %s AND provedor = %s AND "
                              "ts > now() - make_interval(hours => %s)", (valor, provedor, self.c["cache_horas"])).fetchone()
        return ({**r[0], "_cache": r[1].isoformat()} if r else None)

    def _provedores(self, tipo):
        u = self.c["urls"]
        out = []
        if self.c.get("virustotal_chave") and tipo in ("ip", "dominio", "hash"):
            out.append("virustotal")
        if tipo == "ip" and self.c["abuseipdb_chave"]:
            out.append("abuseipdb")
        if self.c["abusech_chave"]:
            out.append("threatfox")
            if tipo in ("ip", "dominio"):
                out.append("urlhaus")
        return [p for p in out if u.get(p)]

    def _consultar_provedor(self, provedor, valor, tipo, motivo, usuario):
        u = self.c["urls"]
        if provedor == "virustotal":
            caminho, gui = {"ip": ("ip_addresses", "ip-address"), "dominio": ("domains", "domain"),
                            "hash": ("files", "file")}[tipo]
            link = f"https://www.virustotal.com/gui/{gui}/{valor}"
            try:
                r = self._http(provedor, u["virustotal"].rstrip("/") + f"/{caminho}/{valor}", None,
                               {"x-apikey": self.c["virustotal_chave"], "Accept": "application/json"},
                               metodo="GET", valor=valor, motivo=motivo, usuario=usuario)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return {"encontrado": False, "malicioso": False, "link": link,
                            "obs": "o VirusTotal não conhece este item"}
                raise
            a = (r.get("data") or {}).get("attributes") or {}
            st = a.get("last_analysis_stats") or {}
            mal, sus = int(st.get("malicious") or 0), int(st.get("suspicious") or 0)
            motores = sum(int(v or 0) for v in st.values())
            quando = a.get("last_analysis_date")
            res = {"encontrado": True, "deteccoes": mal, "suspeitos": sus, "motores": motores,
                   "reputacao": a.get("reputation"), "link": link,
                   "ultima_analise": datetime.fromtimestamp(quando, timezone.utc).isoformat() if quando else None,
                   "malicioso": mal >= int(self.c.get("virustotal_minimo_deteccoes") or 3)}
            if tipo == "hash":
                res.update({"nome": a.get("meaningful_name"), "tipo_arquivo": a.get("type_description"),
                            "rotulo": (a.get("popular_threat_classification") or {}).get("suggested_threat_label")})
            else:
                res.update({"pais": a.get("country"), "dono": a.get("as_owner")})
            nomes = [k for k, v in (a.get("last_analysis_results") or {}).items()
                     if (v or {}).get("category") == "malicious"]
            if nomes:
                res["detectado_por"] = sorted(nomes)[:10]
            return res
        if provedor == "abuseipdb":
            url = u["abuseipdb"] + "?" + urllib.parse.urlencode({"ipAddress": valor, "maxAgeInDays": 90})
            r = self._http(provedor, url, None, {"Key": self.c["abuseipdb_chave"], "Accept": "application/json"},
                           metodo="GET", valor=valor, motivo=motivo, usuario=usuario)
            d = r.get("data") or {}
            return {"pontuacao": d.get("abuseConfidenceScore"), "denuncias": d.get("totalReports"),
                    "pais": d.get("countryCode"), "provedor_internet": d.get("isp"), "uso": d.get("usageType"),
                    "dominio": d.get("domain"), "ultima_denuncia": d.get("lastReportedAt"),
                    "malicioso": (d.get("abuseConfidenceScore") or 0) >= 50}
        if provedor == "threatfox":
            r = self._http(provedor, u["threatfox"], {"query": "search_ioc", "search_term": valor, "exact_match": True},
                           {"Auth-Key": self.c["abusech_chave"]}, valor=valor, motivo=motivo, usuario=usuario)
            itens = r.get("data") if isinstance(r.get("data"), list) else []
            return {"encontrado": bool(itens), "malicioso": bool(itens),
                    "iocs": [{"ioc": i.get("ioc"), "malware": i.get("malware_printable"),
                              "tipo_ameaca": i.get("threat_type_desc"), "confianca": i.get("confidence_level"),
                              "primeira_vez": i.get("first_seen"), "ultima_vez": i.get("last_seen")}
                             for i in itens[:10]]}
        if provedor == "urlhaus":
            r = self._http(provedor, u["urlhaus"], {"host": valor}, {"Auth-Key": self.c["abusech_chave"]},
                           form=True, valor=valor, motivo=motivo, usuario=usuario)
            urls = r.get("urls") or []
            return {"encontrado": r.get("query_status") == "ok", "malicioso": bool(urls),
                    "urls_maliciosas": r.get("url_count"), "listas": r.get("blacklists"),
                    "exemplos": [{"url": x.get("url"), "status": x.get("url_status"), "ameaca": x.get("threat"),
                                  "data": x.get("date_added")} for x in urls[:5]]}
        raise ValueError(provedor)

    def consultar(self, valor: str, motivo: str, usuario: str | None = None, externa: bool = True,
                  auto: bool = False) -> dict:
        """Consulta local (sempre) + externa (se permitida). `motivo` fica na trilha de auditoria."""
        valor = valor.strip()
        tipo = self.classificar(valor)
        valor = valor.lower() if tipo != "ip" else str(ipaddress.ip_address(valor))
        res = {"valor": valor, "tipo": tipo, "locais": self.locais(valor, tipo), "externos": {}, "avisos": []}
        modo = self.c["consulta_externa"]
        if not externa:
            return res
        if modo == "desligada":
            res["avisos"].append("consulta externa desligada na configuração")
            return res
        try:
            self.pode_sair(valor, tipo)
        except ConsultaNegada as e:
            res["avisos"].append(str(e))
            return res
        provs = self._provedores(tipo)
        if not provs:
            res["avisos"].append("nenhum provedor externo configurado (chaves VirusTotal, AbuseIPDB ou abuse.ch)")
        for p in provs:
            c = self._cache(valor, p)
            if c is not None:
                res["externos"][p] = c
                continue
            cota = self._cota(p, auto=auto)
            if cota:
                res["avisos"].append(cota[1])
                if cota[0] == "minuto":
                    res["adiado"] = True       # o enriquecimento automático tenta de novo no próximo ciclo
                continue
            try:
                r = self._consultar_provedor(p, valor, tipo, motivo, usuario)
            except Exception as e:
                res["externos"][p] = {"erro": str(e)[:200]}
                continue
            with self.conn.transaction():
                self.conn.execute("INSERT INTO intel_cache VALUES (%s,%s,now(),%s) ON CONFLICT (valor, provedor) "
                                  "DO UPDATE SET ts = now(), resposta = excluded.resposta", (valor, p, json.dumps(r)))
            res["externos"][p] = r
        res["malicioso"] = any(i["valido"] and i["confianca"] >= 60 for i in res["locais"]) or \
            any(isinstance(v, dict) and v.get("malicioso") for v in res["externos"].values())
        return res

    # alertas de arquivo cujo hash vale consultar (não inclui "arquivo baixado" comum: volume alto demais)
    REGRAS_HASH = ("Alertas::Executavel_Baixado", "Alertas::Arquivo_Risco_Transferido",
                   "Alertas::Executavel_Transferido_Interno")
    HASH_EV = re.compile(r"\b(sha256|sha1|md5)=([0-9a-f]{32,64})\b", re.I)

    def _hashes_do_alerta(self, evidencias) -> list[str]:
        """Um hash por arquivo (prefere sha256), no máximo 3 por alerta."""
        out = []
        for ev in evidencias or []:
            achados = dict((k.lower(), v.lower()) for k, v in self.HASH_EV.findall(str(ev.get("sub") or "")))
            h = achados.get("sha256") or achados.get("sha1") or achados.get("md5")
            if h and h not in out:
                out.append(h)
        return out[:3]

    def enriquecer_alertas(self, limite: int = 20) -> int:
        """Modo automático: consulta os IPs externos de alertas altos/críticos recentes e o hash dos
        executáveis/arquivos de risco. Se o limite por minuto de um provedor estourar, o alerta fica para o
        próximo ciclo (não é marcado como enriquecido)."""
        if self.c["consulta_externa"] != "automatica":
            return 0
        linhas = self.conn.execute("""
            SELECT id, host(src), host(dst), severidade, regra, evidencias FROM alertas
            WHERE enriquecimento IS NULL AND criado > now() - interval '1 day'
              AND (severidade IN ('alta', 'critica') OR regra = ANY(%s))
            ORDER BY (regra = ANY(%s)) DESC, criado DESC LIMIT %s""",
            (list(self.REGRAS_HASH), list(self.REGRAS_HASH), limite)).fetchall()
        n = 0
        for aid, src, dst, sev, regra, evid in linhas:
            enr, adiar = {}, False
            alvos = []
            if sev in ("alta", "critica"):
                alvos += [ip for ip in (src, dst) if ip and not self.rede.interno(ip)]
            if regra in self.REGRAS_HASH:
                alvos += self._hashes_do_alerta(evid)
            for v in alvos:
                try:
                    r = self.consultar(v, motivo=f"enriquecimento automático do alerta {aid}", auto=True)
                except ConsultaNegada:
                    continue
                if r.get("adiado"):
                    adiar = True
                    break
                enr[v] = {"externos": r["externos"], "locais": r["locais"][:5], "avisos": r["avisos"],
                          "malicioso": r.get("malicioso")}
            if adiar:
                break           # limite por minuto: retoma deste alerta no próximo ciclo
            with self.conn.transaction():
                self.conn.execute("UPDATE alertas SET enriquecimento = %s WHERE id = %s", (json.dumps(enr), aid))
            n += 1
        return n
