#!/usr/bin/env bash
# =============================================================================
#  atualizar-intel.sh — Baixa listas públicas de ameaças e gera o arquivo
#  intel/ameacas.dat no formato do Zeek (Intel framework).
#
#  Roda sozinho a cada 6 horas (zeek-intel.timer). O Zeek relê o arquivo sem
#  reiniciar. Cada lista é independente: se uma falhar, as outras continuam.
#
#  Uso:  sudo /opt/zeek/share/zeek/site/alertas/atualizar-intel.sh
#
#  AbuseIPDB (opcional): crie a chave gratuita em abuseipdb.com e grave em
#  intel/chaves.env a linha   ABUSEIPDB_KEY=sua_chave   (chmod 600)
#  abuse.ch (ThreatFox, MalwareBazaar, URLhaus, opcional): chave gratuita em
#  https://auth.abuse.ch/  ->  linha   ABUSECH_KEY=sua_chave   no mesmo arquivo
# =============================================================================
set -uo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
OUT="$DIR/intel/ameacas.dat"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
UA="zeek-console-intel/1.0"

# nome | tipo | url | descrição
FEEDS=(
  "feodo|ip|https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt|Servidor de comando de botnet (abuse.ch Feodo Tracker)"
  "sslbl-ip|ip|https://sslbl.abuse.ch/blacklist/sslipblacklist.txt|Servidor de comando de botnet (abuse.ch SSLBL)"
  "sslbl-cert|cert|https://sslbl.abuse.ch/blacklist/sslblacklist.csv|Certificado TLS de malware (abuse.ch SSLBL)"
  "et-compromised|ip|https://rules.emergingthreats.net/blockrules/compromised-ips.txt|Host comprometido conhecido (Emerging Threats)"
  "blocklist-de|ip|https://lists.blocklist.de/lists/all.txt|Atacante conhecido: força bruta/varredura (blocklist.de)"
  "cins-army|ip|https://cinsscore.com/list/ci-badguys.txt|IP de má reputação (CINS Army)"
  "dshield|dshield|https://feeds.dshield.org/block.txt|Rede atacante do top 20 (SANS DShield)"
  "tor-exit|ip|https://check.torproject.org/torbulkexitlist|Saída da rede Tor"
  "tor-relay|onionoo|https://onionoo.torproject.org/summary?type=relay&running=true|Nó da rede Tor"
  "openphish|url|https://openphish.com/feed.txt|Página de phishing (OpenPhish)"
)

ok=0; falhas=()
for f in "${FEEDS[@]}"; do
  IFS='|' read -r nome tipo url desc <<< "$f"
  if curl -fsL --retry 2 --max-time 120 -A "$UA" -o "$TMP/$nome.raw" "$url" && [[ -s "$TMP/$nome.raw" ]]; then
    printf '%s\t%s\t%s\n' "$nome" "$tipo" "$desc" >> "$TMP/feeds.lst"
    ok=$((ok+1))
  else
    falhas+=("$nome")
  fi
done

# ---- AbuseIPDB (precisa de chave gratuita em intel/chaves.env: ABUSEIPDB_KEY=...)
# A lista gratuita muda 1x por dia e a API tem limite diário: baixa no máximo a cada 20 h.
CHAVES="$DIR/intel/chaves.env"
ABUSEIPDB_KEY=""
[[ -f "$CHAVES" ]] && ABUSEIPDB_KEY=$(grep -E '^ABUSEIPDB_KEY=' "$CHAVES" | tail -1 | cut -d= -f2- | tr -d "\"' \r")
if [[ -n "$ABUSEIPDB_KEY" ]]; then
  CACHE="$DIR/intel/.abuseipdb.cache"
  idade=999999
  [[ -s "$CACHE" ]] && idade=$(( $(date +%s) - $(stat -c %Y "$CACHE") ))
  if [[ $idade -lt 72000 ]]; then
    cp "$CACHE" "$TMP/abuseipdb.raw"
  elif curl -fsL --retry 2 --max-time 180 -G "https://api.abuseipdb.com/api/v2/blacklist" \
         -H "Key: $ABUSEIPDB_KEY" -H "Accept: text/plain" -d limit=10000 \
         -o "$TMP/abuseipdb.raw" && [[ -s "$TMP/abuseipdb.raw" ]]; then
    cp "$TMP/abuseipdb.raw" "$CACHE"
  else
    falhas+=("abuseipdb")
    [[ -s "$CACHE" ]] && cp "$CACHE" "$TMP/abuseipdb.raw"   # usa a última lista boa
  fi
  if [[ -s "$TMP/abuseipdb.raw" ]]; then
    printf '%s\t%s\t%s\n' abuseipdb ip "IP de má reputação, confiança 100% (AbuseIPDB)" >> "$TMP/feeds.lst"
    ok=$((ok+1))
  fi
fi

# ---- abuse.ch: ThreatFox, MalwareBazaar e URLhaus (chave gratuita em auth.abuse.ch)
#      intel/chaves.env:  ABUSECH_KEY=sua_chave
ABUSECH_KEY=""
[[ -f "$CHAVES" ]] && ABUSECH_KEY=$(grep -E '^ABUSECH_KEY=' "$CHAVES" | tail -1 | cut -d= -f2- | tr -d "\"' \r")
if [[ -n "$ABUSECH_KEY" ]]; then
  ABUSECH=(
    "threatfox|threatfox|https://threatfox-api.abuse.ch/v2/files/exports/$ABUSECH_KEY/full.csv.zip|ThreatFox"
    "malwarebazaar|bazaar|https://mb-api.abuse.ch/v2/files/exports/$ABUSECH_KEY/recent.csv|MalwareBazaar"
    "urlhaus|urlhaus|https://urlhaus-api.abuse.ch/v2/files/exports/$ABUSECH_KEY/urls_online.txt|URLhaus"
  )
  for f in "${ABUSECH[@]}"; do
    IFS='|' read -r nome tipo url desc <<< "$f"
    if curl -fsL --retry 2 --max-time 300 -A "$UA" -o "$TMP/$nome.raw" "$url" && [[ -s "$TMP/$nome.raw" ]]; then
      printf '%s\t%s\t%s\n' "$nome" "$tipo" "$desc" >> "$TMP/feeds.lst"
      ok=$((ok+1))
    else
      falhas+=("$nome")
    fi
  done
fi

if [[ $ok -eq 0 ]]; then
  echo "[intel] nenhuma lista pôde ser baixada — mantendo o arquivo atual" >&2
  exit 1
fi

python3 - "$TMP" "$OUT.new" <<'PY'
import csv, io, ipaddress, re, sys
tmp, out = sys.argv[1], sys.argv[2]
rows, seen, contagem = [], set(), {}

def ip_publico(s):
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return False
    return a.is_global

def add(ind, tipo, fonte, desc, alerta=True):
    k = (ind, fonte)
    if k in seen:
        return
    seen.add(k)
    rows.append(f"{ind}\t{tipo}\t{fonte}\t{desc}\t{'T' if alerta else 'F'}")
    contagem[fonte] = contagem.get(fonte, 0) + 1

dom_re = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
hex_re = {"sha256": re.compile(r"^[0-9a-f]{64}$"), "sha1": re.compile(r"^[0-9a-f]{40}$")}

for linha in open(f"{tmp}/feeds.lst", encoding="utf-8"):
    nome, tipo, desc = linha.rstrip("\n").split("\t")
    txt = open(f"{tmp}/{nome}.raw", encoding="utf-8", errors="replace").read()
    if "<html" in txt[:500].lower():
        print(f"[intel] {nome}: o site respondeu com uma página em vez da lista — ignorada")
        continue
    if tipo == "onionoo":
        # todos os nós ativos do Tor: sem alerta genérico de intel; p2p.zeek gera Tor_Suspeito
        import json
        try:
            relays = json.loads(txt).get("relays", [])
        except ValueError:
            relays = []
        for r in relays:
            for a in r.get("a", []):
                ip = a.strip("[]")
                if ip_publico(ip):
                    add(ip, "Intel::ADDR", nome, desc, alerta=False)
    elif tipo == "ip":
        for l in txt.splitlines():
            l = l.split("#", 1)[0].strip().split()
            if l and ip_publico(l[0]):
                add(l[0], "Intel::ADDR", nome, desc)
    elif tipo == "dshield":
        for l in txt.splitlines():
            if l.startswith("#") or not l.strip():
                continue
            p = l.split("\t")
            if len(p) >= 3 and p[2].strip().isdigit():
                try:
                    net = ipaddress.ip_network(f"{p[0].strip()}/{p[2].strip()}", strict=False)
                except ValueError:
                    continue
                if net.is_global:
                    add(str(net), "Intel::SUBNET", nome, desc)
    elif tipo == "cert":
        for r in csv.reader(io.StringIO(txt)):
            if len(r) >= 2 and hex_re["sha1"].match(r[1].strip().lower()):
                motivo = r[2].strip() if len(r) > 2 else ""
                add(r[1].strip().lower(), "Intel::CERT_HASH", nome, f"{desc}: {motivo}"[:200])
    elif tipo == "hosts":
        for l in txt.splitlines():
            l = l.split("#", 1)[0].strip().split()
            if len(l) >= 2:
                d = l[1].lower().rstrip(".")
                if dom_re.match(d) and d not in ("localhost",):
                    add(d, "Intel::DOMAIN", nome, desc)
    elif tipo == "sha256":
        for l in txt.splitlines():
            l = l.strip().lower()
            if hex_re["sha256"].match(l):
                add(l, "Intel::FILE_HASH", nome, desc)
    elif tipo == "threatfox":
        import zipfile
        raw = open(f"{tmp}/{nome}.raw", "rb").read()
        if raw[:2] == b"PK":
            z = zipfile.ZipFile(io.BytesIO(raw))
            txt = z.read(z.namelist()[0]).decode("utf-8", "replace")
        linhas = txt.splitlines()
        cab = None
        dados = []
        for l in linhas:
            if l.lstrip("# ").startswith('"first_seen') or l.lstrip("# ").startswith("first_seen"):
                cab = next(csv.reader([l.lstrip("# ")], skipinitialspace=True))
            elif l.strip() and not l.startswith("#"):
                dados.append(l)
        col = {n.strip(): i for i, n in enumerate(cab or [])}
        iv, it = col.get("ioc_value", 2), col.get("ioc_type", 3)
        im, ic, itt = col.get("malware_printable", 7), col.get("confidence_level", 9), col.get("threat_type", 4)
        for r in csv.reader(dados, skipinitialspace=True):
            if len(r) <= max(iv, it):
                continue
            v, t = r[iv].strip(), r[it].strip()
            conf = r[ic].strip() if len(r) > ic else ""
            if conf.isdigit() and int(conf) < 75:
                continue  # descarta indicadores de baixa confiança
            mal = r[im].strip() if len(r) > im else ""
            d = f"{desc}: {mal or 'malware'} ({r[itt].strip() if len(r) > itt else ''})"[:200]
            if t == "ip:port":
                ip = v.rsplit(":", 1)[0].strip("[]")
                if ip_publico(ip):
                    add(ip, "Intel::ADDR", nome, d)
            elif t == "domain" and dom_re.match(v.lower()):
                add(v.lower(), "Intel::DOMAIN", nome, d)
            elif t == "url":
                m = re.match(r"^https?://(.+)$", v)
                if m:
                    add(m.group(1), "Intel::URL", nome, d)
            elif t in ("md5_hash", "sha1_hash", "sha256_hash"):
                add(v.lower(), "Intel::FILE_HASH", nome, d)
    elif tipo == "bazaar":
        cab = None
        dados = []
        for l in txt.splitlines():
            if l.lstrip("# ").startswith('"first_seen') or l.lstrip("# ").startswith("first_seen"):
                cab = next(csv.reader([l.lstrip("# ")], skipinitialspace=True))
            elif l.strip() and not l.startswith("#"):
                dados.append(l)
        col = {n.strip(): i for i, n in enumerate(cab or [])}
        isig, ityp = col.get("signature", 8), col.get("file_type_guess", 6)
        for r in csv.reader(dados, skipinitialspace=True):
            fam = (r[isig].strip() if len(r) > isig and r[isig].strip() not in ("", "n/a") else
                   (r[ityp].strip() if len(r) > ityp else "malware"))
            d = f"{desc}: {fam}"[:200]
            for campo in ("sha256_hash", "md5_hash", "sha1_hash"):
                i = col.get(campo)
                if i is not None and len(r) > i:
                    h = r[i].strip().lower()
                    if re.match(r"^[0-9a-f]{32,64}$", h):
                        add(h, "Intel::FILE_HASH", nome, d)
            if cab is None:  # formato desconhecido: pega qualquer sha256
                for c in r:
                    if hex_re["sha256"].match(c.strip().lower()):
                        add(c.strip().lower(), "Intel::FILE_HASH", nome, d)
    elif tipo == "urlhaus":
        for l in txt.splitlines():
            l = l.strip()
            m = re.match(r"^https?://(([^/:]+)[^\s]*)$", l)
            if not m:
                continue
            add(m.group(1), "Intel::URL", nome, f"{desc}: URL que distribui malware")
            if ip_publico(m.group(2)):
                add(m.group(2), "Intel::ADDR", nome, f"{desc}: servidor que distribui malware")
    elif tipo == "url":
        for l in txt.splitlines():
            l = l.strip()
            m = re.match(r"^https?://(.+)$", l)
            if m and "\t" not in l:
                add(m.group(1), "Intel::URL", nome, desc)

with open(out, "w", encoding="utf-8") as f:
    f.write("#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.do_notice\n")
    f.write("\n".join(rows) + ("\n" if rows else ""))
for k, v in sorted(contagem.items()):
    print(f"[intel] {k}: {v} indicadores")
print(f"[intel] total: {len(rows)}")
PY
rc=$?
if [[ $rc -ne 0 ]]; then
  echo "[intel] falha ao processar as listas — mantendo o arquivo atual" >&2
  rm -f "$OUT.new"; exit 1
fi
mv -f "$OUT.new" "$OUT"
[[ ${#falhas[@]} -gt 0 ]] && echo "[intel] listas indisponíveis agora: ${falhas[*]}"
exit 0
