"""Linha de comando: python -m ndr <comando>"""
from __future__ import annotations

import argparse
import logging
import sys
from datetime import date, timedelta

from .config import carregar


def main(argv=None):
    ap = argparse.ArgumentParser(prog="zeek-ndr")
    ap.add_argument("-c", "--config", help="arquivo de configuração (padrão /etc/zeek-ndr.conf)")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ingestor", help="roda o serviço de ingestão (systemd)")
    sub.add_parser("migrar", help="cria/atualiza as tabelas do banco")
    mt = sub.add_parser("motor", help="roda o motor de baseline, anomalias, risco e correlação (systemd)")
    mt.add_argument("--uma-vez", action="store_true", help="analisa as horas pendentes e sai")
    imp = sub.add_parser("importar", help="carga histórica dos logs rotacionados (pare o serviço antes)")
    imp.add_argument("--dias", type=int, default=7, help="quantos dias para trás (padrão 7)")
    imp.add_argument("--forcar", action="store_true", help="importa mesmo se já houver dados (duplica)")
    sub.add_parser("estado", help="mostra checkpoints, atraso e volume ingerido")
    it = sub.add_parser("intel", help="inteligência de ameaças")
    its = it.add_subparsers(dest="acao", required=True)
    c = its.add_parser("consultar", help="consulta um IP, domínio ou hash (local + externo, se permitido)")
    c.add_argument("valor")
    c.add_argument("--so-local", action="store_true", help="não consulta serviços externos")
    its.add_parser("sincronizar", help="reimporta as listas do Zeek agora")
    its.add_parser("resumo", help="indicadores por fonte e consultas externas recentes")
    sub.add_parser("mitre", help="distribuição das detecções por tática e técnica (30 dias)")
    rd = sub.add_parser("ruido", help="regras que mais geram alertas (para ajuste fino)")
    rd.add_argument("--horas", type=int, default=24)
    sub.add_parser("saida", help="envia alertas novos ao Wazuh e às notificações (systemd)")
    nt = sub.add_parser("notificar-teste", help="envia um alerta de teste para todos os canais configurados")
    nt.add_argument("--canal", help="só este canal (wazuh, teams, telegram, email, webhook)")
    wz = sub.add_parser("wazuh", help="integração com o Wazuh")
    wzs = wz.add_subparsers(dest="acao", required=True)
    wzs.add_parser("testar", help="testa a API do Wazuh e lista os agentes ativos")
    wzs.add_parser("regras", help="mostra o decoder/regras para colar no Wazuh manager")
    us = sub.add_parser("usuario", help="usuários da console (perfis admin, analista, leitura)")
    uss = us.add_subparsers(dest="acao", required=True)
    uss.add_parser("listar")
    uc = uss.add_parser("criar")
    uc.add_argument("login")
    uc.add_argument("--perfil", choices=["admin", "analista", "leitura"], required=True)
    uc.add_argument("--nome", default="")
    usn = uss.add_parser("senha", help="define uma senha nova (pede no terminal)")
    usn.add_argument("login")
    ud = uss.add_parser("desativar")
    ud.add_argument("login")
    ex = sub.add_parser("excecao", help="lista de exceções (IPs/hostnames que não geram alertas)")
    exs = ex.add_subparsers(dest="acao", required=True)
    exs.add_parser("listar")
    ea = exs.add_parser("adicionar")
    ea.add_argument("tipo", choices=["ip", "hostname"])
    ea.add_argument("valor", help="IP, rede (10.0.5.0/24) ou hostname (aceita *)")
    ea.add_argument("--regra", help="só esta regra (aceita *); padrão: todas")
    ea.add_argument("--direcao", choices=["qualquer", "origem", "destino"], default="qualquer")
    ea.add_argument("--motivo", required=True)
    ea.add_argument("--dias", type=int, help="expira depois de N dias")
    er = exs.add_parser("remover")
    er.add_argument("id", type=int)
    ep = exs.add_parser("aplicar", help="fecha alertas abertos que casam com as exceções ativas")
    ep.add_argument("--dias", type=int, default=90, help="olhar alertas dos últimos N dias (padrão 90)")
    ep.add_argument("--confirmar", action="store_true", help="fecha de fato; sem isso, só mostra a prévia")
    a = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = carregar(a.config)

    if a.cmd == "migrar":
        from .db import conectar, migrar
        with conectar(cfg["banco"]["dsn"]) as c:
            v = migrar(c)
        print("migrações aplicadas:", v or "nenhuma (banco atualizado)")
    elif a.cmd == "ingestor":
        from .servico import Servico
        Servico(cfg).rodar()
    elif a.cmd == "motor":
        from .motor import Motor
        m = Motor(cfg)
        if a.uma_vez:
            print("horas analisadas:", m.executar_uma_vez())
            m.conn.close()
        else:
            m.rodar()
    elif a.cmd == "importar":
        from .db import conectar, migrar
        with conectar(cfg["banco"]["dsn"]) as c:
            migrar(c)
            ja = c.execute("SELECT count(*) FROM checkpoints").fetchone()[0]
        if ja and not a.forcar:
            sys.exit("já existem dados ingeridos; a importação duplicaria eventos. Use --forcar se tiver certeza.")
        from .servico import Servico
        Servico(cfg).importar(date.today() - timedelta(days=a.dias))
    elif a.cmd == "intel":
        import json as _json
        from .db import conectar, migrar
        from .intel import Inteligencia
        with conectar(cfg["banco"]["dsn"], autocommit=True) as c:
            intel = Inteligencia(cfg, c)
            if a.acao == "consultar":
                r = intel.consultar(a.valor, motivo="consulta manual (linha de comando)",
                                    usuario="cli", externa=not a.so_local)
                print(_json.dumps(r, ensure_ascii=False, indent=2, default=str))
            elif a.acao == "sincronizar":
                print(intel.sincronizar_listas(forcar=True))
            else:
                print(f'{"fonte":18} {"tipo":10} {"válidos":>9} {"confiança":>9}')
                for r in c.execute("SELECT fonte, tipo, count(*) FILTER (WHERE expira > now()), max(confianca) "
                                   "FROM indicadores GROUP BY 1, 2 ORDER BY 1, 2"):
                    print(f"{r[0]:18} {r[1]:10} {r[2]:>9} {r[3]:>9}")
                print("\nconsultas externas (7 dias):")
                for r in c.execute("SELECT provedor, count(*), count(*) FILTER (WHERE NOT sucesso) FROM "
                                   "consultas_externas WHERE ts > now() - interval '7 days' GROUP BY 1"):
                    print(f"  {r[0]:12} {r[1]:>6}  falhas {r[2]}")
    elif a.cmd == "mitre":
        from .db import conectar
        with conectar(cfg["banco"]["dsn"]) as c:
            atual = None
            for tat, tid, tec, tnome, n in c.execute(
                    "SELECT tatica, tatica_id, coalesce(subtecnica_id, tecnica_id), coalesce(subtecnica, tecnica), "
                    "count(DISTINCT alerta_id) FROM vw_mitre_alertas WHERE ultimo > now() - interval '30 days' "
                    "GROUP BY 1, 2, 3, 4 ORDER BY 2, 5 DESC"):
                if tat != atual:
                    print(f"\n{tat} ({tid})")
                    atual = tat
                print(f"  {tec:11} {tnome:45} {n:>6}")
    elif a.cmd == "ruido":
        from .db import conectar
        with conectar(cfg["banco"]["dsn"]) as c:
            print(f'{"regra":45} {"ocorrências":>11} {"alertas":>8} {"origens":>8} {"destinos":>8}  top origem')
            for r in c.execute("""
                WITH a AS (SELECT regra, src, dst, contagem FROM alertas
                           WHERE ultimo > now() - make_interval(hours => %(h)s)),
                top AS (SELECT DISTINCT ON (regra) regra, host(src) || ' (' || n || ')' AS t
                        FROM (SELECT regra, src, sum(contagem) AS n FROM a WHERE src IS NOT NULL GROUP BY 1, 2) x
                        ORDER BY regra, n DESC)
                SELECT a.regra, sum(contagem), count(*), count(DISTINCT src), count(DISTINCT dst), max(top.t)
                FROM a LEFT JOIN top USING (regra)
                GROUP BY a.regra ORDER BY 2 DESC LIMIT 25""", {"h": a.horas}):
                print(f"{r[0]:45} {r[1]:>11} {r[2]:>8} {r[3]:>8} {r[4]:>8}  {r[5] or ''}")
    elif a.cmd == "saida":
        from .saida import Saida
        Saida(cfg).rodar()
    elif a.cmd == "notificar-teste":
        from datetime import datetime, timezone
        from .saida import Saida
        sd = Saida(cfg)
        teste = {"id": None, "regra": "NDR::Teste", "nome": "Teste de notificação do NDR",
                 "descricao": "Mensagem de teste enviada pela linha de comando. Pode ignorar.",
                 "categoria": "teste", "severidade": "alta", "src": "192.0.2.10", "dst": "198.51.100.20",
                 "porta": 443, "proto": "tcp", "ultimo": datetime.now(timezone.utc), "origem": "ndr",
                 "mitre": [], "recomendacao": "Nenhuma: é só um teste."}
        canais = [c for c, _ in sd.canais() if not a.canal or c == a.canal]
        if not canais:
            sys.exit("nenhum canal configurado" + (f" com o nome {a.canal}" if a.canal else ""))
        falhou = False
        for canal in canais:
            try:
                sd.enviar(canal, teste)
                print(f"  {canal:10} ok")
            except Exception as e:
                falhou = True
                print(f"  {canal:10} FALHOU: {e}")
        sys.exit(1 if falhou else 0)
    elif a.cmd == "wazuh":
        if a.acao == "regras":
            from .resposta import REGRAS_WAZUH
            print(REGRAS_WAZUH)
            return
        from .resposta import ErroResposta, Wazuh
        w = Wazuh(cfg["wazuh"])
        if not w.configurado:
            sys.exit("preencha [wazuh] url, usuario e senha em /etc/zeek-ndr.conf")
        try:
            info = w.testar()
            print("API ok:", info.get("api_version") or info)
            ags = w.agentes_ativos()
            print(f"{len(ags)} agente(s) ativo(s)")
            for ag in ags[:30]:
                print(f"  {ag['id']:>5}  {ag['nome'] or '':30} {ag['ip'] or '':16} {ag['plataforma'] or ''}")
        except ErroResposta as e:
            sys.exit(f"falha: {e}")
    elif a.cmd == "usuario":
        import getpass
        from .db import conectar, migrar
        from .usuarios import hash_senha, senha_fraca
        with conectar(cfg["banco"]["dsn"], autocommit=True) as c:
            migrar(c)
            if a.acao == "listar":
                for r in c.execute("SELECT login, perfil, ativo, trocar_senha, ultimo_login FROM usuarios ORDER BY 1"):
                    print(f"{r[0]:20} {r[1]:9} {'ativo' if r[2] else 'DESATIVADO':10} "
                          f"{'trocar senha' if r[3] else '':13} último login {r[4] or '—'}")
            elif a.acao == "desativar":
                n = c.execute("UPDATE usuarios SET ativo = false, sessao_versao = sessao_versao + 1 WHERE login = %s",
                              (a.login,)).rowcount
                print("desativado" if n else "usuário não existe")
            else:
                s1 = getpass.getpass("senha: ")
                if senha_fraca(s1):
                    sys.exit(senha_fraca(s1))
                if getpass.getpass("repita: ") != s1:
                    sys.exit("as senhas não conferem")
                if a.acao == "criar":
                    c.execute("INSERT INTO usuarios (login, nome, perfil, senha_hash, trocar_senha, criado_por) "
                              "VALUES (%s, %s, %s, %s, false, 'cli')", (a.login, a.nome, a.perfil, hash_senha(s1)))
                    print("criado")
                else:
                    n = c.execute("UPDATE usuarios SET senha_hash = %s, trocar_senha = false, ativo = true, "
                                  "sessao_versao = sessao_versao + 1 WHERE login = %s", (hash_senha(s1), a.login)).rowcount
                    print("senha alterada" if n else "usuário não existe")
    elif a.cmd == "excecao":
        import ipaddress
        from .db import conectar, migrar
        with conectar(cfg["banco"]["dsn"], autocommit=True) as c:
            migrar(c)
            if a.acao == "listar":
                print(f'{"id":>4} {"tipo":8} {"valor":28} {"regra":34} {"direção":9} {"acertos":>9}  motivo')
                for r in c.execute("SELECT id, tipo, valor, coalesce(regra, 'todas'), direcao, acertos, motivo, ativo, "
                                   "expira FROM supressoes ORDER BY id"):
                    print(f"{r[0]:>4} {r[1]:8} {r[2]:28} {r[3]:34} {r[4]:9} {r[5]:>9}  {r[6]}"
                          f"{'' if r[7] else '  [desativada]'}{f'  [expira {r[8]:%d/%m/%Y}]' if r[8] else ''}")
            elif a.acao == "remover":
                print("removida" if c.execute("DELETE FROM supressoes WHERE id = %s", (a.id,)).rowcount else "não existe")
            elif a.acao == "aplicar":
                from collections import Counter as _Counter
                from .alertas import Supressor
                sup = Supressor(protegidas_extra=cfg["alertas"].get("protegidas_extra") or ())
                cur = c.cursor()
                sup.carregar(cur, forcar=True)
                rows = cur.execute("SELECT id, regra, host(src), host(dst), evidencias FROM alertas "
                                   "WHERE status IN ('novo','em_investigacao') AND primeiro > now() - make_interval(days => %s)",
                                   (a.dias,)).fetchall()
                fechar, por_regra = [], _Counter()
                for aid, regra, src, dst, evid in rows:
                    if sup.suprime({"regra": regra, "src": src, "dst": dst, "evidencias": evid}):
                        fechar.append(aid); por_regra[regra] += 1
                print(f"{len(fechar)} de {len(rows)} alerta(s) aberto(s) casam com as exceções ativas")
                for regra, n in por_regra.most_common():
                    print(f"  {n:>7}  {regra}")
                if fechar and a.confirmar:
                    for i in range(0, len(fechar), 1000):
                        cur.execute("UPDATE alertas SET status='falso_positivo' WHERE id = ANY(%s)", (fechar[i:i + 1000],))
                    print(f"\n{len(fechar)} fechado(s) como falso_positivo")
                elif fechar:
                    print("\nprévia apenas — rode de novo com --confirmar para fechar")
            else:
                v = a.valor.strip().lower()
                if a.tipo == "ip":
                    v = str(ipaddress.ip_network(v, strict=False)).replace("/32", "").replace("/128", "")
                import psycopg
                try:
                    i = c.execute("INSERT INTO supressoes (tipo, valor, regra, direcao, motivo, criado_por, expira) VALUES "
                              "(%s,%s,%s,%s,%s,'cli', CASE WHEN %s::int IS NULL THEN NULL ELSE now() + make_interval(days => %s::int) END) "
                                  "RETURNING id", (a.tipo, v, a.regra, a.direcao, a.motivo, a.dias, a.dias)).fetchone()[0]
                except psycopg.errors.UniqueViolation:
                    sys.exit("já existe uma exceção igual (veja: zeek-ndr excecao listar)")
                print(f"exceção #{i} criada; vale para os serviços em até 1 minuto")
    elif a.cmd == "estado":
        from .db import conectar
        with conectar(cfg["banco"]["dsn"]) as c:
            print(f'{"log":16} {"offset":>14} {"atualizado":26} arquivo')
            for r in c.execute('SELECT log, "offset", atualizado, arquivo FROM checkpoints ORDER BY log'):
                print(f"{r[0]:16} {r[1]:>14} {str(r[2])[:26]:26} {r[3] or 'atual'}")
            st = c.execute("SELECT ts, info FROM servico_status WHERE nome='ingestor'").fetchone()
            if st:
                print("\núltimo batimento:", st[0])
                for n, i in sorted(st[1].get("logs", {}).items()):
                    if i["atraso_bytes"] or i["descartadas"] or i.get("arquivos_com_erro"):
                        print(f"  {n:16} atraso {i['atraso_bytes']} bytes, linhas inválidas {i['descartadas']}, "
                              f"arquivos .gz corrompidos {i.get('arquivos_com_erro', 0)}")
            print("\neventos por log nas últimas 24 h:")
            for r in c.execute("SELECT log, sum(eventos), sum(descartados) FROM ingestao "
                               "WHERE hora > now() - interval '24 hours' GROUP BY log ORDER BY 2 DESC"):
                print(f"  {r[0]:16} {r[1]:>12}  inválidos {r[2]}")


if __name__ == "__main__":
    main()
