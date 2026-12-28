"""Catálogo das regras: nome, descrição, categoria, severidade padrão, MITRE ATT&CK e
recomendação de investigação, para as regras da engine NDR e as do Zeek/pacote de alertas."""
from __future__ import annotations

import json
from pathlib import Path

from .catalogo_mitre import MAPA, NOMES, tecnica


REGRAS: dict[str, dict] = {
    "NDR::Ativo_Nao_Autorizado": {
        "nome": "Dispositivo novo fora do inventário",
        "categoria": "inventario", "severidade": "media",
        "descricao": "Um dispositivo apareceu pela primeira vez na rede com MAC e hostname que não estão no "
                     "inventário autorizado (aba Ativos, Inventário autorizado). Se continuar aparecendo por "
                     "alguns dias, vira \"conhecido\" e para de alertar, mas segue fora do inventário.",
        "mitre": ["T1200"],
        "recomendacao": "Descubra de quem é a máquina: porta do switch (tabela MAC), DHCP e o nome. Se for "
                        "da empresa, inclua no inventário pelo botão \"Autorizar\" na ficha do ativo. Se não "
                        "for, desconecte a porta e verifique o que a máquina acessou (threat hunting).",
    },
    "NDR::Beaconing": {
        "nome": "Beaconing (comunicação periódica com destino externo)",
        "categoria": "c2", "severidade": "media",
        "descricao": "Conexões em intervalos muito regulares para o mesmo destino na internet, típico de "
                     "implante de malware consultando o servidor de comando e controle (C2).",
        "mitre": ["T1071",
                  "T1573"],
        "recomendacao": "Identifique o processo na máquina de origem que abre as conexões (EDR/Wazuh, netstat). "
                        "Pesquise o destino e o nome (SNI) em fontes de inteligência. Se não for software "
                        "conhecido, isole a máquina e colete memória antes de desligar.",
    },
    "NDR::Lateral_Porta_Administrativa_Nova": {
        "nome": "Acesso administrativo novo entre máquinas internas",
        "categoria": "movimento-lateral", "severidade": "media",
        "descricao": "Primeira conexão entre duas máquinas internas numa porta administrativa (SMB, RPC, RDP, "
                     "WinRM, SSH, VNC). Comum em movimento lateral após o comprometimento de uma máquina.",
        "mitre": ["T1021"],
        "recomendacao": "Confirme com o dono da máquina de origem se o acesso era esperado. Verifique o usuário "
                        "usado (ntlm/kerberos.log), outros destinos acessados pela mesma origem e alertas "
                        "anteriores dela. Se não reconhecido, trate como possível movimento lateral.",
    },
    "NDR::Lateral_Entre_Servidores_Nova": {
        "nome": "Comunicação nova entre servidores",
        "categoria": "movimento-lateral", "severidade": "baixa",
        "descricao": "Dois servidores que nunca tinham se comunicado passaram a conversar.",
        "mitre": ["T1021",
                  "T1046"],
        "recomendacao": "Verifique se houve mudança planejada (nova aplicação, integração). Caso contrário, "
                        "investigue o processo do servidor de origem que iniciou a conexão.",
    },
    "NDR::Ransomware_Renomeacao_Em_Massa": {
        "nome": "Renomeação em massa para extensão incomum (ransomware)",
        "categoria": "malware", "severidade": "critica",
        "descricao": "Muitos arquivos renomeados para a mesma extensão incomum em poucos minutos: padrão de "
                     "criptografia por ransomware.",
        "mitre": ["T1486"],
        "recomendacao": "AÇÃO IMEDIATA: isole a máquina de origem da rede e desabilite a conta usada. Proteja os "
                        "compartilhamentos afetados (somente leitura) e verifique os backups.",
    },
    "NDR::Ransomware_Nota_De_Resgate": {
        "nome": "Nota de resgate criada em várias pastas",
        "categoria": "malware", "severidade": "critica",
        "descricao": "O mesmo arquivo com nome de instruções de resgate foi criado em muitas pastas.",
        "mitre": ["T1486"],
        "recomendacao": "AÇÃO IMEDIATA: isole a máquina de origem e a conta usada. Abra o arquivo numa máquina "
                        "segura para identificar a família do ransomware.",
    },
    "NDR::Ransomware_Propagacao_SMB": {
        "nome": "Alterações destrutivas em vários servidores SMB",
        "categoria": "malware", "severidade": "alta",
        "descricao": "A mesma máquina renomeou ou apagou arquivos em vários servidores de arquivos em poucos minutos.",
        "mitre": ["T1486",
                  "T1485"],
        "recomendacao": "Verifique com o usuário se é uma limpeza/migração planejada. Se não, isole a máquina e "
                        "confira os arquivos alterados nos servidores.",
    },
    "NDR::SMB_Renomeacao_Em_Massa": {
        "nome": "Volume alto de renomeações em compartilhamentos",
        "categoria": "malware", "severidade": "alta",
        "descricao": "Quantidade incomum de renomeações SMB vindas da mesma máquina.",
        "mitre": ["T1486"],
        "recomendacao": "Confira as extensões e os nomes dos arquivos renomeados (evidência) e confirme com o usuário.",
    },
    "NDR::SSH_Forca_Bruta": {
        "nome": "Força bruta SSH",
        "categoria": "credenciais", "severidade": "alta",
        "descricao": "Muitas tentativas de login SSH com erro vindas da mesma origem.",
        "mitre": ["T1110.001"],
        "recomendacao": "Bloqueie a origem no firewall (se externa), confira se algum login teve sucesso e ative "
                        "autenticação por chave e fail2ban nos servidores alvo.",
    },
    "NDR::SSH_Forca_Bruta_Sucesso": {
        "nome": "Login SSH aceito após força bruta",
        "categoria": "credenciais", "severidade": "critica",
        "descricao": "A origem que fazia força bruta conseguiu autenticar.",
        "mitre": ["T1110",
                  "T1078"],
        "recomendacao": "AÇÃO IMEDIATA: troque a senha da conta, encerre as sessões ativas no servidor, revise "
                        "o histórico de comandos e os arquivos de autorização (authorized_keys, crontab).",
    },
    "NDR::SSH_Login_Externo": {
        "nome": "Login SSH vindo da internet",
        "categoria": "acesso-remoto", "severidade": "alta",
        "descricao": "Um servidor interno aceitou login SSH de um IP da internet.",
        "mitre": ["T1133"],
        "recomendacao": "Confirme se o acesso externo é autorizado e quem é o usuário. SSH exposto deve exigir "
                        "VPN ou, no mínimo, chave e restrição por IP.",
    },
    "NDR::SSH_Saida_Internet": {
        "nome": "SSH de saída para a internet",
        "categoria": "acesso-remoto", "severidade": "baixa",
        "descricao": "Máquina interna abriu sessão SSH num servidor da internet.",
        "mitre": ["T1048",
                  "T1572"],
        "recomendacao": "Verifique se é um administrador acessando servidor conhecido. Túneis SSH podem ser usados "
                        "para contornar o firewall ou exfiltrar dados.",
    },
    "NDR::Anomalia_Volume_Envio": {
        "nome": "Volume de envio fora do padrão",
        "categoria": "anomalia", "severidade": "media",
        "descricao": "A máquina enviou para a internet muito mais dados do que o normal dela.",
        "mitre": ["T1041",
                  "T1567"],
        "recomendacao": "Veja para quais destinos foram os dados (Logs/Hunting) e se há serviço de backup ou "
                        "nuvem legítimo. Confirme com o usuário; se não houver explicação, trate como exfiltração.",
    },
    "NDR::Anomalia_Conexoes_Em_Massa": {
        "nome": "Conexões em massa fora do padrão",
        "categoria": "anomalia", "severidade": "media",
        "descricao": "A máquina contatou muito mais máquinas diferentes do que o normal dela.",
        "mitre": ["T1046",
                  "T1210"],
        "recomendacao": "Confira as portas contatadas: muitas máquinas na mesma porta indicam varredura ou worm. "
                        "Verifique processos e usuário ativos na máquina.",
    },
    "NDR::Anomalia_DNS_Excessivo": {
        "nome": "Consultas DNS fora do padrão",
        "categoria": "anomalia", "severidade": "media",
        "descricao": "A máquina fez muito mais consultas DNS do que o normal dela.",
        "mitre": ["T1071.004",
                  "T1568"],
        "recomendacao": "Veja os domínios consultados (dns.log): muitos subdomínios aleatórios indicam túnel DNS ou "
                        "DGA de malware.",
    },
    "NDR::Anomalia_Servidor_Porta_Nova": {
        "nome": "Servidor usando porta nunca usada antes",
        "categoria": "anomalia", "severidade": "media",
        "descricao": "Um servidor passou a se conectar a uma porta de destino que não usava no período de aprendizado.",
        "mitre": ["T1571"],
        "recomendacao": "Identifique o processo do servidor que abriu a conexão. Portas como 4444, 8443 e 1337 "
                        "para a internet são comuns em shells reversos.",
    },
    "NDR::Anomalia_Servidor_Destinos_Novos": {
        "nome": "Servidor acessando muitos destinos desconhecidos",
        "categoria": "anomalia", "severidade": "media",
        "descricao": "Um servidor contatou muitos destinos na internet que nunca tinha acessado.",
        "mitre": ["T1071",
                  "T1041"],
        "recomendacao": "Verifique se houve atualização ou mudança de software no servidor. Pesquise os destinos "
                        "em inteligência de ameaças.",
    },
    "NDR::Intel_Retroativo": {
        "nome": "Contato anterior com IP que entrou em lista de ameaças",
        "categoria": "ameaca-conhecida", "severidade": "media",
        "descricao": "Uma máquina interna conversou com um IP antes de ele ser publicado numa lista de ameaças. "
                     "O Zeek só alerta a partir do momento em que a lista é carregada; esta regra olha para trás.",
        "mitre": ["T1071"],
        "recomendacao": "Veja o sentido e o volume (evidência). Saída para servidor de comando de botnet indica "
                        "máquina possivelmente infectada: verifique-a com o antivírus/EDR e procure outros contatos.",
    },
    "NDR::Intel_Dominio_Retroativo": {
        "nome": "Domínio consultado antes de entrar em lista de ameaças",
        "categoria": "ameaca-conhecida", "severidade": "media",
        "descricao": "Um domínio que acabou de entrar numa lista de ameaças já tinha sido consultado na rede.",
        "mitre": ["T1071.004"],
        "recomendacao": "Use o Threat Hunting (dns.log) para descobrir quais máquinas consultaram o domínio e "
                        "verifique-as.",
    },
    "NDR::Intel_Contato": {
        "nome": "Comunicação com indicador do MISP",
        "categoria": "ameaca-conhecida", "severidade": "alta",
        "descricao": "Comunicação com IP publicado no MISP (indicadores que não estão carregados no Zeek).",
        "mitre": ["T1071"],
        "recomendacao": "Veja o evento do MISP na evidência e trate conforme o contexto da ameaça.",
    },
    "NDR::Correlacao_Multiplas_Deteccoes": {
        "nome": "Máquina com várias detecções diferentes",
        "categoria": "correlacao", "severidade": "alta",
        "descricao": "A mesma máquina aparece em várias detecções distintas em poucas horas, incluindo pelo menos "
                     "uma de severidade alta: forte indício de comprometimento.",
        "mitre": [],
        "recomendacao": "Priorize esta máquina: abra uma investigação, reúna os alertas listados na evidência e "
                        "monte a linha do tempo.",
    },
}


def _montar() -> dict[str, dict]:
    out = {}
    for regra, d in REGRAS.items():
        out[regra] = {**d, "mitre": [tecnica(t) for t in d.get("mitre", [])], "origem": "ndr"}
    zeek = json.loads((Path(__file__).parent / "catalogo_zeek.json").read_text(encoding="utf-8"))
    for regra, d in zeek.items():
        out[regra] = {"nome": NOMES.get(regra) or regra.split("::")[-1].replace("_", " "),
                      "descricao": d.get("descricao"), "recomendacao": d.get("recomendacao"),
                      "categoria": d.get("categoria"), "severidade": d.get("severidade"),
                      "mitre": [tecnica(t) for t in MAPA.get(regra, [])], "origem": "zeek"}
    return out


CATALOGO = _montar()


def info(regra: str) -> dict:
    return CATALOGO.get(regra, {})


def sincronizar(cur) -> int:
    """Grava o catálogo na tabela `regras` e completa nome/MITRE/recomendação dos alertas antigos."""
    import json as _j
    for regra, d in CATALOGO.items():
        cur.execute(
            "INSERT INTO regras (regra, nome, descricao, categoria, severidade, mitre, recomendacao, origem) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (regra) DO UPDATE SET nome = excluded.nome, "
            "descricao = excluded.descricao, categoria = excluded.categoria, severidade = excluded.severidade, "
            "mitre = excluded.mitre, recomendacao = excluded.recomendacao, origem = excluded.origem, "
            "atualizado = now() WHERE regras.mitre IS DISTINCT FROM excluded.mitre "
            "OR regras.nome IS DISTINCT FROM excluded.nome OR regras.descricao IS DISTINCT FROM excluded.descricao "
            "OR regras.recomendacao IS DISTINCT FROM excluded.recomendacao",
            (regra, d["nome"], d.get("descricao"), d.get("categoria"), d.get("severidade"),
             _j.dumps(d.get("mitre", []), ensure_ascii=False), d.get("recomendacao"), d.get("origem", "ndr")))
    cur.execute("""
        UPDATE alertas a SET mitre = r.mitre, nome = r.nome,
               recomendacao = coalesce(a.recomendacao, r.recomendacao),
               categoria = coalesce(a.categoria, r.categoria)
        FROM regras r
        WHERE a.regra = r.regra AND (a.mitre IS DISTINCT FROM r.mitre OR a.nome IS DISTINCT FROM r.nome
                                     OR a.recomendacao IS NULL)""")
    return cur.rowcount


# Regras protegidas: nenhuma exceção genérica ("todas as regras" ou com *) as silencia.
# Para silenciar uma delas é preciso uma exceção com o nome exato da regra (só administrador).
PROTEGIDAS_PADRAO = (
    "NDR::Ransomware*", "NDR::SMB_Renomeacao_Em_Massa", "NDR::Intel*", "Intel::*", "NDR::Beaconing",
    "NDR::Correlacao*", "Alertas::DNS_Tunel_Suspeito", "Alertas::ICMP_Tunel_Suspeito", "Alertas::Tunel_Reverso",
    "Alertas::Mineracao_Cripto", "TeamCymruMalwareHashRegistry::*",
)


def padroes_protegidos(extra=()) -> list[str]:
    """Padrões (com *) e nomes das regras protegidas: as da lista + todas de severidade crítica."""
    criticas = [r for r, v in CATALOGO.items() if v.get("severidade") == "critica"]
    return list(dict.fromkeys([*PROTEGIDAS_PADRAO, *criticas, *extra]))


def protegida(regra: str, padroes: list[str]) -> bool:
    import fnmatch
    r = regra.lower()
    return any(fnmatch.fnmatchcase(r, p.lower()) for p in padroes)


def generica(regra_excecao: str | None) -> bool:
    return not regra_excecao or "*" in regra_excecao or "?" in regra_excecao
