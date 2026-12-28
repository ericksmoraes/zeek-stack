# Zeek + Zeek Console

Instalação nativa do Zeek recebendo tráfego de uma porta espelhada (SPAN/TAP) e uma console web para gerenciar e consultar o Zeek.

```
zeek-stack/
├── install-zeek.sh       # instala e configura o Zeek
├── install-console.sh    # instala a console web (serviço systemd, HTTPS)
├── update-geoip.sh       # baixa/atualiza a base de geolocalização
├── install-alertas.sh    # instala o pacote de regras de alerta
├── ALERTAS.md            # guia de todos os alertas: o que significam e o que fazer
├── install-graylog.sh    # envia os logs para o Graylog (GELF)
├── GRAYLOG.md            # passo a passo no Graylog: input, buscas, stream e notificações
├── graylog/              # encaminhador Zeek -> Graylog
├── install-pcap.sh       # gravação contínua de pacotes + limpeza automática
├── pcap/                 # scripts da gravação (tcpdump em anel) e da limpeza
├── alertas/              # regras de alerta (Zeek) e listas de ameaças
├── install-ndr.sh        # plataforma NDR: PostgreSQL, ingestão, detecções, resposta, notificações, backup
├── atualizar-console.sh  # atualiza só a console (chamado pelo install-ndr.sh)
├── ndr/                  # código da plataforma NDR (serviços zeek-ndr-*)
└── console/
    ├── app.py            # backend (FastAPI)
    ├── ndr_api.py, ndr_inv.py, ndr_acesso.py   # telas da plataforma NDR
    └── static/
        ├── index.html    # interface
        └── world.json    # contornos dos países (Natural Earth, domínio público)
```

## Pré-requisitos

- Servidor Linux: Ubuntu 22.04/24.04, Debian 12/13 ou Rocky/Alma 9.
- **Duas placas de rede**: uma de gestão (com IP, para SSH e a console) e uma ligada à porta SPAN/TAP. A placa da SPAN pode ficar **sem IP**.
- Para tráfego moderado (até cerca de 1 Gbps): 4 núcleos, 8 GB de RAM e pelo menos 100 GB de disco para os logs.

## Instalação limpa (ordem)

```bash
sudo ./install-zeek.sh --iface eth1 --networks "10.0.0.0/8,192.168.0.0/16"
sudo ./install-alertas.sh --dominio-interno "empresa.local"
sudo ./install-console.sh --iface eth1 --user admin
sudo ./install-pcap.sh --iface eth1 --pasta /var/lib/zeek-pcap --limite-gb 500   # opcional
sudo ./install-graylog.sh --servidor IP_DO_GRAYLOG                               # opcional
sudo ./install-ndr.sh --importar-dias 0        # por último (liga a console à plataforma)
```

A plataforma NDR (install-ndr.sh) é para Ubuntu/Debian. Para atualizar uma instalação existente,
rode de novo o install-ndr.sh do pacote novo: banco, configuração e usuários são mantidos.

## 1. Descobrir a placa da SPAN

```bash
ip -br link                       # lista as placas
sudo tcpdump -i eth1 -c 20 -nn    # a placa certa mostra tráfego de outras máquinas
```

## 2. Instalar o Zeek

```bash
tar xzf zeek-stack.tar.gz && cd zeek-stack
sudo ./install-zeek.sh --iface eth1 --networks "10.0.0.0/8,192.168.0.0/16"
```

| Opção | Padrão | Para que serve |
|---|---|---|
| `--iface` | (obrigatória) | placa que recebe o espelhamento |
| `--networks` | faixas RFC1918 | suas redes internas (usadas para separar tráfego interno e externo) |
| `--workers` | 1 | acima de 1, usa um cluster local com AF_PACKET. Use 1 worker para cada 250–500 Mbps |
| `--pkg` | `zeek-9.0` (LTS) | `zeek` instala a versão mais nova, sem LTS |
| `--retention` | 30 | quantos dias de logs guardar |

O script:
- adiciona o repositório oficial do Zeek (openSUSE Build Service) e instala em `/opt/zeek`;
- deixa a placa em modo promíscuo e desliga o offloading. Isso fica salvo no serviço `zeek-nic`;
- gera `node.cfg`, `networks.cfg`, ajusta `zeekctl.cfg` e ativa os **logs em JSON** no `local.zeek`, além de detecção de varredura e inventário de hosts e serviços;
- cria o serviço `zeek` no systemd e o cron do `zeekctl`, que reinicia processos que caírem e rotaciona os logs.

Para conferir:
```bash
zeekctl status
zeekctl netstats                      # "dropped" deve ficar perto de 0
tail -f /opt/zeek/logs/current/conn.log
```

## 3. Instalar a console web

```bash
sudo ./install-console.sh --iface eth1 --user admin
# pede a senha (mínimo de 10 caracteres)
```

Acesse `https://IP-DE-GESTAO:8443`. O navegador vai avisar sobre o certificado autoassinado, e isso é esperado.

**Libere a porta 8443 só para a rede de gestão**, por exemplo:
```bash
sudo ufw allow from 10.0.0.0/24 to any port 8443 proto tcp
```

### O que a console faz

- **Status e controle:** estado dos processos, pacotes por segundo na placa, perda de pacotes (pelo `netstats` e pelo `capture_loss`), disco ocupado pelos logs e há quanto tempo o último log foi escrito. Também tem botões para iniciar, parar, reiniciar, verificar e aplicar a configuração (deploy).
- **Dashboard:** janelas de 15 min a 7 dias, com conexões e volume ao longo do tempo, alertas do `notice.log` e rankings de origens, destinos, portas, serviços, domínios DNS, TLS (SNI), hosts HTTP e anomalias. **Clicar em qualquer item abre os logs já filtrados.**
- **IPs e origens:** todos os IPs vistos (externos, internos ou todos), com país, cidade, provedor (ASN) e os domínios associados a cada um (pelo DNS, TLS/SNI e HTTP). Mostra também conexões, volume enviado e recebido, quantos IPs conversaram com ele e alertas. Inclui um mapa-múndi colorido por número de conexões, com pontos nas cidades, e rankings de países, provedores e cidades. Clicar num país, provedor ou cidade filtra a tabela.
  - Clicar num IP abre o detalhe: linha do tempo, com quem conversou (já com a localização), portas, serviços, alertas e, para IPs internos, os domínios e sites que acessou. Tem também o nome reverso (PTR), consultado só quando você pede, e links de reputação: AbuseIPDB, VirusTotal, Shodan e BGP.
  - Os IPs também ficam clicáveis no dashboard e nos registros de log.
- **Alertas:** todos os alertas do período, com filtros por severidade, categoria (varredura externa, exfiltração, credenciais, movimento lateral…), tipo e texto. Clicar num alerta mostra os registros dos logs ligados a ele: a mesma conexão (conn, http, dns, files, ssh…) ou, quando o alerta não é de uma conexão só (como varreduras e túnel DNS), a atividade da origem nos 5 minutos anteriores.
- **Logs:** busca em qualquer log, atual ou arquivado (`.gz`), em JSON ou TSV. Para ver uma conexão em todos os logs, clique num registro e depois em *Tudo desta conexão (uid)*. Os resultados podem ser exportados em CSV.
  - Exemplos de filtro: `id.orig_h=10.0.1.23`, `service=dns rcode_name=NXDOMAIN`, `resp_bytes>1000000`, `query=*.top`, `id.resp_p=3389 conn_state!=S0`
- **Configuração:** edita `node.cfg`, `networks.cfg`, `zeekctl.cfg`, `local.zeek` e outros `.zeek` do site. Cada salvamento guarda um backup, que pode ser restaurado. *Salvar e aplicar* roda o `zeekctl deploy`, que valida a configuração antes de reiniciar.
- **Auditoria:** registra logins e ações (quem salvou o quê e quem reiniciou).

### Geolocalização dos IPs

A localização é consultada **no próprio servidor**, sem enviar os IPs da sua rede a serviços externos. A base usada é a DB-IP Lite (país/cidade e ASN), com licença CC BY 4.0 e crédito "IP Geolocation by DB-IP" na tela.

- O instalador baixa a base e agenda a atualização mensal (`zeek-geoip.timer`). Para atualizar na hora: `sudo /opt/zeek-console/update-geoip.sh`.
- Servidor sem internet: copie `dbip-city-lite.mmdb` e `dbip-asn-lite.mmdb` (ou `GeoLite2-City.mmdb` e `GeoLite2-ASN.mmdb` da MaxMind) para `/opt/zeek-console/geoip/`. A console carrega os arquivos sozinha em até 1 minuto.
- A geolocalização gratuita acerta bem o país e o provedor. A cidade é aproximada, especialmente em redes móveis e de nuvem.
- O que é "interno" vem do `networks.cfg`. Se um IP da sua rede aparecer como externo, ajuste esse arquivo na aba Configuração.

### Segurança

- Roda como o usuário `zeekweb`, sem privilégios. Pelo `/etc/sudoers.d/zeek-console`, ele só pode executar `zeekctl status|netstats|start|stop|restart|deploy|check`.
- Só tem permissão de escrita nos arquivos de configuração do Zeek (ACL) e de leitura nos logs.
- Usa HTTPS, sessão em cookie HttpOnly/SameSite=Strict, proteção contra CSRF e bloqueio de 5 minutos após 5 senhas erradas.

## 4. Regras de alerta

```bash
sudo ./install-alertas.sh --dominio-interno "empresa.local"
```

São 88 tipos de alerta (próprios e nativos do Zeek, ativados e ajustados), divididos em: ameaças conhecidas, uso de Tor e BitTorrent (listas públicas atualizadas a cada 6 horas), exposição, credenciais sem criptografia, DNS (túnel, DGA, DoH), acesso remoto e túneis, exfiltração, arquivos executáveis, Active Directory (DCSync, PsExec, Kerberoasting, força bruta), servidor DHCP não autorizado e dispositivos novos. Cada alerta tem severidade e categoria, que aparecem no dashboard da console.

- O guia completo, com o que fazer em cada alerta, está no **[ALERTAS.md](ALERTAS.md)**.
- Para ajustar listas e limites, edite `alertas/alertas.cfg` (também dá pela console). O Zeek relê o arquivo sem reiniciar.
- Listas com chave gratuita: grave em `/opt/zeek/share/zeek/site/alertas/intel/chaves.env` (com `chmod 600`) as linhas `ABUSEIPDB_KEY=...` (chave de abuseipdb.com) e `ABUSECH_KEY=...` (chave de auth.abuse.ch, vale para ThreatFox, MalwareBazaar e URLhaus).
- O instalador valida antes de aplicar. Se algo falhar, ele desfaz a mudança e o Zeek continua como estava.

## 5. Envio para o Graylog

```bash
sudo ./install-graylog.sh --servidor IP_DO_GRAYLOG
```

Envia os alertas e os logs de protocolo (DNS, HTTP, TLS, arquivos, SMB, Kerberos…) para um input **GELF TCP** do Graylog. Cada campo do Zeek vira um campo do Graylog, e a severidade dos alertas vira o `level` (2 crítica, 3 alta, 4 média). Não perde mensagens na rotação dos logs nem se o Graylog cair por alguns minutos. Veja o **[GRAYLOG.md](GRAYLOG.md)** para configurar o input, as buscas e as notificações no Graylog.

## 6. Pacotes: gravação, download e analisador

```bash
sudo ./install-pcap.sh --iface enp1s0 --pasta /var/lib/zeek-pcap --limite-gb 500
sudo systemctl restart zeek-console
```

Grava tudo o que chega na porta espelhada em arquivos de 1 minuto (`tcpdump` com rotação). Um timer roda a cada minuto e apaga os arquivos mais antigos quando: passam de `--limite-gb` (padrão: 50% do disco da pasta), o disco fica com menos de 15% livre, ou passam de `--horas` (se informado). Os 2 arquivos mais novos nunca são apagados. A configuração fica em `/etc/zeek-pcap.conf`.

Na console, a aba **Pacotes** mostra quanto histórico existe e permite:

- **Recortar** por IP (e opcionalmente outro IP e porta) num intervalo de até 1 hora. Também há o botão **⇅ Pacotes** no detalhe de um alerta (usa a conexão exata pelo `uid`), de um registro do log e da ficha de um IP.
- **Baixar** o recorte como `.pcap` (abre no Wireshark).
- **Analisar** na própria tela: lista de pacotes com filtro, camadas decodificadas (Ethernet, VLAN, IP, TCP/UDP, DNS, HTTP, TLS…), bytes em hexadecimal e **Seguir conversa** (remonta o conteúdo TCP/UDP nos dois sentidos).
- **Abrir um .pcap/.pcapng** do seu computador (até 200 MB) para analisar.

Os recortes ficam 24 horas na console (`/opt/zeek-console/data/pcap`). Cada recorte e envio fica registrado na Auditoria.

**Quanto espaço?** Gravando pacotes inteiros, 1 Gbit/s constante dá ~450 GB por hora. O instalador mede o tráfego por 15 s e mostra quantas horas cabem no limite. Para guardar mais tempo: use um disco só para isso, `--snaplen 256` (só cabeçalhos: o "Seguir conversa" fica incompleto, mas dá ~5× mais tempo) e `--filtro "not host IP_DO_BACKUP"` para não gravar tráfego pesado e sem interesse.

**Atenção:** pcap guarda o conteúdo de tudo o que não é cifrado (inclusive senhas em protocolos sem TLS). Restrinja o acesso à console e à pasta.

## Operação do dia a dia

| Tarefa | Comando |
|---|---|
| Estado | `zeekctl status` / `systemctl status zeek zeek-console` |
| Aplicar mudança de config | `zeekctl deploy` (ou pela console) |
| Ver erros da console | `journalctl -u zeek-console -f` |
| Logs que não aparecem | `ls -l /opt/zeek/logs/current/` e `zeekctl diag` |
| Trocar a senha da console | `sudo /opt/zeek-console/venv/bin/python /opt/zeek-console/app.py hash-password`, colar o resultado em `CONSOLE_PASSWORD_HASH` no `/etc/zeek-console.env` e rodar `systemctl restart zeek-console` |
| Gravação de pacotes | `systemctl status zeek-pcap` · `journalctl -u zeek-pcap-limpeza -n 20` · `du -sh /var/lib/zeek-pcap` |
| Instalar pacotes do Zeek | `zkg install <pacote>`, depois `zeekctl deploy` |

## Problemas comuns

- **Pacotes: "a gravação não subiu" / nenhum arquivo gravado (Ubuntu):** o AppArmor do tcpdump só aceita arquivos `.pcap`, o que já é o caso; se ainda assim bloquear, `sudo aa-complain /usr/bin/tcpdump` e `systemctl restart zeek-pcap`.
- **Pacotes: perda de pacotes no Zeek depois de ligar a gravação:** a gravação concorre por CPU e disco. Use um disco separado para a pasta, ou `--snaplen 256`.

- **Nada no conn.log:** confirme com `tcpdump -i eth1` que a SPAN está chegando. Se o tráfego tiver VLAN/QinQ, isso não é problema, porque o Zeek decodifica.
- **Perda de pacotes alta:** aumente `--workers` (rode o instalador de novo com o novo valor) e confira a CPU com `top`.
- **Muitos `weird` de checksum:** o offloading ainda está ligado. Rode `sudo systemctl restart zeek-nic`.
- **Console mostra "sem permissão" nos logs:** rode `sudo setfacl -R -m u:zeekweb:rX /opt/zeek/logs /opt/zeek/spool`.
