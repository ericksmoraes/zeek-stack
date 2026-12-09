# Guia dos alertas

Todos os alertas vão para `/opt/zeek/logs/current/notice.log` e para o dashboard da console. Cada um tem **severidade** (crítica, alta, média, baixa) e **categoria**.

Um mesmo alerta (mesmo tipo e mesmos IPs) só se repete depois de um intervalo, normalmente de 1 dia. Isso evita que a tela fique cheia de repetições.

Limites e listas ficam em `/opt/zeek/share/zeek/site/alertas/alertas.cfg`, que também pode ser editado pela console (Configuração → `alertas/alertas.cfg`). **O Zeek relê esse arquivo sozinho, sem reiniciar.**

---

## Ameaças conhecidas

| Alerta | Sev. | O que significa | O que fazer |
|---|---|---|---|
| `Intel::Notice` | alta | Um host conversou com um IP, domínio, URL, hash de arquivo ou certificado que está numa lista pública de ameaças. O campo `sources` mostra qual lista. | Veja qual máquina interna está envolvida. Se ela **iniciou** a conexão com um servidor de comando de botnet, isole e verifique a máquina. Se for um atacante **chegando** de fora, confira se o firewall bloqueou. |
| `TeamCymruMalwareHashRegistry::Match` | crítica | Um arquivo transferido tem hash de malware conhecido (Team Cymru). | Isole a máquina que recebeu o arquivo e rode o antivírus. |
| `Signatures::Sensitive_Signature` | alta | Assinatura de tráfego: mineração de criptomoeda (Stratum) ou shell reverso (prompt do cmd/PowerShell indo para outra máquina). | O shell reverso é **incidente provável**: isole a máquina. Na mineração, procure o processo minerador. |

## Exposição e protocolos inseguros

| Alerta | Sev. | O que significa | O que fazer |
|---|---|---|---|
| `Servico_Sensivel_Exposto` | alta | Alguém da internet conseguiu acessar RDP, SMB, SSH, banco de dados, Redis, Docker, WinRM etc. em uma máquina interna. | Feche a porta no firewall ou limite a origem. RDP e SMB expostos são a principal porta de entrada de ransomware. |
| `SSH_Login_Externo` | alta | Login SSH **bem-sucedido** vindo da internet. | Confirme se foi alguém autorizado. Se não foi, troque as senhas e investigue a máquina. |
| `Credencial_Texto_Claro` | média | Usuário e senha enviados sem criptografia (HTTP Basic, FTP, POP3, Telnet). | Migre o sistema para HTTPS, SFTP ou SSH. Considere a senha exposta. |
| `Telnet_Em_Uso` | média | Sessão Telnet. | Troque por SSH. |
| `SMB1_Em_Uso` | média | Um servidor respondeu em SMBv1 (o protocolo explorado pelo WannaCry). | Desative o SMBv1 no servidor. Se for um equipamento antigo (impressora, NAS), isole-o. |
| `SNMP_Community_Padrao` | média | Equipamento aceita SNMP com community "public"/"private". | Troque a community ou passe para SNMPv3. |
| `Porta_Nao_Padrao` | média | SSH, RDP, FTP ou Telnet numa porta não usual, ou proxy SOCKS com a internet. | Pode ser configuração legítima ou alguém escondendo um acesso. Confirme com o dono da máquina. |
| `IRC_Detectado` | alta | Conexão IRC, um canal clássico de controle de botnets. | Quase nunca é legítimo em rede corporativa. Investigue a máquina. |
| `SSL::Certificate_Expired` / `Expires_Soon` / `Not_Valid_Yet` | média/baixa | Certificado de um servidor **seu** vencido, perto de vencer ou com data errada. | Renove o certificado. |
| `SSL::Invalid_Server_Cert` | baixa | Certificado não confiável (autoassinado, cadeia incompleta). Comum em equipamentos internos. | Ignore os equipamentos conhecidos. Desconfie quando aparecer em sites da internet (possível interceptação). |
| `SSL::Weak_Key` / `Old_Version` / `Weak_Cipher` | baixa | Servidor seu com chave fraca, TLS antigo ou cifra fraca. | Atualize a configuração TLS do servidor. |
| `Heartbleed::*` | alta/crítica | Ataque Heartbleed (o "Success" indica que funcionou). | Atualize o OpenSSL do servidor e troque o certificado e as senhas. |
| `Software::Vulnerable_Version` | alta | Software com versão vulnerável cadastrada. | Atualize o software. |

## DNS

| Alerta | Sev. | O que significa | O que fazer |
|---|---|---|---|
| `DNS_Externo_Direto` | baixa | Máquina consulta um DNS da internet (ex.: 8.8.8.8) em vez do DNS da empresa. Isso contorna filtros de DNS. | Cadastre seus DNS internos em `dns_internos`. Se a política da empresa exigir, bloqueie a porta 53 de saída no firewall, exceto para os DNS internos. |
| `DNS_over_TLS` / `DNS_over_HTTPS` | média/baixa | DNS cifrado que contorna o DNS da empresa (navegadores fazem isso por padrão). | Desative o DoH nos navegadores por política (GPO) se quiser visibilidade de DNS. |
| `DNS_Consulta_Longa` | média | Nome de domínio anormalmente longo. É assim que dados vazam dentro de consultas DNS. | Veja o domínio no campo `sub`. Antivírus e listas antispam também fazem isso: inclua os legítimos em `dominios_ignorados`. |
| `DNS_Tunel_Suspeito` | alta | Centenas de subdomínios diferentes do mesmo domínio em 5 minutos (túnel DNS). | Investigue a máquina. Se o domínio for de um software legítimo (antivírus, CDN), inclua-o em `dominios_ignorados`. |
| `DNS_NXDOMAIN_Excessivo` | média | Muitas consultas a domínios que não existem. É típico de malware procurando o servidor de comando (DGA). | Investigue a máquina. |
| `DNS_Dinamico` | média | Acesso a domínio de DNS dinâmico (duckdns, no-ip…), muito usado por malware. | Confirme se é uso legítimo, por exemplo uma câmera ou um acesso remoto próprio. |
| `TLD_Suspeito` | baixa | Domínio .top, .xyz, .zip etc., muito usados em golpes. | Normalmente é só informativo. Desligue com `Notice::ignored_types` se fizer muito barulho. |
| `DNS::External_Name` | média | Um domínio **externo** resolveu para um IP **da sua rede**. Isso pode ser um ataque de DNS rebinding. | Informe seus domínios internos (`--dominio-interno` no instalador) para eles não entrarem nessa regra. |

## Acesso remoto, comando e controle (C2) e exfiltração

| Alerta | Sev. | O que significa | O que fazer |
|---|---|---|---|
| `Tunel_Reverso` | alta | Uso de ngrok, Cloudflare Tunnel e similares, que expõem uma máquina interna para a internet por fora do firewall. | Quase sempre é proibido. Investigue. |
| `Acesso_Remoto` | média | AnyDesk, TeamViewer, RustDesk, ScreenConnect etc. Golpistas e grupos de ransomware usam muito. | Confirme se é a ferramenta oficial da TI. Se não for, investigue. |
| `Mineracao_Cripto` | alta | Acesso a pool de mineração. | Procure o minerador na máquina. Normalmente é malware. |
| `Tor_Suspeito` | alta | Conexão às portas da rede Tor. | Investigue. A lista de saídas do Tor também chega pelas listas de ameaças. |
| `Compartilhamento_Arquivos` | baixa | Acesso a mega.nz, transfer.sh, pastebin etc. | Informativo. Se vier junto com `Upload_Grande`, é provável vazamento de dados. |
| `Upload_Grande` | alta | Uma conexão enviou mais de 1 GB para a internet. | Veja o destino. Backups e sincronização em nuvem são legítimos: cadastre-os em `hosts_backup`. |
| `Exfiltracao_Volume_Alto` | alta | Um host enviou mais de 5 GB para a internet em 1 hora. | Mesmo procedimento do `Upload_Grande`. |
| `Conexao_Longa` | baixa | Conexão com a internet aberta por mais de 12 horas. | Pode ser VPN ou um app legítimo. Também pode ser um canal de controle (C2). Confira o destino. |
| `SMTP_Direto_Externo` | média | Máquina que não é servidor de e-mail enviando e-mail direto para a internet (bot de spam). | Cadastre seus servidores de e-mail em `servidores_email` e investigue as outras máquinas. |
| `Porta_Desconhecida` | média | Troca de dados (os dois lados enviaram algo, somando pelo menos 1 KB) entre a rede interna e a internet numa porta fora da lista de portas conhecidas. O campo `sub` mostra se o Zeek reconheceu o protocolo. | Veja o destino na aba IPs. Se for um sistema legítimo (VPN de fornecedor, software com porta própria), acrescente a porta em `portas_conhecidas`. Para vigiar também o tráfego interno, mude `porta_desconhecida_escopo` para `todos`. |
| `ICMP_Tunel_Suspeito` | média | Volume e tamanho de pacotes de ping anormais (túnel ICMP). | Investigue a máquina. |

## Web e arquivos

| Alerta | Sev. | O que significa | O que fazer |
|---|---|---|---|
| `User_Agent_Ferramenta_Ataque` | alta | sqlmap, nikto, nmap, nuclei etc. contra a sua rede. | Se a origem for de fora, bloqueie. Se for interna e não for o scanner autorizado, investigue. |
| `HTTP::SQL_Injection_Attacker/Victim` | alta | Tentativas de injeção de SQL. | Bloqueie o atacante e revise a aplicação vítima. |
| `User_Agent_Suspeito` | baixa | PowerShell, certutil, curl, python… baixando algo da internet. | Comum em scripts legítimos. Desconfie quando for a estação de um usuário comum. |
| `Executavel_Baixado` | média | Executável baixado da internet por HTTP sem criptografia. Os hashes ficam no campo `sub`. | Consulte o hash no VirusTotal. |
| `Executavel_Transferido_Interno` | média | Executável copiado de uma máquina interna para outra (movimento lateral). | Normal vindo de servidores de distribuição de software. Fora disso, investigue. |
| `Arquivo_Enviado_Internet` | média | Uma máquina interna enviou um arquivo (a partir de 1 KB) para a internet sem criptografia: upload por HTTP, FTP etc. Formulários e JSON não contam. | Confirme o que foi enviado (nome e hashes no alerta). Se o upload não tiver nome de arquivo, o alerta mostra a **URL** (ex.: `/picture-stream/0`). Câmeras IP e outros aparelhos (IoT) mandando imagens para a nuvem do fabricante caem aqui; se for esperado, coloque o IP em `hosts_backup`. Uploads por HTTPS não aparecem aqui, só nos alertas de volume. Veja [Como investigar um alerta](#como-investigar-um-alerta). |
| `Arquivo_Baixado_Internet` | baixa | Documento ou arquivo compactado (PDF, Office, ZIP, RAR, ISO…) baixado da internet sem criptografia. | Informativo. Útil para rastrear de onde veio um arquivo suspeito. |
| `Arquivo_Risco_Transferido` | média | Arquivo .ps1, .hta, .lnk, .iso, .vbs, .js, .one… | Esses formatos são muito usados para entregar malware. Confira com o usuário. |

## Windows / Active Directory (movimento lateral e credenciais)

| Alerta | Sev. | O que significa | O que fazer |
|---|---|---|---|
| `DCSync_Suspeito` | **crítica** | Uma máquina que não é controlador de domínio pediu a replicação do AD. É a técnica para roubar os hashes de todas as senhas (inclusive krbtgt). | **Incidente provável.** Isole a máquina de origem e acione a resposta a incidentes. Cadastre seus controladores de domínio em `controladores_dominio`. |
| `Servico_Remoto_Criado` | alta | Serviço criado remotamente (PsExec, Impacket, ransomware se espalhando). | Confirme com a TI. Cadastre as máquinas de administração em `hosts_admin`. |
| `Tarefa_Remota_Criada` | alta | Tarefa agendada criada remotamente. | Mesmo procedimento acima. |
| `Execucao_Remota_WMI` | alta | Comando executado remotamente via WMI. | Mesmo procedimento acima. |
| `SMB_Compartilhamento_Admin` | média | Acesso a ADMIN$ ou C$. | Normal para a TI. Em outros casos é movimento lateral. |
| `Kerberos_ForcaBruta` | alta | Muitas senhas erradas no Kerberos vindas da mesma máquina. | Veja as contas afetadas no `kerberos.log`. Investigue a origem. |
| `Kerberos_Enumeracao_Usuarios` | média | Muitas consultas a usuários inexistentes (atacante descobrindo nomes de conta). | Investigue a origem. |
| `Kerberoasting_Suspeito` | alta | Tickets de serviço com RC4 para vários serviços em sequência. É roubo de senha de contas de serviço. | Investigue a origem. Use senhas longas nas contas de serviço e desative o RC4 no domínio. |
| `NTLM_ForcaBruta` | alta | Muitas falhas de login NTLM. | Investigue a origem. |
| `RDP_ForcaBruta` | alta | Muitas conexões RDP da mesma origem em 5 minutos. | Bloqueie a origem. Se for de fora, não exponha o RDP. |
| `SSH::Password_Guessing` / `Login_By_Password_Guesser` | alta/crítica | Força bruta de SSH. O segundo indica que o atacante **conseguiu entrar**. | No segundo caso, isole a máquina. |
| `FTP::Bruteforcing` | alta | Força bruta de FTP. | Bloqueie a origem. |

## Rede e inventário

| Alerta | Sev. | O que significa | O que fazer |
|---|---|---|---|
| `DHCP_Servidor_Detectado` | baixa | Servidor DHCP visto na rede (só aparece enquanto `dhcp_servidores` estiver vazio). | Cadastre os servidores legítimos em `dhcp_servidores`. A partir daí, só os desconhecidos alertam. |
| `DHCP_Servidor_Nao_Autorizado` | alta | Servidor DHCP que não está na lista. Pode ser um roteador doméstico ligado na rede ou um ataque. | Localize a porta do switch pelo MAC e desligue. |
| `Dispositivo_Novo` | baixa | MAC nunca visto pedindo IP. Começa a valer após 7 dias de aprendizado. | Confirme se é um equipamento autorizado. |
| `Varredura_Horizontal` | média (alta se a origem for interna) | Uma origem testou **a mesma porta em muitas máquinas** (25 em 5 min; **10 se vier da internet**), ou mandou ping para muitas máquinas (50 em 5 min). A categoria separa `varredura-externa` de `varredura-interna`. É assim que se procura quem tem RDP, SMB ou SSH aberto. | **Origem interna:** trate como incidente provável (invasor ou worm mapeando a rede), a não ser que seja o scanner ou o monitoramento da TI. Nesse caso, cadastre-o em `ignorar_origens`. **Origem externa:** confirme se o firewall bloqueou. |
| `Varredura_Vertical` | média (alta se a origem for interna) | Uma origem testou **muitas portas na mesma máquina** (25 em 5 min; **10 se vier da internet**), mapeando os serviços dela. | Mesmo procedimento acima. Veja quais portas foram testadas no exemplo da mensagem. |
| `Scanner_Externo_Conectou` | **alta** | Um IP da internet que fez varredura nas últimas 24 horas **depois conseguiu conectar** numa máquina interna, ou seja, achou uma porta aberta. | Veja qual serviço respondeu (porta no alerta). Se ele não deveria estar exposto, feche no firewall. Se deveria, confira nos logs desse serviço se houve login. |
| `Scan::Port_Scan` / `Address_Scan` / `Random_Scan` | média | Varreduras do pacote simple-scan (se estiver instalado pelo `zkg`). Detectam o mesmo que as duas acima. | Para não receber em dobro, desligue estas com `Notice::ignored_types Scan::Port_Scan,Scan::Address_Scan,Scan::Random_Scan`. |
| `Traceroute::Detected` | baixa | Traceroute. | Informativo. |
| `CaptureLoss::Too_Much_Loss` / `Too_Little_Traffic` | média | O sensor está perdendo pacotes ou recebendo pouco tráfego. | Confira a porta espelhada e a carga do servidor. |

---

## Como investigar um alerta

### Onde cada informação fica

| Log | O que tem | Como achar |
|---|---|---|
| `notice.log` | **O alerta** (tipo, mensagem, hashes no campo `sub`) | pelo nome do alerta ou pelos IPs |
| `conn.log` | A conexão: portas, duração, bytes enviados/recebidos | pelo `uid` do alerta |
| `http.log` | Host, **URL**, método, tamanho do upload | pelo `uid` ou pelos IPs |
| `files.log` | O arquivo transferido: tipo, tamanho, nome (se houver), md5/sha1/sha256 | pelo `uid` ou pelos IPs. **Não tem a URL**: buscar pelo endereço (ex.: `picture-stream`) não encontra nada |

O `uid` (começa com `C`) liga o alerta à conexão em todos os logs. O botão **Registros da conexão**, no próprio alerta da console, já junta conn, http e files por ele.

### Logs de horas anteriores

O `zeekctl` troca de arquivo **a cada hora**. Em `/opt/zeek/logs/current/` fica só a hora atual. O resto vai, compactado, para a pasta do dia:

```
/opt/zeek/logs/2026-12-09/files.13:00:00-14:00:00.log.gz
```

Por isso um alerta de manhã não aparece num `grep` em `current/`. Use `zcat`, e o `zeek-cut` para escolher as colunas (`-d` converte a data):

```
cd /opt/zeek/logs/2026-12-09

# 1. o alerta (anote o uid)
zcat notice.*.log.gz | grep Arquivo_Enviado_Internet

# 2. o arquivo: tipo, tamanho, hashes
zcat files.*.log.gz | zeek-cut -d ts uid id.orig_h id.resp_h source mime_type filename seen_bytes sha1 sha256 | grep <uid ou IP>

# 3. o upload HTTP: host, URL, método
zcat http.*.log.gz | zeek-cut -d ts uid id.orig_h id.resp_h id.resp_p method host uri request_body_len orig_mime_types | grep <uid ou IP>

# 4. a conexão
zcat conn.*.log.gz | zeek-cut -d ts uid id.orig_h id.resp_h id.resp_p proto service duration orig_bytes resp_bytes | grep <uid>
```

Para a hora atual, troque `zcat ... .log.gz` por `cat /opt/zeek/logs/current/<log>.log`.

### Ver o conteúdo

O botão **Pacotes** (precisa do `install-pcap.sh`) baixa o tráfego da conexão. Abra no Wireshark e use **Arquivo → Exportar objetos → HTTP** para extrair o que foi enviado. Os hashes do `files.log` podem ser consultados no VirusTotal.

### Roteiro rápido

1. **Quem é a máquina de origem?** Nome, dono, tipo de equipamento (estação, servidor, câmera, impressora).
2. **Para onde foi?** País e dono do IP de destino (o botão **Consultar** mostra).
3. **É esperado?** Backup, atualização, nuvem do fabricante de um aparelho → ajuste as exceções (abaixo) ou use **Não alertar mais…**.
4. **Não é esperado?** Abra uma investigação, extraia o conteúdo pelos pacotes e, se necessário, isole a máquina.

---

## Ajustes mais comuns

Edite `alertas.cfg` (pela console ou no servidor). Tire o `#` da linha e preencha:

```
Alertas::dns_internos            10.100.1.10,10.100.1.11
Alertas::servidores_email        10.100.1.20
Alertas::dhcp_servidores         10.100.1.1
Alertas::controladores_dominio   10.100.1.10,10.100.1.11
Alertas::hosts_admin             10.100.5.0/24
Alertas::hosts_backup            10.100.1.30/32
Alertas::ignorar_origens         10.100.1.50/32
Alertas::dominios_ignorados      suaempresa.com.br
Notice::ignored_types            Alertas::TLD_Suspeito,SSL::Invalid_Server_Cert
```

Os seus próprios indicadores (IP de um atacante, domínio de phishing que chegou por e-mail) vão em `intel/manual.dat`, separados por TAB:
```
203.0.113.66	Intel::ADDR	manual	IP do atacante do incidente de dezembro	T
```

As listas de ameaças são atualizadas a cada 6 horas. Para atualizar na hora: `sudo /opt/zeek/share/zeek/site/alertas/atualizar-intel.sh`
