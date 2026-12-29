##! Pacote de alertas da Zeek Console — tipos de alerta, configuração e utilidades.
##!
##! Tudo que é "option" pode ser alterado SEM reiniciar o Zeek, editando o
##! arquivo alertas.cfg (mesma pasta). Formato: Alertas::nome  valor
##! Conjuntos separados por vírgula. Ex.:
##!   Alertas::dns_internos   10.100.1.10,10.100.1.11

module Alertas;

export {
	redef enum Notice::Type += {
		# --- Exposição e protocolos inseguros
		Servico_Sensivel_Exposto,      ##< serviço sensível (RDP, SMB, banco...) acessado a partir da internet
		Credencial_Texto_Claro,        ##< login sem criptografia (HTTP Basic, FTP, POP3, Telnet)
		Telnet_Em_Uso,                 ##< sessão Telnet
		SMB1_Em_Uso,                   ##< SMBv1 (inseguro, explorado pelo EternalBlue/WannaCry)
		SNMP_Community_Padrao,         ##< SNMP com community "public"/"private"
		Porta_Nao_Padrao,              ##< SSH/RDP/FTP/Telnet/SOCKS em porta não usual
		IRC_Detectado,                 ##< IRC (canal clássico de botnets)
		# --- DNS
		DNS_Externo_Direto,            ##< host consultando DNS externo sem passar pelo DNS interno
		DNS_over_TLS,                  ##< DNS cifrado (porta 853) que contorna o DNS da empresa
		DNS_over_HTTPS,                ##< DNS cifrado via HTTPS que contorna o DNS da empresa
		DNS_Consulta_Longa,            ##< nome de domínio anormalmente longo (túnel/exfiltração)
		DNS_Tunel_Suspeito,            ##< muitos subdomínios únicos do mesmo domínio (túnel DNS)
		DNS_NXDOMAIN_Excessivo,        ##< muitas consultas a domínios inexistentes (malware com DGA)
		DNS_Dinamico,                  ##< domínio de DNS dinâmico (duckdns, no-ip...)
		TLD_Suspeito,                  ##< domínio de TLD muito usado por golpes/malware
		# --- Acesso remoto, C2 e exfiltração
		Acesso_Remoto,                 ##< ferramenta de acesso remoto (AnyDesk, TeamViewer...)
		Tunel_Reverso,                 ##< túnel reverso (ngrok, Cloudflare Tunnel...)
		Compartilhamento_Arquivos,     ##< serviço de envio de arquivos/pastebin
		Tor_Suspeito,                  ##< uso da rede Tor (porta típica, lista de nós ou certificado)
		BitTorrent_Uso,                ##< máquina interna usando BitTorrent (P2P)
		Mineracao_Cripto,              ##< pool de mineração de criptomoedas
		Conexao_Longa,                 ##< conexão com a internet aberta por muitas horas
		Upload_Grande,                 ##< envio muito grande para a internet em uma conexão
		Exfiltracao_Volume_Alto,       ##< volume total enviado à internet por um host muito alto
		SMTP_Direto_Externo,           ##< host que não é servidor de e-mail enviando SMTP para fora (spam/bot)
		ICMP_Tunel_Suspeito,           ##< ICMP com volume/tamanho anormal (túnel)
		Porta_Desconhecida,            ##< troca de dados numa porta fora da lista de portas conhecidas
		# --- Web
		User_Agent_Ferramenta_Ataque,  ##< ferramenta de ataque/varredura (sqlmap, nikto, nmap...)
		User_Agent_Suspeito,           ##< PowerShell, certutil, curl, python... saindo para a internet
		# --- Arquivos
		Executavel_Baixado,            ##< executável baixado da internet sem criptografia
		Executavel_Transferido_Interno,##< executável copiado entre máquinas internas (movimento lateral)
		Arquivo_Risco_Transferido,     ##< script/atalho/imagem de disco (.ps1, .hta, .lnk, .iso...)
		Arquivo_Enviado_Internet,      ##< arquivo enviado de dentro da rede para a internet sem criptografia
		Arquivo_Baixado_Internet,      ##< documento/arquivo compactado baixado da internet sem criptografia
		# --- Windows / Active Directory
		SMB_Compartilhamento_Admin,    ##< acesso a ADMIN$ / C$ (PsExec, movimento lateral)
		Servico_Remoto_Criado,         ##< serviço criado remotamente (PsExec e similares)
		Tarefa_Remota_Criada,          ##< tarefa agendada criada remotamente
		Execucao_Remota_WMI,           ##< execução remota via WMI
		DCSync_Suspeito,               ##< replicação do AD pedida por quem não é controlador (roubo de hashes)
		Kerberos_ForcaBruta,           ##< muitas senhas erradas no Kerberos
		Kerberos_Enumeracao_Usuarios,  ##< muitas consultas a usuários inexistentes
		Kerberoasting_Suspeito,        ##< muitos tickets de serviço com RC4 (roubo de senha de contas de serviço)
		NTLM_ForcaBruta,               ##< muitas falhas de autenticação NTLM
		RDP_ForcaBruta,                ##< muitas conexões RDP da mesma origem
		SSH_Login_Externo,             ##< login SSH bem-sucedido vindo da internet
		# --- Dispositivos
		DHCP_Servidor_Nao_Autorizado,  ##< servidor DHCP que não está na lista autorizada
		DHCP_Servidor_Detectado,       ##< servidor DHCP visto (use para preencher a lista)
		Dispositivo_Novo,              ##< MAC nunca visto antes pedindo IP (após o período de aprendizado)
	};

	# =====================================================================
	# Listas da sua rede (preencha no alertas.cfg)
	# =====================================================================
	## Servidores DNS internos (resolvem para os clientes).
	option dns_internos: set[addr] = {};
	## Servidores de e-mail autorizados a falar SMTP com a internet.
	option servidores_email: set[addr] = {};
	## Servidores DHCP autorizados. Vazio = apenas informa os servidores vistos.
	option dhcp_servidores: set[addr] = {};
	## Controladores de domínio (podem replicar o AD entre si).
	option controladores_dominio: set[addr] = {};
	## Estações/servidores de administração (podem usar ADMIN$, criar serviços remotos etc.).
	option hosts_admin: set[subnet] = {};
	## Servidores de backup/replicação (isentos dos alertas de volume).
	option hosts_backup: set[subnet] = {};
	## Origens que nunca geram alerta (ex.: scanner de vulnerabilidades autorizado).
	option ignorar_origens: set[subnet] = {};
	## Domínios (e subdomínios) que nunca geram alerta de domínio.
	option dominios_ignorados: set[string] = {};

	# =====================================================================
	# Limites
	# =====================================================================
	option portas_sensiveis: set[port] = {
		21/tcp, 22/tcp, 23/tcp, 135/tcp, 139/tcp, 445/tcp, 1433/tcp, 1521/tcp,
		2375/tcp, 3306/tcp, 3389/tcp, 5432/tcp, 5900/tcp, 5985/tcp, 5986/tcp,
		6379/tcp, 9200/tcp, 11211/tcp, 27017/tcp, 161/udp,
	};
	option portas_tor: set[port] = { 9001/tcp, 9030/tcp, 9050/tcp, 9051/tcp, 9150/tcp };
	option dns_tamanho_max: count = 100;          ##< caracteres no nome consultado
	option dns_rotulo_max: count = 52;            ##< caracteres em um único "pedaço" do nome
	option dns_subdominio_min: count = 20;        ##< tamanho mínimo do subdomínio para contar como possível túnel
	option dns_subdominios_limite: double = 300.0; ##< subdomínios únicos por host+domínio em 5 min
	option nxdomain_limite: double = 100.0;       ##< NXDOMAIN por host em 5 min
	option upload_conexao_bytes: count = 1073741824;   ##< 1 GB em uma conexão
	option upload_hora_bytes: double = 5368709120.0;   ##< 5 GB por host em 1 hora
	option conexao_longa: interval = 12hrs;
	option rdp_tentativas_limite: double = 30.0;  ##< conexões RDP por origem em 5 min
	option kerberos_falhas_limite: double = 20.0; ##< senhas erradas por origem em 5 min
	option kerberos_usuarios_limite: double = 20.0; ##< usuários inexistentes por origem em 5 min
	option kerberoast_servicos_limite: double = 5.0; ##< serviços distintos pedidos com RC4 em 5 min
	option ntlm_falhas_limite: double = 20.0;     ##< falhas NTLM por origem em 5 min
	option icmp_bytes_limite: count = 1048576;    ##< 1 MB enviado em uma "conexão" ICMP
	option aprendizado: interval = 7days;         ##< tempo para conhecer os dispositivos antes de alertar novos
	## Margem de erro das contagens de "quantos diferentes" (varreduras, túnel DNS...).
	## 0.05 = 5%. Margens menores gastam MUITO mais memória (0.01 usa ~20x mais).
	const margem_contagem = 0.05 &redef;

	# =====================================================================
	# Domínios por categoria (vale o domínio e qualquer subdomínio)
	# =====================================================================
	option dominios_doh: set[string] = {
		"dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one",
		"mozilla.cloudflare-dns.com", "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net",
		"doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.adguard.com",
		"dns.adguard-dns.com", "doh.mullvad.net", "dns.controld.com", "doh.dns.sb",
	};
	option dominios_ddns: set[string] = {
		"duckdns.org", "no-ip.com", "no-ip.org", "no-ip.biz", "noip.com", "ddns.net", "hopto.org",
		"zapto.org", "sytes.net", "servebeer.com", "serveftp.com", "servehttp.com", "myftp.biz",
		"myftp.org", "redirectme.net", "dynu.com", "dynu.net", "freedns.afraid.org", "afraid.org",
		"dyndns.org", "dynalias.com", "dnsalias.com", "changeip.com", "3utilities.com", "bounceme.net",
		"ddnsking.com", "gotdns.ch", "linkpc.net", "publicvm.com", "portmap.io", "portmap.host",
		"ydns.eu", "dynv6.net", "ddns.me", "mooo.com", "chickenkiller.com", "strangled.net",
	};
	option dominios_acesso_remoto: set[string] = {
		"anydesk.com", "net.anydesk.com", "teamviewer.com", "teamviewer.net", "screenconnect.com",
		"connectwise.com", "itsupport247.net", "splashtop.com", "rustdesk.com", "logmein.com",
		"logme.in", "gotoassist.com", "goto.com", "remotepc.com", "zoho.com.assist", "assist.zoho.com",
		"bomgar.com", "beyondtrustcloud.com", "dwservice.net", "supremocontrol.com", "ammyy.com",
		"remoteutilities.com", "meshcentral.com", "atera.com", "tacticalrmm.com", "parsec.app",
		"getscreen.me", "iperius.net", "aeroadmin.com", "ultraviewer.net", "level.io", "netsupportsoftware.com",
	};
	option dominios_tunel: set[string] = {
		"ngrok.io", "ngrok.com", "ngrok-free.app", "ngrok.app", "ngrok-free.dev", "trycloudflare.com",
		"loca.lt", "localtunnel.me", "serveo.net", "localhost.run", "lhr.life", "pagekite.me",
		"tunnelmole.net", "bore.pub", "playit.gg", "telebit.cloud", "localxpose.io", "pinggy.io",
		"devtunnels.ms", "zrok.io", "packetriot.net",
	};
	option dominios_compartilhamento: set[string] = {
		"mega.nz", "mega.io", "transfer.sh", "file.io", "gofile.io", "anonfiles.com", "pastebin.com",
		"paste.ee", "temp.sh", "catbox.moe", "litterbox.catbox.moe", "0x0.st", "uguu.se", "filebin.net",
		"wetransfer.com", "we.tl", "sendspace.com", "mediafire.com", "rapidgator.net", "bashupload.com",
		"oshi.at", "ufile.io", "pixeldrain.com", "anonymfile.com", "dpaste.org", "ghostbin.com",
		"hastebin.com", "rentry.co", "privatebin.net", "termbin.com", "files.catbox.moe", "tmpfiles.org",
	};
	option dominios_mineracao: set[string] = {
		"minexmr.com", "supportxmr.com", "moneroocean.stream", "nanopool.org", "2miners.com",
		"f2pool.com", "ethermine.org", "hashvault.pro", "xmrpool.eu", "c3pool.com", "herominers.com",
		"unmineable.com", "nicehash.com", "minergate.com", "viabtc.com", "antpool.com", "poolin.com",
		"kryptex.network", "zpool.ca", "zergpool.com", "mining-dutch.nl", "flockpool.com", "gulf.moneroocean.stream",
		"coinhive.com", "crypto-loot.org", "webminepool.com", "xmrig.com",
	};
	option tlds_suspeitos: set[string] = {
		"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work",
		"support", "rest", "fit", "loan", "racing", "download", "stream", "gdn", "men", "bid", "review",
		"cyou", "cfd", "sbs", "icu", "buzz", "monster", "quest", "bond", "lat", "beauty", "hair", "skin",
	};
	## Domínios de atualização de software (não geram "Executável baixado").
	option dominios_atualizacao: set[string] = {
		"windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "dl.delivery.mp.microsoft.com",
		"download.windowsupdate.com", "msedge.net", "officecdn.microsoft.com", "download.microsoft.com",
		"gvt1.com", "gvt2.com", "dl.google.com", "edgedl.me.gvt1.com", "mozilla.net", "download.mozilla.org",
		"adobe.com", "apple.com", "swcdn.apple.com", "dell.com", "hp.com", "lenovo.com", "nvidia.com",
		"intel.com", "amd.com", "steamcontent.com", "akamaized.net", "kaspersky-labs.com", "eset.com",
		"avast.com", "avg.com", "sophos.com", "trendmicro.com", "mcafee.com", "symantec.com", "bitdefender.com",
		"ubuntu.com", "debian.org", "centos.org", "fedoraproject.org",
	};
	## Trechos de URL que identificam atualização de SO/antivírus baixada por HTTP mesmo
	## quando o cabeçalho Host vem vazio (ex.: Windows Update/Defender via cache/Delivery Optimization).
	option caminhos_atualizacao: set[string] = {
		"/msdownload/", "/filestreamingservice/", "am_delta_patch", "am_base_patch", "mpam-", "nis_full",
	};
	## Domínios que fazem consultas DNS "estranhas" por natureza (antivírus, listas de bloqueio).
	option dns_ignorados_tunel: set[string] = {
		"in-addr.arpa", "ip6.arpa", "sophosxl.net", "mcafee.com", "eset.net", "e5.sk", "trendmicro.com",
		"spamhaus.org", "spamhaus.net", "barracudacentral.org", "spamcop.net", "surbl.org", "uribl.com",
		"sorbs.net", "mailspike.net", "senderscore.com", "cymru.com", "kaspersky-labs.com", "avast.com",
		"avg.com", "bitdefender.net", "dnswl.org", "abuseat.org", "msftncsi.com", "local", "lan",
		"internal", "home.arpa", "_tcp", "_udp", "akadns.net", "akamaiedge.net", "cloudfront.net",
		"amazonaws.com", "googleapis.com", "1e100.net", "microsoft.com", "windows.com", "office.com",
		"office365.com", "outlook.com", "live.com", "apple.com", "icloud.com",
	};

	# =====================================================================
	# Web e arquivos
	# =====================================================================
	option ua_ferramentas_ataque: pattern = /sqlmap|nikto|[Nn]map|masscan|zgrab|[Nn]uclei|gobuster|[Dd]ir[Bb]uster|dirb\/|[Ww][Pp][Ss]can|[Hh]ydra|[Aa]cunetix|[Oo]pen[Vv][Aa][Ss]|[Nn]essus|wfuzz|ffuf|feroxbuster|[Ww]hat[Ww]eb|[Mm]etasploit|commix|jaeles|[Ff]uzz [Ff]aster|[Nn]etsparker|[Ii]nvicti|[Aa]rachni|[Ss]kipfish|[Bb]urp[Ss]uite|[Ww]3af|[Zz][Gg]rab|[Cc]ensys[Ii]nspect|[Ss]hodan/;
	option ua_suspeitos: pattern = /[Pp]ower[Ss]hell|[Cc]ert[Uu]til|[Bb]its[Aa]dmin|[Mm]shta|[Ww][Ss]cript|[Cc][Ss]cript|python-requests|[Pp]ython-urllib|[Pp]ython\/[0-9]|curl\/|[Ww]get\/|Go-http-client|libwww-perl|[Ww]in[Hh]ttp|[Nn]im[ -]?[Hh]ttp|[Ii]nvoke-[Ww]eb[Rr]equest/;
	option mime_executaveis: set[string] = {
		"application/x-dosexec", "application/x-msdownload", "application/vnd.microsoft.portable-executable",
		"application/x-executable", "application/x-elf", "application/x-mach-o-executable",
		"application/x-msi", "application/x-ms-installer", "application/java-archive", "application/x-sharedlib",
	};
	option extensoes_risco: pattern = /\.([Pp][Ss]1|[Vv][Bb][Ss]|[Vv][Bb][Ee]|[Jj][Ss][Ee]?|[Ww][Ss][Ff]|[Hh][Tt][Aa]|[Bb][Aa][Tt]|[Cc][Mm][Dd]|[Ss][Cc][Rr]|[Ll][Nn][Kk]|[Ii][Ss][Oo]|[Ii][Mm][Gg]|[Vv][Hh][Dd][Xx]?|[Cc][Pp][Ll]|[Rr][Ee][Gg]|[Oo][Nn][Ee]|[Xx][Ll][Ll]|[Cc][Hh][Mm])$/;
	# =====================================================================
	# Portas desconhecidas
	# =====================================================================
	## Portas consideradas normais. Troca de dados fora delas gera Porta_Desconhecida.
	option portas_conhecidas: set[port] = {
		# TCP
		20/tcp, 21/tcp, 22/tcp, 23/tcp, 25/tcp, 53/tcp, 80/tcp, 88/tcp, 110/tcp, 111/tcp, 119/tcp,
		135/tcp, 139/tcp, 143/tcp, 389/tcp, 443/tcp, 445/tcp, 464/tcp, 465/tcp, 514/tcp, 515/tcp,
		587/tcp, 593/tcp, 631/tcp, 636/tcp, 853/tcp, 873/tcp, 989/tcp, 990/tcp, 993/tcp, 995/tcp,
		1080/tcp, 1194/tcp, 1433/tcp, 1521/tcp, 1723/tcp, 1883/tcp, 2049/tcp, 3128/tcp, 3268/tcp,
		3269/tcp, 3306/tcp, 3389/tcp, 5060/tcp, 5061/tcp, 5222/tcp, 5223/tcp, 5228/tcp, 5432/tcp,
		5671/tcp, 5672/tcp, 5900/tcp, 5938/tcp, 5985/tcp, 5986/tcp, 6379/tcp, 7680/tcp, 8000/tcp,
		8008/tcp, 8080/tcp, 8081/tcp, 8443/tcp, 8883/tcp, 8888/tcp, 9000/tcp, 9090/tcp, 9100/tcp,
		9200/tcp, 9418/tcp, 9443/tcp, 10443/tcp, 27017/tcp,
		# UDP
		53/udp, 67/udp, 68/udp, 69/udp, 88/udp, 123/udp, 137/udp, 138/udp, 161/udp, 162/udp,
		389/udp, 443/udp, 464/udp, 500/udp, 514/udp, 546/udp, 547/udp, 1194/udp, 1812/udp,
		1813/udp, 1900/udp, 3478/udp, 3479/udp, 3480/udp, 3481/udp, 4500/udp, 5004/udp, 5005/udp,
		5060/udp, 5353/udp, 5355/udp, 8801/udp, 8802/udp, 8803/udp, 8804/udp, 8805/udp, 8806/udp,
		8807/udp, 8808/udp, 8809/udp, 8810/udp, 19302/udp, 19303/udp, 19304/udp, 19305/udp,
		19306/udp, 19307/udp, 19308/udp, 19309/udp, 51820/udp,
	};
	## "perimetro": só conexões entre a rede interna e a internet. "todos": inclui interno-interno.
	option porta_desconhecida_escopo: string = "perimetro";
	## Mínimo de bytes trocados (somando os dois lados) para alertar. Os dois lados precisam ter enviado dados.
	option porta_desconhecida_bytes: count = 1024;
	## Protocolos que podem usar qualquer porta sem alertar (chamadas de vídeo/voz).
	option servicos_qualquer_porta: set[string] = { "dtls", "quic", "stun", "rtp", "ntp", "dhcp", "dns", "netbios", "mdns", "llmnr", "ftp-data" };
	## Ignora UDP entre duas portas altas (≥ 49152): chamadas ponto a ponto (Teams, WhatsApp, Meet).
	option ignorar_udp_efemero: bool = T;

	# =====================================================================
	# Transferência de arquivos (protocolos sem criptografia)
	# =====================================================================
	## Tamanho mínimo de arquivo enviado para a internet que gera alerta.
	option arquivo_envio_min_bytes: count = 1024;
	## Tipos que não contam como "arquivo enviado" (formulários, JSON, verificações de certificado).
	option mime_envio_ignorar: set[string] = {
		"text/plain", "text/html", "text/xml", "application/json", "application/xml",
		"application/x-www-form-urlencoded", "application/ocsp-request", "application/ocsp-response",
		"application/pkix-cert", "application/pkix-crl", "application/x-x509-ca-cert",
	};
	## Documentos e arquivos compactados (geram Arquivo_Baixado_Internet).
	option mime_documentos: set[string] = {
		"application/zip", "application/x-zip-compressed", "application/x-rar", "application/vnd.rar",
		"application/x-rar-compressed", "application/x-7z-compressed", "application/gzip", "application/x-gzip",
		"application/x-tar", "application/x-bzip2", "application/x-xz", "application/pdf", "application/msword",
		"application/vnd.ms-excel", "application/vnd.ms-powerpoint", "application/x-ole-storage",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"application/vnd.openxmlformats-officedocument.presentationml.presentation",
		"application/vnd.oasis.opendocument.text", "application/vnd.oasis.opendocument.spreadsheet",
		"application/x-iso9660-image", "application/rtf", "text/rtf", "application/x-cab",
		"application/vnd.ms-cab-compressed",
	};

	option snmp_communities_padrao: set[string] = { "public", "private", "cisco", "community", "admin", "manager", "secret" };

	# =====================================================================
	# Severidade e categoria de cada alerta (gravadas no notice.log)
	# =====================================================================
	type Classe: record {
		severidade: string;   ##< critica | alta | media | baixa
		categoria: string;
	};
	global classes: table[string] of Classe &redef;

	## Utilidades usadas pelas regras.
	global dominio_base: function(d: string): string;
	global dominio_em: function(d: string, lista: set[string]): bool;
	global interno: function(a: addr): bool;
	global externo: function(a: addr): bool;
}

redef record Notice::Info += {
	severidade: string &log &optional;
	categoria:  string &log &optional;
};

# Traceroute::Detected é só ruído: Windows/Office fazem ICMP de conectividade a O365/Google/CDN,
# e o detector lê isso como traceroute. Baixo valor de segurança -> ignorado por padrão.
@load policy/misc/detect-traceroute
redef Notice::ignored_types += { Traceroute::Detected };

redef Config::config_files += { @DIR + "/alertas.cfg" };

redef classes += {
	# Exposição
	["Alertas::Servico_Sensivel_Exposto"]       = [$severidade="alta",    $categoria="exposicao"],
	["Alertas::Credencial_Texto_Claro"]         = [$severidade="media",   $categoria="credenciais"],
	["Alertas::Telnet_Em_Uso"]                  = [$severidade="media",   $categoria="protocolo-inseguro"],
	["Alertas::SMB1_Em_Uso"]                    = [$severidade="media",   $categoria="protocolo-inseguro"],
	["Alertas::SNMP_Community_Padrao"]          = [$severidade="media",   $categoria="protocolo-inseguro"],
	["Alertas::Porta_Nao_Padrao"]               = [$severidade="media",   $categoria="evasao"],
	["Alertas::IRC_Detectado"]                  = [$severidade="alta",    $categoria="c2"],
	# DNS
	["Alertas::DNS_Externo_Direto"]             = [$severidade="baixa",   $categoria="dns"],
	["Alertas::DNS_over_TLS"]                   = [$severidade="media",   $categoria="dns"],
	["Alertas::DNS_over_HTTPS"]                 = [$severidade="baixa",   $categoria="dns"],
	["Alertas::DNS_Consulta_Longa"]             = [$severidade="media",   $categoria="dns"],
	["Alertas::DNS_Tunel_Suspeito"]             = [$severidade="alta",    $categoria="exfiltracao"],
	["Alertas::DNS_NXDOMAIN_Excessivo"]         = [$severidade="media",   $categoria="malware"],
	["Alertas::DNS_Dinamico"]                   = [$severidade="media",   $categoria="c2"],
	["Alertas::TLD_Suspeito"]                   = [$severidade="baixa",   $categoria="dns"],
	# Acesso remoto, C2, exfiltração
	["Alertas::Acesso_Remoto"]                  = [$severidade="media",   $categoria="acesso-remoto"],
	["Alertas::Tunel_Reverso"]                  = [$severidade="alta",    $categoria="acesso-remoto"],
	["Alertas::Compartilhamento_Arquivos"]      = [$severidade="baixa",   $categoria="exfiltracao"],
	["Alertas::Tor_Suspeito"]                   = [$severidade="alta",    $categoria="evasao"],
	["Alertas::BitTorrent_Uso"]                 = [$severidade="media",   $categoria="exfiltracao"],
	["Alertas::Mineracao_Cripto"]               = [$severidade="alta",    $categoria="malware"],
	["Alertas::Conexao_Longa"]                  = [$severidade="baixa",   $categoria="c2"],
	["Alertas::Upload_Grande"]                  = [$severidade="alta",    $categoria="exfiltracao"],
	["Alertas::Exfiltracao_Volume_Alto"]        = [$severidade="alta",    $categoria="exfiltracao"],
	["Alertas::SMTP_Direto_Externo"]            = [$severidade="media",   $categoria="malware"],
	["Alertas::ICMP_Tunel_Suspeito"]            = [$severidade="media",   $categoria="exfiltracao"],
	["Alertas::Porta_Desconhecida"]             = [$severidade="media",   $categoria="porta-desconhecida"],
	# Web
	["Alertas::User_Agent_Ferramenta_Ataque"]   = [$severidade="alta",    $categoria="ataque-web"],
	["Alertas::User_Agent_Suspeito"]            = [$severidade="baixa",   $categoria="execucao"],
	# Arquivos
	["Alertas::Executavel_Baixado"]             = [$severidade="media",   $categoria="arquivos"],
	["Alertas::Executavel_Transferido_Interno"] = [$severidade="media",   $categoria="movimento-lateral"],
	["Alertas::Arquivo_Risco_Transferido"]      = [$severidade="media",   $categoria="arquivos"],
	["Alertas::Arquivo_Enviado_Internet"]       = [$severidade="media",   $categoria="exfiltracao"],
	["Alertas::Arquivo_Baixado_Internet"]       = [$severidade="baixa",   $categoria="arquivos"],
	# Windows / AD
	["Alertas::SMB_Compartilhamento_Admin"]     = [$severidade="media",   $categoria="movimento-lateral"],
	["Alertas::Servico_Remoto_Criado"]          = [$severidade="alta",    $categoria="movimento-lateral"],
	["Alertas::Tarefa_Remota_Criada"]           = [$severidade="alta",    $categoria="movimento-lateral"],
	["Alertas::Execucao_Remota_WMI"]            = [$severidade="alta",    $categoria="movimento-lateral"],
	["Alertas::DCSync_Suspeito"]                = [$severidade="critica", $categoria="credenciais"],
	["Alertas::Kerberos_ForcaBruta"]            = [$severidade="alta",    $categoria="credenciais"],
	["Alertas::Kerberos_Enumeracao_Usuarios"]   = [$severidade="media",   $categoria="reconhecimento"],
	["Alertas::Kerberoasting_Suspeito"]         = [$severidade="alta",    $categoria="credenciais"],
	["Alertas::NTLM_ForcaBruta"]                = [$severidade="alta",    $categoria="credenciais"],
	["Alertas::RDP_ForcaBruta"]                 = [$severidade="alta",    $categoria="credenciais"],
	["Alertas::SSH_Login_Externo"]              = [$severidade="alta",    $categoria="exposicao"],
	# Dispositivos
	["Alertas::DHCP_Servidor_Nao_Autorizado"]   = [$severidade="alta",    $categoria="rede"],
	["Alertas::DHCP_Servidor_Detectado"]        = [$severidade="baixa",   $categoria="rede"],
	["Alertas::Dispositivo_Novo"]               = [$severidade="baixa",   $categoria="inventario"],
	# Alertas nativos do Zeek e de pacotes
	["Intel::Notice"]                           = [$severidade="alta",    $categoria="ameaca-conhecida"],
	["TeamCymruMalwareHashRegistry::Match"]     = [$severidade="critica", $categoria="malware"],
	["Signatures::Sensitive_Signature"]         = [$severidade="alta",    $categoria="assinatura"],
	["Signatures::Multiple_Signatures"]         = [$severidade="alta",    $categoria="assinatura"],
	["Signatures::Multiple_Sig_Responders"]     = [$severidade="alta",    $categoria="assinatura"],
	["Scan::Address_Scan"]                      = [$severidade="media",   $categoria="reconhecimento"],
	["Scan::Port_Scan"]                         = [$severidade="media",   $categoria="reconhecimento"],
	["Scan::Random_Scan"]                       = [$severidade="media",   $categoria="reconhecimento"],
	["Traceroute::Detected"]                    = [$severidade="baixa",   $categoria="reconhecimento"],
	["SSH::Password_Guessing"]                  = [$severidade="alta",    $categoria="credenciais"],
	["SSH::Login_By_Password_Guesser"]          = [$severidade="critica", $categoria="credenciais"],
	["SSH::Interesting_Hostname_Login"]         = [$severidade="media",   $categoria="exposicao"],
	["FTP::Bruteforcing"]                       = [$severidade="alta",    $categoria="credenciais"],
	["FTP::Site_Exec_Success"]                  = [$severidade="alta",    $categoria="execucao"],
	["HTTP::SQL_Injection_Attacker"]            = [$severidade="alta",    $categoria="ataque-web"],
	["HTTP::SQL_Injection_Victim"]              = [$severidade="alta",    $categoria="ataque-web"],
	["DNS::External_Name"]                      = [$severidade="media",   $categoria="dns"],
	["SSL::Invalid_Server_Cert"]                = [$severidade="baixa",   $categoria="tls"],
	["SSL::Certificate_Expired"]                = [$severidade="media",   $categoria="tls"],
	["SSL::Certificate_Expires_Soon"]           = [$severidade="baixa",   $categoria="tls"],
	["SSL::Certificate_Not_Valid_Yet"]          = [$severidade="baixa",   $categoria="tls"],
	["SSL::Weak_Key"]                           = [$severidade="baixa",   $categoria="tls"],
	["SSL::Old_Version"]                        = [$severidade="baixa",   $categoria="tls"],
	["SSL::Weak_Cipher"]                        = [$severidade="baixa",   $categoria="tls"],
	["Heartbleed::SSL_Heartbeat_Attack"]        = [$severidade="alta",    $categoria="ataque"],
	["Heartbleed::SSL_Heartbeat_Attack_Success"]= [$severidade="critica", $categoria="ataque"],
	["Heartbleed::SSL_Heartbeat_Odd_Length"]    = [$severidade="media",   $categoria="ataque"],
	["Heartbleed::SSL_Heartbeat_Many_Requests"] = [$severidade="media",   $categoria="ataque"],
	["SMTP::Blocklist_Error_Message"]           = [$severidade="media",   $categoria="email"],
	["SMTP::Blocklist_Blocked_Host"]            = [$severidade="media",   $categoria="email"],
	["SMTP::Suspicious_Origination"]            = [$severidade="media",   $categoria="email"],
	["Software::Vulnerable_Version"]            = [$severidade="alta",    $categoria="vulnerabilidade"],
	["Software::Software_Version_Change"]       = [$severidade="baixa",   $categoria="inventario"],
	["CaptureLoss::Too_Much_Loss"]              = [$severidade="media",   $categoria="sensor"],
	["CaptureLoss::Too_Little_Traffic"]         = [$severidade="media",   $categoria="sensor"],
	["PacketFilter::Dropped_Packets"]           = [$severidade="media",   $categoria="sensor"],
	["Weird::Activity"]                         = [$severidade="baixa",   $categoria="anomalia"],
};

# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
const sld_compostos: set[string] = {
	"com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "art.br", "blog.br", "eco.br", "ind.br",
	"inf.br", "jus.br", "leg.br", "mp.br", "app.br", "dev.br", "tec.br", "srv.br", "co.uk", "org.uk",
	"ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.ar", "com.mx", "com.co",
	"com.pe", "com.cn", "com.tr", "co.za", "co.in", "com.pt", "com.es", "co.kr",
};

function dominio_base(d: string): string
	{
	local p = split_string(to_lower(d), /\./);
	local n = |p|;
	if ( n <= 2 )
		return to_lower(d);
	local dois = p[n-2] + "." + p[n-1];
	if ( dois in sld_compostos )
		return p[n-3] + "." + dois;
	return dois;
	}

## Verdadeiro se o domínio d (ou um domínio "pai" dele) está na lista.
function dominio_em(d: string, lista: set[string]): bool
	{
	if ( |lista| == 0 )
		return F;
	local p = split_string(to_lower(d), /\./);
	local n = |p|;
	local suf = "";
	local i = n;
	while ( i > 0 )
		{
		--i;
		suf = ( suf == "" ) ? p[i] : p[i] + "." + suf;
		if ( suf in lista )
			return T;
		}
	return F;
	}

function interno(a: addr): bool
	{
	return Site::is_local_addr(a);
	}

function externo(a: addr): bool
	{
	return ! Site::is_local_addr(a) && ! Site::is_private_addr(a);
	}

# Severidade/categoria e lista de origens ignoradas (vale para todos os alertas).
hook Notice::policy(n: Notice::Info) &priority=-5
	{
	local k = cat(n$note);
	if ( ! n?$severidade )
		n$severidade = k in classes ? classes[k]$severidade : "media";
	if ( ! n?$categoria )
		n$categoria = k in classes ? classes[k]$categoria : "outros";

	if ( n?$src && n$src in ignorar_origens )
		delete n$actions[Notice::ACTION_LOG];
	}
