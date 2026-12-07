##! Regras de protocolos: User-Agent, credenciais sem criptografia, SNMP, SMBv1, SSH.

module Alertas;

# ---------------------------------------------------------------- HTTP
event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string)
	{
	if ( ! is_orig )
		return;
	local o = c$id$orig_h;
	local r = c$id$resp_h;

	if ( name == "USER-AGENT" )
		{
		if ( ua_ferramentas_ataque in value )
			NOTICE([$note=User_Agent_Ferramenta_Ataque, $conn=c, $sub=value,
			        $msg=fmt("%s usou ferramenta de ataque/varredura contra %s: %s", o, r, value),
			        $identifier=cat(o, r), $suppress_for=1hr]);
		else if ( interno(o) && externo(r) && ua_suspeitos in value )
			NOTICE([$note=User_Agent_Suspeito, $conn=c, $sub=value,
			        $msg=fmt("%s acessou %s com User-Agent de script/linha de comando: %s", o, r, value),
			        $identifier=cat(o, value), $suppress_for=1day]);
		}
	else if ( name == "AUTHORIZATION" && /^[Bb][Aa][Ss][Ii][Cc] / in value )
		{
		# o Zeek já extraiu o usuário (a senha só é guardada se HTTP::default_capture_password = T)
		local usuario = ( c?$http && c$http?$username ) ? c$http$username : "?";
		NOTICE([$note=Credencial_Texto_Claro, $conn=c, $sub=fmt("HTTP Basic, usuário %s", usuario),
		        $msg=fmt("%s enviou usuário e senha sem criptografia (HTTP Basic) para %s — usuário: %s", o, r, usuario),
		        $identifier=cat(o, r, "http", usuario), $suppress_for=1day]);
		}
	}

# ---------------------------------------------------------------- FTP / POP3 / Telnet
const usuarios_anonimos: set[string] = { "anonymous", "ftp", "guest", "" };

event ftp_request(c: connection, command: string, arg: string)
	{
	if ( command != "PASS" )
		return;
	local user = ( c?$ftp && c$ftp?$user ) ? to_lower(c$ftp$user) : "";
	if ( user in usuarios_anonimos )
		return;
	NOTICE([$note=Credencial_Texto_Claro, $conn=c, $sub="FTP",
	        $msg=fmt("%s fez login FTP sem criptografia em %s (usuário %s)", c$id$orig_h, c$id$resp_h, user),
	        $identifier=cat(c$id$orig_h, c$id$resp_h, "ftp"), $suppress_for=1day]);
	}

event pop3_request(c: connection, is_orig: bool, command: string, arg: string)
	{
	if ( to_upper(command) !in set("PASS", "APOP") )
		return;
	NOTICE([$note=Credencial_Texto_Claro, $conn=c, $sub="POP3",
	        $msg=fmt("%s fez login POP3 sem criptografia em %s", c$id$orig_h, c$id$resp_h),
	        $identifier=cat(c$id$orig_h, c$id$resp_h, "pop3"), $suppress_for=1day]);
	}

event login_success(c: connection, user: string, client_user: string, password: string, line: string)
	{
	NOTICE([$note=Credencial_Texto_Claro, $conn=c, $sub="Telnet/rlogin",
	        $msg=fmt("%s fez login por Telnet/rlogin em %s (usuário %s)", c$id$orig_h, c$id$resp_h, user),
	        $identifier=cat(c$id$orig_h, c$id$resp_h, "login"), $suppress_for=1day]);
	}

# ---------------------------------------------------------------- SNMP
event SNMP::log_snmp(rec: SNMP::Info)
	{
	if ( ! rec?$community || to_lower(rec$community) !in snmp_communities_padrao )
		return;
	NOTICE([$note=SNMP_Community_Padrao, $id=rec$id, $uid=rec$uid, $sub=rec$community,
	        $msg=fmt("%s usa SNMP %s com a community padrão \"%s\" (consulta de %s)",
	                 rec$id$resp_h, rec?$version ? rec$version : "", rec$community, rec$id$orig_h),
	        $identifier=cat(rec$id$resp_h), $suppress_for=1day]);
	}

# ---------------------------------------------------------------- SMBv1
global smb1_vistos: set[addr, addr] &create_expire=1day;

# Clientes Windows abrem a negociação com uma mensagem SMBv1 e passam para SMBv2;
# só é SMBv1 "de verdade" quando o SERVIDOR responde em SMBv1.
event smb1_message(c: connection, hdr: SMB1::Header, is_orig: bool)
	{
	if ( is_orig || [c$id$orig_h, c$id$resp_h] in smb1_vistos )
		return;
	add smb1_vistos[c$id$orig_h, c$id$resp_h];
	NOTICE([$note=SMB1_Em_Uso, $conn=c,
	        $msg=fmt("Servidor %s respondeu em SMBv1 para %s (protocolo obsoleto e vulnerável)", c$id$resp_h, c$id$orig_h),
	        $identifier=cat(c$id$orig_h, c$id$resp_h), $suppress_for=1day]);
	}

# ---------------------------------------------------------------- SSH
event SSH::log_ssh(rec: SSH::Info)
	{
	if ( rec?$auth_success && rec$auth_success && externo(rec$id$orig_h) && interno(rec$id$resp_h) )
		NOTICE([$note=SSH_Login_Externo, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("Login SSH bem-sucedido em %s a partir da internet (%s)", rec$id$resp_h, rec$id$orig_h),
		        $identifier=cat(rec$id$orig_h, rec$id$resp_h), $suppress_for=1day]);
	}
