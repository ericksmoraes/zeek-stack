##! Regras baseadas nas conexões (conn.log): exposição, protocolos inseguros,
##! portas não usuais, exfiltração, força bruta de RDP, DNS externo, Tor, ICMP.

@load base/frameworks/sumstats

module Alertas;

const estados_estabelecidos: set[string] = { "SF", "S1", "S2", "S3", "RSTO", "RSTR" };

## Serviço -> portas esperadas. Fora delas gera Porta_Nao_Padrao.
const portas_esperadas: table[string] of set[port] = {
	["ssh"]    = set(22/tcp),
	["rdp"]    = set(3389/tcp),
	["ftp"]    = set(21/tcp),
	["telnet"] = set(23/tcp),
};

function estabelecida(rec: Conn::Info): bool
	{
	return rec?$conn_state && rec$conn_state in estados_estabelecidos;
	}

function tem_servico(rec: Conn::Info, s: string): bool
	{
	if ( ! rec?$service )
		return F;
	for ( _, x in split_string(rec$service, /,/) )
		if ( x == s )
			return T;
	return F;
	}

event zeek_init()
	{
	# Volume enviado à internet por host em 1 hora
	SumStats::create([$name="alertas-exfil",
	                  $epoch=1hr,
	                  $reducers=set(SumStats::Reducer($stream="alertas.exfil", $apply=set(SumStats::SUM))),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.exfil"]$sum / upload_hora_bytes; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      NOTICE([$note=Exfiltracao_Volume_Alto, $src=key$host,
	                              $msg=fmt("%s enviou %.1f GB para a internet em menos de 1 hora",
	                                       key$host, result["alertas.exfil"]$sum / 1073741824.0),
	                              $identifier=cat(key$host), $suppress_for=6hrs]);
	                      }]);

	# Tentativas de RDP por origem em 5 minutos
	SumStats::create([$name="alertas-rdp",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.rdp", $apply=set(SumStats::SUM, SumStats::HLL_UNIQUE), $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.rdp"]$sum / rdp_tentativas_limite; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local r = result["alertas.rdp"];
	                      if ( r$hll_unique > 5 )
	                          return;   # muitos destinos = varredura (Varredura_Horizontal), não força bruta
	                      NOTICE([$note=RDP_ForcaBruta, $src=key$host,
	                              $msg=fmt("%s fez %.0f conexões RDP em 5 min (%d destino(s))",
	                                       key$host, r$sum, r$hll_unique),
	                              $identifier=cat(key$host), $suppress_for=1hr]);
	                      }]);
	}

event Conn::log_conn(rec: Conn::Info)
	{
	local o = rec$id$orig_h;
	local r = rec$id$resp_h;
	local p = rec$id$resp_p;
	local ok = estabelecida(rec);
	local ob = rec?$orig_bytes ? rec$orig_bytes : 0;
	local rb = rec?$resp_bytes ? rec$resp_bytes : 0;

	# --- Serviço sensível acessado a partir da internet
	if ( externo(o) && interno(r) && p in portas_sensiveis && ok && rb > 0 )
		NOTICE([$note=Servico_Sensivel_Exposto, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("%s (internet) acessou %s na porta %s", o, r, p),
		        $identifier=cat(r, p), $suppress_for=1day]);

	# --- Telnet
	if ( ok && (p == 23/tcp || tem_servico(rec, "telnet")) )
		NOTICE([$note=Telnet_Em_Uso, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("Sessão Telnet (sem criptografia) de %s para %s", o, r),
		        $identifier=cat(o, r), $suppress_for=1day]);

	# --- IRC
	if ( tem_servico(rec, "irc") )
		NOTICE([$note=IRC_Detectado, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("Conexão IRC de %s para %s:%s", o, r, p),
		        $identifier=cat(o, r), $suppress_for=1day]);

	# --- Protocolo em porta não usual
	for ( s, esperadas in portas_esperadas )
		if ( tem_servico(rec, s) && p !in esperadas )
			NOTICE([$note=Porta_Nao_Padrao, $id=rec$id, $uid=rec$uid,
			        $msg=fmt("%s na porta %s (%s -> %s)", to_upper(s), p, o, r),
			        $identifier=cat(r, p, s), $suppress_for=1day]);
	if ( tem_servico(rec, "socks") && (externo(o) || externo(r)) )
		NOTICE([$note=Porta_Nao_Padrao, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("Proxy SOCKS entre %s e %s:%s", o, r, p),
		        $identifier=cat(o, r, "socks"), $suppress_for=1day]);

	# --- DNS que não passa pelo DNS interno
	if ( interno(o) && externo(r) && o !in dns_internos && ok )
		{
		if ( p == 53/udp || p == 53/tcp )
			NOTICE([$note=DNS_Externo_Direto, $id=rec$id, $uid=rec$uid,
			        $msg=fmt("%s consulta o DNS externo %s diretamente", o, r),
			        $identifier=cat(o), $suppress_for=1day]);
		if ( p == 853/tcp )
			NOTICE([$note=DNS_over_TLS, $id=rec$id, $uid=rec$uid,
			        $msg=fmt("%s usa DNS cifrado (DoT) com %s", o, r),
			        $identifier=cat(o), $suppress_for=1day]);
		}

	# --- SMTP direto para a internet
	if ( interno(o) && externo(r) && p == 25/tcp && o !in servidores_email && ok )
		NOTICE([$note=SMTP_Direto_Externo, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("%s envia SMTP direto para %s (não é servidor de e-mail)", o, r),
		        $identifier=cat(o), $suppress_for=1day]);

	# --- Tor
	if ( interno(o) && externo(r) && p in portas_tor && ok )
		NOTICE([$note=Tor_Suspeito, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("%s conectou em %s:%s (porta da rede Tor)", o, r, p),
		        $identifier=cat(o), $suppress_for=1day]);

	# --- ICMP com volume/tamanho anormal
	if ( rec$proto == icmp && ob > icmp_bytes_limite && rec?$orig_pkts && rec$orig_pkts > 0
	     && ob / rec$orig_pkts > 500 )
		NOTICE([$note=ICMP_Tunel_Suspeito, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("%s enviou %d KB por ICMP para %s (média de %d bytes por pacote)",
		                 o, ob / 1024, r, ob / rec$orig_pkts),
		        $identifier=cat(o, r), $suppress_for=6hrs]);

	# --- Conexão longa com a internet
	if ( rec?$duration && rec$duration > conexao_longa && interno(o) && externo(r) )
		NOTICE([$note=Conexao_Longa, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("Conexão de %s para %s:%s ficou aberta por %.1f horas",
		                 o, r, p, interval_to_double(rec$duration) / 3600.0),
		        $identifier=cat(o, r, p), $suppress_for=1day]);

	# --- Volume enviado para a internet
	if ( interno(o) && externo(r) && o !in hosts_backup )
		{
		if ( ob > upload_conexao_bytes )
			NOTICE([$note=Upload_Grande, $id=rec$id, $uid=rec$uid,
			        $msg=fmt("%s enviou %.2f GB para %s:%s em uma única conexão",
			                 o, ob / 1073741824.0, r, p),
			        $identifier=cat(o, r), $suppress_for=6hrs]);
		if ( ob > 0 )
			SumStats::observe("alertas.exfil", [$host=o], [$num=ob]);
		}

	# --- Troca de dados em porta desconhecida
	# (Tor, IRC, SOCKS e SSH/RDP/FTP/Telnet em porta estranha já têm alerta próprio)
	if ( ok && ob > 0 && rb > 0 && ob + rb >= porta_desconhecida_bytes && p !in portas_conhecidas
	     && p !in portas_tor && ! tem_servico(rec, "irc") && ! tem_servico(rec, "socks")
	     && ! tem_servico(rec, "ssh") && ! tem_servico(rec, "rdp") && ! tem_servico(rec, "ftp")
	     && ! tem_servico(rec, "telnet") )
		{
		local perimetro = (interno(o) && externo(r)) || (externo(o) && interno(r));
		local dentro = interno(o) && interno(r);
		local servico_ok = F;
		if ( rec?$service )
			for ( _, sv in split_string(rec$service, /,/) )
				if ( sv in servicos_qualquer_porta )
					servico_ok = T;
		local p2p = ignorar_udp_efemero && rec$proto == udp
		            && port_to_count(p) >= 49152 && port_to_count(rec$id$orig_p) >= 49152;
		if ( (perimetro || (dentro && porta_desconhecida_escopo == "todos")) && ! servico_ok && ! p2p )
			{
			local proto_visto = rec?$service ? fmt("protocolo %s", rec$service) : "protocolo não identificado";
			NOTICE([$note=Porta_Desconhecida, $id=rec$id, $uid=rec$uid, $sub=proto_visto,
			        $msg=fmt("%s trocou dados com %s na porta %s (%s, enviou %d bytes, recebeu %d bytes)",
			                 o, r, p, proto_visto, ob, rb),
			        $identifier=cat(o, r, p), $suppress_for=1day]);
			}
		}

	# --- RDP (força bruta)
	if ( p == 3389/tcp || tem_servico(rec, "rdp") )
		SumStats::observe("alertas.rdp", [$host=o], [$num=1, $str=cat(r)]);
	}
