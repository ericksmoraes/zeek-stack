##! BitTorrent (P2P) e rede Tor usados por máquinas internas.
##!
##! BitTorrent: três sinais independentes, para pegar também o tráfego cifrado
##!   * abertura da conexão entre clientes ("\x13BitTorrent protocol"), por assinatura;
##!   * rede DHT (descoberta de outros clientes, em UDP), por assinatura;
##!   * trackers: protocolo UDP de tracker (assinatura) e anúncio HTTP (/announce?info_hash=...).
##! Tor: lista de todos os nós ativos (tor-relay, em ameacas.dat, sem alerta genérico de intel)
##!   e o certificado TLS característico dos nós (nomes aleatórios www.xxxx.net / www.yyyy.com).
##!   As portas típicas (9001, 9030...) continuam em rede.zeek.

@load base/frameworks/signatures
@load frameworks/intel/seen

module Alertas;

redef Signatures::actions += {
	["alertas-bittorrent-handshake"]   = Signatures::SIG_IGNORE,
	["alertas-bittorrent-dht"]         = Signatures::SIG_IGNORE,
	["alertas-bittorrent-udp-tracker"] = Signatures::SIG_IGNORE,
};

const sinais_bittorrent: table[string] of string = {
	["alertas-bittorrent-handshake"]   = "conexão entre clientes BitTorrent",
	["alertas-bittorrent-dht"]         = "rede DHT do BitTorrent",
	["alertas-bittorrent-udp-tracker"] = "tracker UDP do BitTorrent",
};

function alerta_bittorrent(c: connection, como: string)
	{
	local o = c$id$orig_h;
	local r = c$id$resp_h;
	# quem está dentro da rede é a máquina que usa o BitTorrent
	local m = interno(o) ? o : ( interno(r) ? r : 0.0.0.0 );
	if ( m == 0.0.0.0 )
		return;
	local outro = ( m == o ) ? r : o;
	NOTICE([$note=BitTorrent_Uso, $conn=c, $src=m,
	        $msg=fmt("%s usa BitTorrent (%s com %s)", m, como, outro),
	        $sub=como, $identifier=cat(m), $suppress_for=1day]);
	}

event signature_match(state: signature_state, msg: string, data: string)
	{
	if ( state$sig_id in sinais_bittorrent )
		alerta_bittorrent(state$conn, sinais_bittorrent[state$sig_id]);
	}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
	{
	if ( /[?&]info_hash=/ in original_URI && /[?&]peer_id=/ in original_URI )
		alerta_bittorrent(c, "anúncio a tracker HTTP");
	}

# --- Tor: nó da rede (lista completa de relays) ---------------------------------
event Intel::match(s: Intel::Seen, items: set[Intel::Item])
	{
	if ( ! s?$conn )
		return;
	for ( it in items )
		{
		if ( ! it$meta?$source || it$meta$source != "tor-relay" )
			next;
		local c = s$conn;
		if ( ! interno(c$id$orig_h) || ! externo(c$id$resp_h) )
			return;   # só máquina interna indo até a rede Tor
		NOTICE([$note=Tor_Suspeito, $conn=c,
		        $msg=fmt("%s conectou em %s:%s, nó da rede Tor", c$id$orig_h, c$id$resp_h, c$id$resp_p),
		        $sub="nó da rede Tor (lista de relays)",
		        $identifier=cat(c$id$orig_h), $suppress_for=1day]);
		return;
		}
	}

# --- Tor: certificado característico (TLS até 1.2; no 1.3 o certificado vai cifrado) --
const tor_cert_sujeito = /^CN=www\.[a-z2-7]{8,20}\.net$/;
const tor_cert_emissor = /^CN=www\.[a-z2-7]{8,20}\.com$/;

event x509_certificate(f: fa_file, cert_ref: opaque of x509, cert: X509::Certificate)
	{
	if ( tor_cert_sujeito !in cert$subject || tor_cert_emissor !in cert$issuer || ! f?$conns )
		return;
	for ( _, c in f$conns )
		{
		if ( ! interno(c$id$orig_h) || ! externo(c$id$resp_h) )
			next;
		NOTICE([$note=Tor_Suspeito, $conn=c,
		        $msg=fmt("%s conectou em %s:%s com certificado típico da rede Tor (%s)",
		                 c$id$orig_h, c$id$resp_h, c$id$resp_p, cert$subject),
		        $sub="certificado TLS da rede Tor",
		        $identifier=cat(c$id$orig_h), $suppress_for=1day]);
		}
	}
