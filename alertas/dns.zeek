##! Regras de DNS e de categorias de domínio (vistas no DNS, no TLS/SNI e no HTTP).

@load base/frameworks/sumstats

module Alertas;

## Domínios internos/técnicos que nunca devem gerar alerta de domínio.
const sufixos_locais = /\.(local|lan|internal|home|arpa|localdomain|corp)$/;

function ignorar_dominio(d: string): bool
	{
	return d == "" || sufixos_locais in d || dominio_em(d, dominios_ignorados);
	}

## Verifica as categorias de domínio e gera o alerta correspondente.
## Um alerta por host + domínio + tipo por dia.
function checar_dominio(d: string, id: conn_id, uid: string, fonte: string)
	{
	local o = id$orig_h;
	if ( ! interno(o) || o in dns_internos || ignorar_dominio(d) )
		return;

	local nota: Notice::Type;
	local desc = "";
	if ( dominio_em(d, dominios_tunel) )
		{ nota = Tunel_Reverso; desc = "serviço de túnel reverso"; }
	else if ( dominio_em(d, dominios_mineracao) )
		{ nota = Mineracao_Cripto; desc = "pool de mineração de criptomoedas"; }
	else if ( dominio_em(d, dominios_acesso_remoto) )
		{ nota = Acesso_Remoto; desc = "ferramenta de acesso remoto"; }
	else if ( dominio_em(d, dominios_doh) )
		{ nota = DNS_over_HTTPS; desc = "servidor de DNS cifrado (DoH)"; }
	else if ( dominio_em(d, dominios_ddns) )
		{ nota = DNS_Dinamico; desc = "domínio de DNS dinâmico"; }
	else if ( dominio_em(d, dominios_compartilhamento) )
		{ nota = Compartilhamento_Arquivos; desc = "serviço de envio de arquivos/pastebin"; }
	else
		{
		local p = split_string(d, /\./);
		if ( |p| < 2 || p[|p|-1] !in tlds_suspeitos )
			return;
		nota = TLD_Suspeito;
		desc = fmt("domínio .%s (TLD muito usado em golpes)", p[|p|-1]);
		}

	local base = dominio_base(d);
	NOTICE([$note=nota, $id=id, $uid=uid, $sub=d,
	        $msg=fmt("%s acessou %s — %s (visto via %s)", o, d, desc, fonte),
	        $identifier=cat(o, base, nota), $suppress_for=1day]);
	}

event zeek_init()
	{
	# Muitos subdomínios únicos do mesmo domínio = túnel DNS
	SumStats::create([$name="alertas-dns-tunel",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.dns.sub", $apply=set(SumStats::HLL_UNIQUE), $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.dns.sub"]$hll_unique / dns_subdominios_limite; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      NOTICE([$note=DNS_Tunel_Suspeito, $src=key$host, $sub=key$str,
	                              $msg=fmt("%s consultou %d subdomínios diferentes de %s em 5 min (possível túnel DNS)",
	                                       key$host, result["alertas.dns.sub"]$hll_unique, key$str),
	                              $identifier=cat(key$host, key$str), $suppress_for=6hrs]);
	                      }]);

	# Muitos NXDOMAIN = malware procurando o servidor de comando (DGA)
	SumStats::create([$name="alertas-dns-nx",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.dns.nx", $apply=set(SumStats::SUM, SumStats::HLL_UNIQUE), $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.dns.nx"]$sum / nxdomain_limite; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local r = result["alertas.dns.nx"];
	                      NOTICE([$note=DNS_NXDOMAIN_Excessivo, $src=key$host,
	                              $msg=fmt("%s recebeu %.0f respostas NXDOMAIN em 5 min (%d domínios distintos)",
	                                       key$host, r$sum, r$hll_unique),
	                              $identifier=cat(key$host), $suppress_for=6hrs]);
	                      }]);
	}

event DNS::log_dns(rec: DNS::Info)
	{
	if ( ! rec?$query )
		return;
	local o = rec$id$orig_h;
	if ( ! interno(o) || o in dns_internos )
		return;

	local q = to_lower(rec$query);
	if ( ignorar_dominio(q) )
		return;

	checar_dominio(q, rec$id, rec$uid, "DNS");

	if ( dominio_em(q, dns_ignorados_tunel) )
		return;

	local base = dominio_base(q);

	# Nome muito longo ou com um "pedaço" muito longo
	local maior = 0;
	for ( _, rotulo in split_string(q, /\./) )
		if ( |rotulo| > maior )
			maior = |rotulo|;
	if ( |q| > dns_tamanho_max || maior > dns_rotulo_max )
		NOTICE([$note=DNS_Consulta_Longa, $id=rec$id, $uid=rec$uid, $sub=q,
		        $msg=fmt("%s consultou um nome com %d caracteres (maior parte: %d) em %s",
		                 o, |q|, maior, base),
		        $identifier=cat(o, base), $suppress_for=1hr]);

	# Túnel DNS: só conta subdomínios longos (dados codificados no nome). Contar todo
	# domínio consultado criaria uma chave por máquina x domínio e gastaria gigabytes.
	if ( |q| >= |base| + 1 + dns_subdominio_min )
		SumStats::observe("alertas.dns.sub", [$host=o, $str=base], [$str=q]);

	if ( rec?$rcode_name && rec$rcode_name == "NXDOMAIN" )
		SumStats::observe("alertas.dns.nx", [$host=o], [$num=1, $str=base]);
	}

event SSL::log_ssl(rec: SSL::Info)
	{
	if ( rec?$server_name )
		checar_dominio(to_lower(rec$server_name), rec$id, rec$uid, "TLS");
	}

event HTTP::log_http(rec: HTTP::Info)
	{
	if ( rec?$host && /^[0-9.:\[\]]+$/ !in rec$host )
		checar_dominio(to_lower(split_string1(rec$host, /:/)[0]), rec$id, rec$uid, "HTTP");
	}
