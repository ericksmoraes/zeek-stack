##! Varreduras (scans).
##!  - Horizontal: uma origem testando a MESMA porta em muitas máquinas
##!    (ex.: procurando quem tem RDP/SMB aberto). Inclui varredura por ping.
##!  - Vertical: uma origem testando MUITAS portas na mesma máquina.
##! Conta só tentativas que falharam (sem resposta ou recusadas), como fazem os scanners.
##! Só conta tentativas cujo DESTINO é uma máquina interna:
##!  - internet -> rede interna: scanner externo procurando portas abertas;
##!  - interna  -> interna: possível invasor/worm mapeando a rede (severidade alta).
##! Interna -> internet não conta por padrão (firewall bloqueando saída, QUIC,
##! CDNs etc. geram muitas tentativas sem resposta que não são varredura).
##! Para contar também, ligue varredura_saida.

@load base/frameworks/sumstats

module Alertas;

export {
	redef enum Notice::Type += {
		Varredura_Horizontal,   ##< mesma porta em muitas máquinas
		Varredura_Vertical,     ##< muitas portas na mesma máquina
		Scanner_Externo_Conectou, ##< IP que varreu de fora conseguiu conectar numa máquina interna
	};

	## Limites para origens da INTERNET (scanners externos costumam testar poucas portas).
	option varredura_externa_horizontal_limite: double = 10.0;
	option varredura_externa_vertical_limite: double = 10.0;
	## Por quanto tempo um scanner externo fica "marcado" para o alerta Scanner_Externo_Conectou.
	const scanner_memoria = 24hrs &redef;

	## Máquinas diferentes na mesma porta, em 5 min, para varredura horizontal.
	option varredura_horizontal_limite: double = 25.0;
	## Portas diferentes na mesma máquina, em 5 min, para varredura vertical.
	option varredura_vertical_limite: double = 25.0;
	## Máquinas diferentes que receberam ping, em 5 min, para varredura por ping.
	option varredura_ping_limite: double = 50.0;
	## Portas que não contam para varredura horizontal (descoberta automática de
	## rede do Windows/impressoras etc. gera muitas tentativas sem resposta).
	option varredura_portas_ignoradas: set[port] = {
		53/udp, 67/udp, 68/udp, 123/udp, 137/udp, 138/udp, 161/udp, 1900/udp, 3702/udp,
		5353/udp, 5355/udp, 8610/udp, 8612/udp,
	};
	## Portas que não contam para varredura horizontal quando a origem é
	## interna e o destino é a INTERNET. 443/udp é o QUIC (HTTP/3) dos
	## navegadores: se o firewall bloqueia o QUIC, cada site aberto vira uma
	## tentativa sem resposta e o navegador volta para 443/tcp. Interna -> interna
	## continua contando.
	option varredura_portas_ignoradas_saida: set[port] = { 443/udp };
	## Contar também varreduras de máquina interna para a INTERNET.
	option varredura_saida: bool = F;
}

redef classes += {
	["Alertas::Varredura_Horizontal"] = [$severidade="media", $categoria="reconhecimento"],
	["Alertas::Varredura_Vertical"]   = [$severidade="media", $categoria="reconhecimento"],
	["Alertas::Scanner_Externo_Conectou"] = [$severidade="alta", $categoria="varredura-externa"],
};

## Estados de conexão de uma tentativa que falhou (sem resposta, recusada, só SYN).
const estados_falha: set[string] = { "S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH" };

function severidade_varredura(origem: addr): string
	{
	return interno(origem) ? "alta" : "media";
	}

function categoria_varredura(origem: addr): string
	{
	return interno(origem) ? "varredura-interna" : "varredura-externa";
	}

function descr_origem(o: addr): string
	{
	return interno(o) ? fmt("%s (máquina interna)", o) : fmt("%s (internet)", o);
	}

## Scanners externos vistos recentemente: alvo da varredura -> quando.
global scanners_externos: table[addr] of time &create_expire=scanner_memoria;

function marcar_scanner(o: addr)
	{
	if ( ! interno(o) )
		scanners_externos[o] = network_time();
	}

function exemplos(r: SumStats::ResultVal): string
	{
	local v: vector of string;
	if ( r?$samples )
		for ( _, o in r$samples )
			if ( o?$str )
				v += o$str;
	return join_string_vec(v, ", ");
	}

event zeek_init()
	{
	# Horizontal: chave = origem + porta; conta destinos distintos
	SumStats::create([$name="alertas-varredura-h",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.scan.h", $apply=set(SumStats::HLL_UNIQUE, SumStats::SAMPLE), $num_samples=5, $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local lim = key$str == "ping" ? varredura_ping_limite :
	                                  ( interno(key$host) ? varredura_horizontal_limite : varredura_externa_horizontal_limite );
	                      return result["alertas.scan.h"]$hll_unique / lim;
	                      },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local r = result["alertas.scan.h"];
	                      local o = key$host;
	                      local alvo = key$str == "ping" ? "ping (ICMP)" : fmt("a porta %s", key$str);
	                      marcar_scanner(o);
	                      NOTICE([$note=Varredura_Horizontal, $src=o, $sub=key$str,
	                              $severidade=severidade_varredura(o), $categoria=categoria_varredura(o),
	                              $msg=fmt("%s testou %s em pelo menos %d máquinas diferentes em 5 min (ex.: %s)",
	                                       descr_origem(o), alvo, r$hll_unique, exemplos(r)),
	                              $identifier=cat(o, key$str), $suppress_for=1hr]);
	                      }]);

	# Vertical: chave = origem + destino; conta portas distintas
	SumStats::create([$name="alertas-varredura-v",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.scan.v", $apply=set(SumStats::HLL_UNIQUE, SumStats::SAMPLE), $num_samples=8, $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local lim = interno(key$host) ? varredura_vertical_limite : varredura_externa_vertical_limite;
	                      return result["alertas.scan.v"]$hll_unique / lim;
	                      },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local r = result["alertas.scan.v"];
	                      local o = key$host;
	                      marcar_scanner(o);
	                      NOTICE([$note=Varredura_Vertical, $src=o, $dst=to_addr(key$str), $sub=key$str,
	                              $severidade=severidade_varredura(o), $categoria=categoria_varredura(o),
	                              $msg=fmt("%s testou pelo menos %d portas diferentes em %s em 5 min (ex.: %s)",
	                                       descr_origem(o), r$hll_unique, key$str, exemplos(r)),
	                              $identifier=cat(o, key$str), $suppress_for=1hr]);
	                      }]);
	}

event Conn::log_conn(rec: Conn::Info)
	{
	local o = rec$id$orig_h;
	local d = rec$id$resp_h;
	local p = rec$id$resp_p;

	# não conta broadcast/multicast
	if ( is_v4_addr(d) && (d in 224.0.0.0/3 || /\.255$/ in cat(d)) )
		return;

	# só interessa varredura CONTRA a rede interna (veja o cabeçalho)
	if ( ! interno(d) && ! ( varredura_saida && interno(o) ) )
		return;

	# varredura por ping: pedidos de eco ICMP para muitas máquinas
	if ( rec$proto == icmp )
		{
		if ( rec$id$orig_p == 8/icmp )
			SumStats::observe("alertas.scan.h", [$host=o, $str="ping"], [$str=cat(d)]);
		return;
		}

	local rb = rec?$resp_bytes ? rec$resp_bytes : 0;

	# scanner externo que depois conseguiu conversar com uma máquina interna
	if ( o in scanners_externos && interno(d) && estabelecida(rec) && rb > 0 )
		NOTICE([$note=Scanner_Externo_Conectou, $id=rec$id, $uid=rec$uid,
		        $msg=fmt("%s fez varredura e depois CONECTOU em %s na porta %s (recebeu %d bytes) — porta aberta encontrada",
		                 descr_origem(o), d, p, rb),
		        $identifier=cat(o, d, p), $suppress_for=1day]);

	if ( ! rec?$conn_state || rec$conn_state !in estados_falha || rb > 0 )
		return;

	if ( p !in varredura_portas_ignoradas &&
	     ! ( p in varredura_portas_ignoradas_saida && interno(o) && ! interno(d) ) )
		SumStats::observe("alertas.scan.h", [$host=o, $str=cat(p)], [$str=cat(d)]);
	SumStats::observe("alertas.scan.v", [$host=o, $str=cat(d)], [$str=cat(p)]);
	}
