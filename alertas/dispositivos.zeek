##! Regras de dispositivos: servidor DHCP não autorizado e dispositivos novos na rede.
##! Os dispositivos conhecidos ficam num banco SQLite (pasta "estado"), então a lista
##! sobrevive a reinícios do Zeek.

@load base/protocols/dhcp
@load base/frameworks/storage
@load policy/frameworks/storage/backend/sqlite

module Alertas;

export {
	## Onde fica o banco de dispositivos conhecidos.
	const banco_dispositivos = @DIR + "/estado/dispositivos.sqlite" &redef;
}

global banco: opaque of Storage::BackendHandle;
global banco_ok = F;
global inicio: time = 0;

event zeek_init()
	{
	# Em cluster, o log de DHCP é gravado pelo manager: só ele precisa do banco.
	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::MANAGER )
		return;
	mkdir(@DIR + "/estado");
	local res = Storage::Sync::open_backend(Storage::STORAGE_BACKEND_SQLITE,
	    [$sqlite=[$database_path=banco_dispositivos, $table_name="dispositivos"]], string, time);
	if ( res$code != Storage::SUCCESS )
		{
		Reporter::warning(fmt("alertas: não foi possível abrir %s (%s) — alerta de dispositivo novo desativado",
		                      banco_dispositivos, res?$error_str ? res$error_str : "?"));
		return;
		}
	banco = res$value;
	banco_ok = T;
	}

## Grava o MAC; devolve T se ele ainda não existia.
function registrar(mac: string, agora: time): bool
	{
	local r = Storage::Sync::put(banco, [$key=mac, $value=agora, $overwrite=F]);
	return r$code == Storage::SUCCESS;
	}

## Momento em que o aprendizado começou (gravado na primeira vez).
function inicio_aprendizado(agora: time): time
	{
	if ( inicio != 0 )
		return inicio;
	Storage::Sync::put(banco, [$key="__inicio__", $value=agora, $overwrite=F]);
	local r = Storage::Sync::get(banco, "__inicio__");
	inicio = ( r$code == Storage::SUCCESS ) ? (r$value as time) : agora;
	return inicio;
	}

event DHCP::log_dhcp(rec: DHCP::Info)
	{
	# --- Servidor DHCP
	if ( rec?$server_addr && rec$server_addr != 0.0.0.0 )
		{
		local s = rec$server_addr;
		if ( |dhcp_servidores| > 0 )
			{
			if ( s !in dhcp_servidores )
				NOTICE([$note=DHCP_Servidor_Nao_Autorizado, $src=s,
				        $msg=fmt("Servidor DHCP não autorizado respondendo na rede: %s", s),
				        $identifier=cat(s), $suppress_for=1day]);
			}
		else
			NOTICE([$note=DHCP_Servidor_Detectado, $src=s,
			        $msg=fmt("Servidor DHCP visto na rede: %s (cadastre em Alertas::dhcp_servidores)", s),
			        $identifier=cat(s), $suppress_for=7days]);
		}

	# --- Dispositivo novo
	if ( ! rec?$mac || ! banco_ok )
		return;
	local agora = network_time();
	local comeco = inicio_aprendizado(agora);
	local mac = to_lower(rec$mac);
	if ( ! registrar(mac, agora) )
		return;   # já conhecido
	if ( agora - comeco < aprendizado )
		return;   # ainda aprendendo

	local ip = rec?$assigned_addr ? cat(rec$assigned_addr) : ( rec?$client_addr ? cat(rec$client_addr) : "?" );
	local nome = rec?$host_name ? rec$host_name : "(sem nome)";
	NOTICE([$note=Dispositivo_Novo, $sub=mac,
	        $msg=fmt("Dispositivo novo na rede: MAC %s, nome %s, IP %s", mac, nome, ip),
	        $identifier=mac, $suppress_for=1day]);
	}
