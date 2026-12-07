##! Regras de Windows / Active Directory: ADMIN$/C$, serviços e tarefas remotas,
##! WMI, DCSync, força bruta e enumeração no Kerberos, Kerberoasting, NTLM.

@load base/frameworks/sumstats
@load base/protocols/smb
@load base/protocols/dce-rpc
@load base/protocols/krb
@load base/protocols/ntlm

module Alertas;

# ---------------------------------------------------------------- ADMIN$ / C$
function checar_compartilhamento(c: connection, path: string)
	{
	local p = to_upper(path);
	if ( /\\(ADMIN|[A-Z])\$$/ !in p )
		return;
	if ( c$id$orig_h in hosts_admin )
		return;
	NOTICE([$note=SMB_Compartilhamento_Admin, $conn=c, $sub=path,
	        $msg=fmt("%s acessou o compartilhamento administrativo %s em %s", c$id$orig_h, path, c$id$resp_h),
	        $identifier=cat(c$id$orig_h, c$id$resp_h, p), $suppress_for=1day]);
	}

event smb2_tree_connect_request(c: connection, hdr: SMB2::Header, path: string)
	{
	checar_compartilhamento(c, path);
	}

event smb1_tree_connect_andx_request(c: connection, hdr: SMB1::Header, path: string, service: string)
	{
	checar_compartilhamento(c, path);
	}

# ---------------------------------------------------------------- DCE-RPC
type OpRemota: record {
	nota: Notice::Type;
	desc: string;
};

const ops_remotas: table[string, string] of OpRemota = {
	["svcctl", "CreateServiceW"]                  = [$nota=Servico_Remoto_Criado, $desc="criou um serviço remotamente"],
	["svcctl", "CreateServiceA"]                  = [$nota=Servico_Remoto_Criado, $desc="criou um serviço remotamente"],
	["svcctl", "CreateServiceWOW64W"]             = [$nota=Servico_Remoto_Criado, $desc="criou um serviço remotamente"],
	["ITaskSchedulerService", "SchRpcRegisterTask"] = [$nota=Tarefa_Remota_Criada, $desc="criou uma tarefa agendada remotamente"],
	["atsvc", "NetrJobAdd"]                       = [$nota=Tarefa_Remota_Criada, $desc="criou uma tarefa agendada remotamente (at)"],
	["IWbemServices", "ExecMethod"]               = [$nota=Execucao_Remota_WMI, $desc="executou um comando remoto via WMI"],
	["drsuapi", "DRSGetNCChanges"]                = [$nota=DCSync_Suspeito, $desc="pediu replicação do AD (DCSync)"],
};

hook DCE_RPC::log_policy(rec: DCE_RPC::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( ! rec?$endpoint || ! rec?$operation )
		return;
	if ( [rec$endpoint, rec$operation] !in ops_remotas )
		return;
	local op = ops_remotas[rec$endpoint, rec$operation];
	local o = rec$id$orig_h;

	if ( op$nota == DCSync_Suspeito )
		{
		if ( o in controladores_dominio )
			return;
		}
	else if ( o in hosts_admin )
		return;

	NOTICE([$note=op$nota, $id=rec$id, $uid=rec$uid, $sub=fmt("%s/%s", rec$endpoint, rec$operation),
	        $msg=fmt("%s %s em %s", o, op$desc, rec$id$resp_h),
	        $identifier=cat(o, rec$id$resp_h, rec$operation), $suppress_for=1hr]);
	}

# ---------------------------------------------------------------- Kerberos
event zeek_init()
	{
	SumStats::create([$name="alertas-krb-falhas",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.krb.falha", $apply=set(SumStats::SUM, SumStats::HLL_UNIQUE), $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.krb.falha"]$sum / kerberos_falhas_limite; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local r = result["alertas.krb.falha"];
	                      NOTICE([$note=Kerberos_ForcaBruta, $src=key$host,
	                              $msg=fmt("%s errou a senha %.0f vezes no Kerberos em 5 min (%d conta(s))",
	                                       key$host, r$sum, r$hll_unique),
	                              $identifier=cat(key$host), $suppress_for=1hr]);
	                      }]);

	SumStats::create([$name="alertas-krb-usuarios",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.krb.usuario", $apply=set(SumStats::HLL_UNIQUE), $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.krb.usuario"]$hll_unique / kerberos_usuarios_limite; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      NOTICE([$note=Kerberos_Enumeracao_Usuarios, $src=key$host,
	                              $msg=fmt("%s consultou %d usuários inexistentes no Kerberos em 5 min",
	                                       key$host, result["alertas.krb.usuario"]$hll_unique),
	                              $identifier=cat(key$host), $suppress_for=1hr]);
	                      }]);

	SumStats::create([$name="alertas-kerberoast",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.krb.rc4", $apply=set(SumStats::HLL_UNIQUE), $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.krb.rc4"]$hll_unique / kerberoast_servicos_limite; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      NOTICE([$note=Kerberoasting_Suspeito, $src=key$host,
	                              $msg=fmt("%s pediu tickets RC4 para %d serviços diferentes em 5 min (Kerberoasting)",
	                                       key$host, result["alertas.krb.rc4"]$hll_unique),
	                              $identifier=cat(key$host), $suppress_for=1hr]);
	                      }]);

	SumStats::create([$name="alertas-ntlm",
	                  $epoch=5min,
	                  $reducers=set(SumStats::Reducer($stream="alertas.ntlm", $apply=set(SumStats::SUM, SumStats::HLL_UNIQUE), $hll_error_margin=margem_contagem, $hll_confidence=0.95)),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      { return result["alertas.ntlm"]$sum / ntlm_falhas_limite; },
	                  $threshold=1.0,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      local r = result["alertas.ntlm"];
	                      NOTICE([$note=NTLM_ForcaBruta, $src=key$host,
	                              $msg=fmt("%s teve %.0f falhas de login NTLM em 5 min (%d conta(s))",
	                                       key$host, r$sum, r$hll_unique),
	                              $identifier=cat(key$host), $suppress_for=1hr]);
	                      }]);
	}

event KRB::log_krb(rec: KRB::Info)
	{
	local o = rec$id$orig_h;
	local conta = rec?$client ? rec$client : "?";

	if ( rec?$error_msg )
		{
		if ( rec$error_msg == "KDC_ERR_PREAUTH_FAILED" )
			SumStats::observe("alertas.krb.falha", [$host=o], [$num=1, $str=conta]);
		else if ( rec$error_msg == "KDC_ERR_C_PRINCIPAL_UNKNOWN" )
			SumStats::observe("alertas.krb.usuario", [$host=o], [$str=conta]);
		}

	if ( rec?$request_type && rec$request_type == "TGS" && rec?$cipher && /rc4/ in rec$cipher
	     && rec?$service && /krbtgt/ !in rec$service )
		SumStats::observe("alertas.krb.rc4", [$host=o], [$str=rec$service]);
	}

# ---------------------------------------------------------------- NTLM
hook NTLM::log_policy(rec: NTLM::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( rec?$success && ! rec$success )
		SumStats::observe("alertas.ntlm", [$host=rec$id$orig_h],
		                  [$num=1, $str=rec?$username ? rec$username : "?"]);
	}
