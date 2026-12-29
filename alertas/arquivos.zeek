##! Regras de arquivos: executáveis baixados da internet, executáveis copiados entre
##! máquinas internas (movimento lateral) e arquivos de risco (.ps1, .hta, .lnk, .iso...).

@load base/frameworks/files
@load base/files/hash
@load base/protocols/http
@load base/protocols/smb

module Alertas;

function hashes(f: fa_file): string
	{
	local h: vector of string;
	if ( f$info?$sha256 ) h += "sha256=" + f$info$sha256;
	if ( f$info?$sha1 )   h += "sha1=" + f$info$sha1;
	if ( f$info?$md5 )    h += "md5=" + f$info$md5;
	return join_string_vec(h, " ");
	}

function nome_arquivo(f: fa_file): string
	{
	if ( f$info?$filename )
		return f$info$filename;
	if ( f?$http && f$http?$uri )
		return f$http$uri;
	return "(sem nome)";
	}

function checar_arquivo(f: fa_file, id: conn_id, uid: string)
	{
	# quem enviou o arquivo e quem recebeu
	local enviado_pelo_cliente = f?$is_orig ? f$is_orig : F;
	local envia = enviado_pelo_cliente ? id$orig_h : id$resp_h;
	local recebe = enviado_pelo_cliente ? id$resp_h : id$orig_h;
	local fonte = f$info?$source ? f$info$source : "?";
	local nome = nome_arquivo(f);
	# domínio de destino (Host HTTP), quando houver: entra na evidência para permitir exceção por domínio
	local servidor = "";
	if ( f?$http && f$http?$host )
		servidor = split_string1(f$http$host, /:/)[0];
	local sub_h = servidor != "" ? fmt("%s host=%s", hashes(f), servidor) : hashes(f);
	local exe = f$info?$mime_type && f$info$mime_type in mime_executaveis;
	local risco = extensoes_risco in nome;

	local mime = f$info?$mime_type ? f$info$mime_type : "";
	local tamanho = f?$seen_bytes ? f$seen_bytes : 0;

	# --- Arquivo enviado para a internet (sem criptografia)
	if ( interno(envia) && externo(recebe) && tamanho >= arquivo_envio_min_bytes
	     && mime !in mime_envio_ignorar && envia !in servidores_email && envia !in hosts_backup )
		NOTICE([$note=Arquivo_Enviado_Internet, $id=id, $uid=uid, $sub=sub_h,
		        $msg=fmt("%s enviou o arquivo %s (%s, %d KB) para %s via %s",
		                 envia, nome, mime != "" ? mime : "tipo desconhecido", tamanho / 1024, recebe, fonte),
		        $identifier=cat(envia, recebe, f$info?$sha1 ? f$info$sha1 : nome), $suppress_for=1day]);

	# --- Documento/arquivo compactado baixado da internet (sem criptografia)
	if ( externo(envia) && interno(recebe) && mime in mime_documentos )
		NOTICE([$note=Arquivo_Baixado_Internet, $id=id, $uid=uid, $sub=sub_h,
		        $msg=fmt("%s baixou %s (%s, %d KB) de %s via %s sem criptografia",
		                 recebe, nome, mime, tamanho / 1024, envia, fonte),
		        $identifier=cat(recebe, f$info?$sha1 ? f$info$sha1 : nome), $suppress_for=1day]);

	if ( ! exe && ! risco )
		return;

	if ( exe && externo(envia) && interno(recebe) )
		{
		# Atualização de SO/antivírus (assinada, servida por HTTP): por domínio OU pelo caminho da URL
		local atualiza = ( servidor != "" && dominio_em(servidor, dominios_atualizacao) );
		if ( ! atualiza && f?$http && f$http?$uri )
			{
			local u = to_lower(f$http$uri);
			for ( c in caminhos_atualizacao )
				if ( c in u ) { atualiza = T; break; }
			if ( ! atualiza && "cachehostorigin=" in u )
				{
				local hq = split_string1(split_string1(u, /cachehostorigin=/)[1], /[&?]/)[0];
				if ( dominio_em(hq, dominios_atualizacao) )
					atualiza = T;
				}
			}
		if ( atualiza )
			return;
		NOTICE([$note=Executavel_Baixado, $id=id, $uid=uid, $sub=sub_h,
		        $msg=fmt("%s baixou o executável %s (%s) de %s via %s sem criptografia",
		                 recebe, nome, f$info$mime_type, servidor != "" ? servidor : cat(envia), fonte),
		        $identifier=cat(recebe, f$info?$sha1 ? f$info$sha1 : nome), $suppress_for=1day]);
		return;
		}

	if ( exe && interno(envia) && interno(recebe) && envia != recebe )
		{
		NOTICE([$note=Executavel_Transferido_Interno, $id=id, $uid=uid, $sub=hashes(f),
		        $msg=fmt("Executável %s copiado de %s para %s via %s", nome, envia, recebe, fonte),
		        $identifier=cat(envia, recebe, f$info?$sha1 ? f$info$sha1 : nome), $suppress_for=1day]);
		return;
		}

	if ( risco )
		NOTICE([$note=Arquivo_Risco_Transferido, $id=id, $uid=uid, $sub=hashes(f),
		        $msg=fmt("Arquivo de risco %s transferido de %s para %s via %s", nome, envia, recebe, fonte),
		        $identifier=cat(recebe, nome), $suppress_for=1day]);
	}

event file_state_remove(f: fa_file) &priority=-5
	{
	if ( ! f?$conns )
		return;
	for ( _, c in f$conns )
		checar_arquivo(f, c$id, c$uid);
	}
