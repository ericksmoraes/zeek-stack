##! Listas de ameaças (IPs, domínios, hashes e certificados maliciosos).
##! ameacas.dat é gerado por atualizar-intel.sh (listas públicas, a cada 6 horas).
##! manual.dat é seu: acrescente indicadores próprios (o Zeek relê sozinho).

@load frameworks/intel/seen
@load frameworks/intel/do_notice
@load frameworks/intel/do_expire

redef Intel::read_files += {
	@DIR + "/intel/ameacas.dat",
	@DIR + "/intel/manual.dat",
};

# Indicador que some das listas deixa de valer depois de 2 dias.
redef Intel::item_expiration = 2days;
