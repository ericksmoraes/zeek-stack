##! Pacote de alertas da Zeek Console.
##! Ative em local.zeek com:   @load ./alertas
@load ./correcao-sumstats
@load ./config
@load ./nativas
@load ./rede
@load ./dns
@load ./protocolos
@load ./arquivos
@load ./windows
@load ./dispositivos
@load ./varredura
@load ./intel
@load ./p2p
@load-sigs ./alertas.sig
