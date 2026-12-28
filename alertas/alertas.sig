# Assinaturas da Zeek Console. Cada uma gera o alerta Signatures::Sensitive_Signature.

# Mineração de criptomoedas pelo protocolo Stratum (independe de domínio)
signature alertas-stratum-mineracao {
  ip-proto == tcp
  payload /.*\"method\" *: *\"mining\.(subscribe|authorize|submit)\"/
  event "Mineração de criptomoeda (protocolo Stratum)"
}

# Shell reverso: prompt de shell do Windows/Linux enviado por uma conexão
signature alertas-shell-reverso-windows {
  ip-proto == tcp
  payload /^Microsoft Windows \[(Version|vers)/
  event "Possível shell reverso (prompt do cmd.exe)"
}
signature alertas-shell-reverso-powershell {
  ip-proto == tcp
  payload /^Windows PowerShell\x0d?\x0aCopyright/
  event "Possível shell reverso (prompt do PowerShell)"
}

# BitTorrent (tratadas em p2p.zeek como Alertas::BitTorrent_Uso, não como assinatura genérica)
signature alertas-bittorrent-handshake {
  ip-proto == tcp
  payload /^\x13BitTorrent protocol/
  event "BitTorrent: conexão entre clientes"
}
signature alertas-bittorrent-dht {
  ip-proto == udp
  payload /^d1:[ar]d2:id20:/
  event "BitTorrent: rede DHT"
}
signature alertas-bittorrent-udp-tracker {
  ip-proto == udp
  payload /^\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00/
  event "BitTorrent: tracker UDP"
}
