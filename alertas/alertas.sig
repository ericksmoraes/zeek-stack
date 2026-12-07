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
