##! Detecções que já vêm com o Zeek, ativadas e ajustadas.

# TLS: certificado inválido/vencido/autoassinado, chaves e versões fracas, Heartbleed
@load policy/protocols/ssl/validate-certs
@load policy/protocols/ssl/expiring-certs
@load policy/protocols/ssl/weak-keys
@load policy/protocols/ssl/heartbleed

# SSH: força bruta e login em hosts "interessantes"
@load policy/protocols/ssh/detect-bruteforcing
@load policy/protocols/ssh/interesting-hostnames

# FTP: força bruta e execução de comandos no servidor
@load policy/protocols/ftp/detect
@load policy/protocols/ftp/detect-bruteforcing

# Web: injeção de SQL
@load policy/protocols/http/detect-sql-injection

# E-mail: servidor bloqueado em listas negras, origem suspeita
@load policy/protocols/smtp/blocklists
@load policy/protocols/smtp/detect-suspicious-orig

# DNS: domínio externo resolvendo para IP da sua rede (DNS rebinding).
# Seus domínios internos (Site::local_zones) ficam de fora.
@load policy/protocols/dns/detect-external-names

# Arquivos: hashes de tudo e consulta ao banco de malware da Team Cymru
@load policy/frameworks/files/hash-all-files
@load policy/frameworks/files/detect-MHR

# Software vulnerável e mudança de versão
@load policy/frameworks/software/vulnerable
@load policy/frameworks/software/version-changes

# Reconhecimento e saúde do sensor
@load policy/misc/detect-traceroute
@load policy/misc/capture-loss

# Community ID nos alertas (para cruzar com firewall/SIEM)
@load policy/frameworks/notice/community-id

# ---- Ajustes
# Força bruta SSH: 30 falhas em 30 min (padrão do Zeek)
redef SSH::password_guesses_limit = 30;
# Certificados: avisa vencimento em até 30 dias, para servidores da rede
redef SSL::notify_when_cert_expiring_in = 30days;
# Perda de pacotes: alerta acima de 5%
redef CaptureLoss::too_much_loss = 0.05;
