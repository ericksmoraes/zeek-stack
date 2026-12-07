# Zeek Stack

Sensor de rede baseado no **[Zeek](https://zeek.org/)**, recebendo tráfego de uma porta espelhada
(SPAN/TAP), com uma **console web** própria para gerenciar e consultar o Zeek, **regras de alerta**
prontas, envio para o **Graylog** e **gravação contínua de pacotes** com recorte e análise na tela.

## Componentes

| Componente | Instalador | O que faz |
|---|---|---|
| Zeek | `install-zeek.sh` | Instala o Zeek LTS, configura a placa da SPAN, logs em JSON, systemd e cron do `zeekctl` |
| Zeek Console | `install-console.sh` | Console web (FastAPI, HTTPS na porta 8443) para consultar logs, alertas, IPs e gerenciar o Zeek |
| GeoIP | `update-geoip.sh` | Base de geolocalização dos IPs exibidos na console |
| Alertas | `install-alertas.sh` | Regras de detecção (ameaças conhecidas, protocolos inseguros, DNS, C2, exfiltração, varredura…) |
| Graylog | `install-graylog.sh` | Encaminha alertas e logs de protocolo via GELF TCP |
| Pacotes | `install-pcap.sh` | Gravação em anel com `tcpdump`, limpeza automática, recorte, download e analisador na console |

## Requisitos

- Ubuntu 22.04/24.04, Debian 12/13 ou Rocky/Alma 9
- **Duas placas de rede**: gestão (com IP) e SPAN/TAP (pode ficar sem IP)
- Até ~1 Gbps: 4 núcleos, 8 GB de RAM e 100 GB de disco para logs

## Instalação rápida

```bash
git clone https://github.com/ericksmoraes/zeek-stack.git && cd zeek-stack
sudo ./install-zeek.sh --iface eth1 --networks "10.0.0.0/8,192.168.0.0/16"
sudo ./install-console.sh --iface eth1 --user admin
sudo ./install-alertas.sh --dominio-interno "empresa.local"
```

Acesse `https://IP-DE-GESTAO:8443`. O passo a passo completo está no **[guia de implantação](docs/DEPLOY.md)**.

## Estrutura

```
zeek-stack/
├── install-zeek.sh       Instala e configura o Zeek
├── install-console.sh    Instala a console web (systemd, HTTPS)
├── update-geoip.sh       Baixa/atualiza a base de geolocalização
├── install-alertas.sh    Instala o pacote de regras de alerta
├── install-graylog.sh    Envia os logs para o Graylog (GELF)
├── install-pcap.sh       Gravação contínua de pacotes + limpeza automática
├── alertas/              Regras de alerta (Zeek) e listas de ameaças
├── console/              Backend (FastAPI) e interface web
├── graylog/              Encaminhador Zeek → Graylog
├── pcap/                 Scripts da gravação e da limpeza
└── docs/                 Documentação
```

## Documentação

| Documento | Conteúdo |
|---|---|
| [docs/DEPLOY.md](docs/DEPLOY.md) | **Guia de implantação**: Zeek, console, alertas, Graylog, pacotes e operação |
| [docs/ALERTAS.md](docs/ALERTAS.md) | Todos os alertas: o que significam e o que fazer |
| [docs/GRAYLOG.md](docs/GRAYLOG.md) | Input, campos, buscas, stream e notificações no Graylog |
