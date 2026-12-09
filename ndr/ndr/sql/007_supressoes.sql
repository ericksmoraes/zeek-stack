-- Lista de exceções (whitelist): IPs, redes e hostnames que não geram alertas
CREATE TABLE IF NOT EXISTS supressoes (
    id             bigserial PRIMARY KEY,
    tipo           text NOT NULL CHECK (tipo IN ('ip', 'hostname')),   -- ip: IP ou rede CIDR; hostname: nome com * e ?
    valor          text NOT NULL,
    regra          text,                                               -- NULL = todas as regras; aceita * (ex.: Alertas::Varredura*)
    direcao        text NOT NULL DEFAULT 'qualquer' CHECK (direcao IN ('qualquer', 'origem', 'destino')),
    motivo         text NOT NULL,
    ativo          boolean NOT NULL DEFAULT true,
    criado         timestamptz NOT NULL DEFAULT now(),
    criado_por     text NOT NULL,
    expira         timestamptz,
    acertos        bigint NOT NULL DEFAULT 0,                          -- ocorrências que deixaram de virar alerta
    ultimo_acerto  timestamptz
);
