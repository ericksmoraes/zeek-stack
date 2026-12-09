-- Perfis incrementais (substituem as buscas de 7 dias por hora, que saturavam o disco)

-- Portas que cada servidor já usou como cliente
CREATE TABLE IF NOT EXISTS perfil_portas (
    ip        inet NOT NULL,
    dport     integer NOT NULL,
    proto     text NOT NULL,
    primeiro  timestamptz NOT NULL,
    ultimo    timestamptz NOT NULL,
    conexoes  bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, dport, proto)
);

-- Destinos externos que cada servidor já contatou
CREATE TABLE IF NOT EXISTS perfil_destinos (
    ip        inet NOT NULL,
    dst       inet NOT NULL,
    primeiro  timestamptz NOT NULL,
    ultimo    timestamptz NOT NULL,
    conexoes  bigint NOT NULL DEFAULT 0,
    bytes_env bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, dst)
);

-- Desde quando cada servidor tem perfil (só alerta novidade depois de um perfil maduro)
CREATE TABLE IF NOT EXISTS perfil_servidor (
    ip     inet PRIMARY KEY,
    desde  timestamptz NOT NULL
);

-- IPs externos vistos (para a correlação retroativa sem varrer as conexões)
CREATE TABLE IF NOT EXISTS ips_externos (
    ip        inet PRIMARY KEY,
    primeiro  timestamptz NOT NULL,
    ultimo    timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS ips_externos_ultimo ON ips_externos (ultimo);
