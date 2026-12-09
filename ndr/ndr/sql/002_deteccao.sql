-- Fase 4: baseline e detecção

-- Pares internos que já conversaram (origem, destino, porta): base da detecção de
-- comunicação lateral nova e da classificação de servidores (muitos clientes distintos)
CREATE TABLE IF NOT EXISTS pares_internos (
    src       inet NOT NULL,
    dst       inet NOT NULL,
    dport     integer NOT NULL,
    proto     text NOT NULL,
    primeiro  timestamptz NOT NULL,
    ultimo    timestamptz NOT NULL,
    conexoes  bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (src, dst, dport, proto)
);
CREATE INDEX IF NOT EXISTS pares_internos_dst ON pares_internos (dst);

-- Métricas por máquina interna e por hora (calculadas pelo motor a partir de fluxos_hora)
CREATE TABLE IF NOT EXISTS host_hora (
    hora           timestamptz NOT NULL,
    ip             inet NOT NULL,
    conexoes       bigint NOT NULL,
    falhas         bigint NOT NULL,
    destinos       integer NOT NULL,     -- IPs distintos contatados
    destinos_ext   integer NOT NULL,     -- IPs externos distintos
    portas         integer NOT NULL,     -- portas de destino distintas
    bytes_env_ext  bigint NOT NULL,      -- enviado para a internet
    bytes_rec_ext  bigint NOT NULL,
    dns            bigint NOT NULL,      -- consultas DNS (conexões para a porta 53)
    PRIMARY KEY (ip, hora)
);
CREATE INDEX IF NOT EXISTS host_hora_hora ON host_hora (hora);

-- Estado do motor (última hora analisada etc.)
CREATE TABLE IF NOT EXISTS motor_estado (
    chave  text PRIMARY KEY,
    valor  jsonb NOT NULL
);
