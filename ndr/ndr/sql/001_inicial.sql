-- Esquema inicial da plataforma NDR

CREATE TABLE IF NOT EXISTS checkpoints (
    log         text PRIMARY KEY,
    inode       bigint,
    "offset"    bigint NOT NULL DEFAULT 0,
    cabeca      text,
    arquivo     text,
    atualizado  timestamptz NOT NULL DEFAULT now()
);

-- Resumo das conexões por hora (conn.log agregado). Base do monitoramento, do baseline
-- e da reconstrução de "quem fala com quem". Particionado por dia (retenção = DROP).
CREATE TABLE IF NOT EXISTS fluxos_hora (
    hora        timestamptz NOT NULL,
    src         inet NOT NULL,
    dst         inet NOT NULL,
    dport       integer NOT NULL,
    proto       text NOT NULL,
    servico     text,
    conexoes    integer NOT NULL,
    falhas      integer NOT NULL DEFAULT 0,       -- sem resposta / recusadas
    bytes_env   bigint NOT NULL DEFAULT 0,        -- enviados pela origem
    bytes_rec   bigint NOT NULL DEFAULT 0,        -- recebidos pela origem
    pacotes     bigint NOT NULL DEFAULT 0,
    duracao     double precision NOT NULL DEFAULT 0,
    PRIMARY KEY (hora, src, dst, dport, proto)
) PARTITION BY RANGE (hora);
CREATE INDEX IF NOT EXISTS fluxos_hora_src ON fluxos_hora (src, hora);
CREATE INDEX IF NOT EXISTS fluxos_hora_dst ON fluxos_hora (dst, hora);

-- Inventário de dispositivos internos
CREATE TABLE IF NOT EXISTS ativos (
    ip              inet PRIMARY KEY,
    mac             macaddr,
    mac_fonte       text,
    hostname        text,
    hostname_fonte  text,
    so              text,
    so_fonte        text,
    primeiro        timestamptz NOT NULL,
    ultimo          timestamptz NOT NULL,
    bytes_env       bigint NOT NULL DEFAULT 0,
    bytes_rec       bigint NOT NULL DEFAULT 0,
    conexoes        bigint NOT NULL DEFAULT 0,
    servicos        jsonb NOT NULL DEFAULT '{}',   -- {"445/tcp": {"servico": "smb", "primeiro": ts, "ultimo": ts}}
    software        jsonb NOT NULL DEFAULT '{}',   -- {"OpenSSH": {"versao": "9.6", "tipo": "SSH::SERVER", "ultimo": ts}}
    usuarios        jsonb NOT NULL DEFAULT '{}',   -- {"joao": ultimo_ts}
    risco           real NOT NULL DEFAULT 0,
    tags            text[] NOT NULL DEFAULT '{}',
    notas           text,
    atualizado      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ativos_ultimo ON ativos (ultimo DESC);
CREATE INDEX IF NOT EXISTS ativos_hostname ON ativos (lower(hostname));
CREATE INDEX IF NOT EXISTS ativos_risco ON ativos (risco DESC);

-- Domínios consultados (primeira vez visto, volume)
CREATE TABLE IF NOT EXISTS dominios (
    nome        text PRIMARY KEY,
    primeiro    timestamptz NOT NULL,
    ultimo      timestamptz NOT NULL,
    consultas   bigint NOT NULL DEFAULT 0,
    nxdomain    bigint NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS dominios_primeiro ON dominios (primeiro DESC);

-- Alertas (do Zeek e da engine NDR), deduplicados por chave dentro de uma janela
CREATE TABLE IF NOT EXISTS alertas (
    id            bigserial PRIMARY KEY,
    chave         text NOT NULL,
    origem        text NOT NULL,             -- zeek | ndr
    regra         text NOT NULL,             -- ex.: Alertas::Varredura_Horizontal
    nome          text NOT NULL,
    descricao     text,
    categoria     text,
    severidade    text NOT NULL CHECK (severidade IN ('critica','alta','media','baixa','info')),
    src           inet,
    dst           inet,
    porta         integer,
    proto         text,
    primeiro      timestamptz NOT NULL,
    ultimo        timestamptz NOT NULL,
    contagem      integer NOT NULL DEFAULT 1,
    evidencias    jsonb NOT NULL DEFAULT '[]',
    uids          text[] NOT NULL DEFAULT '{}',
    mitre         jsonb NOT NULL DEFAULT '[]',
    recomendacao  text,
    status        text NOT NULL DEFAULT 'novo'
                  CHECK (status IN ('novo','em_investigacao','confirmado','falso_positivo','mitigado','encerrado')),
    responsavel   text,
    incidente_id  bigint,
    criado        timestamptz NOT NULL DEFAULT now(),
    atualizado    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS alertas_chave ON alertas (chave, ultimo DESC);
CREATE INDEX IF NOT EXISTS alertas_ultimo ON alertas (ultimo DESC);
CREATE INDEX IF NOT EXISTS alertas_src ON alertas (src, ultimo DESC);
CREATE INDEX IF NOT EXISTS alertas_dst ON alertas (dst, ultimo DESC);
CREATE INDEX IF NOT EXISTS alertas_status ON alertas (status, ultimo DESC);
CREATE INDEX IF NOT EXISTS alertas_regra ON alertas (regra, ultimo DESC);

CREATE TABLE IF NOT EXISTS alertas_historico (
    id         bigserial PRIMARY KEY,
    alerta_id  bigint NOT NULL REFERENCES alertas(id) ON DELETE CASCADE,
    ts         timestamptz NOT NULL DEFAULT now(),
    usuario    text NOT NULL,
    campo      text NOT NULL,
    de         text,
    para       text
);
CREATE INDEX IF NOT EXISTS alertas_historico_alerta ON alertas_historico (alerta_id, ts);

-- Volume ingerido por hora e por log (eventos analisados, saúde da ingestão)
CREATE TABLE IF NOT EXISTS ingestao (
    hora         timestamptz NOT NULL,
    log          text NOT NULL,
    eventos      bigint NOT NULL DEFAULT 0,
    descartados  bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (hora, log)
);

-- Batimento dos serviços da plataforma (monitoramento da própria aplicação)
CREATE TABLE IF NOT EXISTS servico_status (
    nome  text PRIMARY KEY,
    ts    timestamptz NOT NULL,
    info  jsonb NOT NULL DEFAULT '{}'
);

-- Junta mapas {"chave": {"primeiro": ts, "ultimo": ts, ...}} mantendo o primeiro mais antigo
CREATE OR REPLACE FUNCTION ndr_mesclar_vistos(a jsonb, b jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(jsonb_object_agg(k,
        CASE WHEN a ? k AND b ? k THEN
                 (a -> k) || (b -> k) || jsonb_build_object('primeiro',
                     least((a -> k ->> 'primeiro')::float8, (b -> k ->> 'primeiro')::float8))
             WHEN b ? k THEN b -> k
             ELSE a -> k END), '{}'::jsonb)
    FROM (SELECT jsonb_object_keys(coalesce(a, '{}')) AS k
          UNION SELECT jsonb_object_keys(coalesce(b, '{}'))) ks
$$;

-- Confiabilidade da fonte de um nome/MAC/SO (maior = mais confiável)
CREATE OR REPLACE FUNCTION ndr_prioridade_fonte(f text) RETURNS int
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE f WHEN 'manual' THEN 9 WHEN 'dhcp' THEN 5 WHEN 'ntlm' THEN 4 WHEN 'kerberos' THEN 4
                  WHEN 'software' THEN 4 WHEN 'dns_ptr' THEN 3 WHEN 'user-agent' THEN 3
                  WHEN 'ssh' THEN 3 WHEN 'dns_a' THEN 2 WHEN 'conn' THEN 1 ELSE 0 END
$$;
