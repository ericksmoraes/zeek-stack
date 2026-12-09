-- Fase 5: catálogo de regras (MITRE), indicadores de ameaça e consultas externas

CREATE TABLE IF NOT EXISTS regras (
    regra         text PRIMARY KEY,
    nome          text NOT NULL,
    descricao     text,
    categoria     text,
    severidade    text,
    mitre         jsonb NOT NULL DEFAULT '[]',
    recomendacao  text,
    origem        text NOT NULL,          -- zeek | ndr
    atualizado    timestamptz NOT NULL DEFAULT now()
);

-- Uma linha por (alerta, técnica): base do painel MITRE ATT&CK
CREATE OR REPLACE VIEW vw_mitre_alertas AS
SELECT a.id AS alerta_id, a.regra, a.ultimo, a.severidade, a.status, host(a.src) AS src, host(a.dst) AS dst,
       m ->> 'tatica' AS tatica, m ->> 'tatica_id' AS tatica_id,
       m ->> 'tecnica_id' AS tecnica_id, m ->> 'tecnica' AS tecnica,
       m ->> 'subtecnica_id' AS subtecnica_id, m ->> 'subtecnica' AS subtecnica
FROM alertas a CROSS JOIN LATERAL jsonb_array_elements(a.mitre) AS m;

-- Indicadores de ameaça (listas públicas, abuse.ch, AbuseIPDB, MISP, manuais)
CREATE TABLE IF NOT EXISTS indicadores (
    valor      text NOT NULL,
    tipo       text NOT NULL,          -- ADDR, SUBNET, DOMAIN, URL, FILE_HASH, CERT_HASH, EMAIL
    fonte      text NOT NULL,
    descricao  text,
    confianca  smallint NOT NULL,      -- 0 a 100
    rede       cidr,                   -- preenchido para ADDR/SUBNET (busca por IP)
    primeiro   timestamptz NOT NULL,
    ultimo     timestamptz NOT NULL,   -- última vez que a fonte publicou o indicador
    expira     timestamptz NOT NULL,   -- validade: depois disso é ignorado
    PRIMARY KEY (valor, tipo, fonte)
);
CREATE INDEX IF NOT EXISTS indicadores_valor ON indicadores (valor);
CREATE INDEX IF NOT EXISTS indicadores_rede ON indicadores USING gist (rede inet_ops) WHERE rede IS NOT NULL;
CREATE INDEX IF NOT EXISTS indicadores_expira ON indicadores (expira);

-- Cache das consultas a serviços externos (evita repetir e respeita os limites das APIs)
CREATE TABLE IF NOT EXISTS intel_cache (
    valor     text NOT NULL,
    provedor  text NOT NULL,
    ts        timestamptz NOT NULL,
    resposta  jsonb NOT NULL,
    PRIMARY KEY (valor, provedor)
);

-- Trilha de toda consulta que saiu para a internet (controle de privacidade)
CREATE TABLE IF NOT EXISTS consultas_externas (
    id        bigserial PRIMARY KEY,
    ts        timestamptz NOT NULL DEFAULT now(),
    provedor  text NOT NULL,
    valor     text NOT NULL,
    motivo    text NOT NULL,
    usuario   text,
    sucesso   boolean NOT NULL,
    detalhe   text
);
CREATE INDEX IF NOT EXISTS consultas_externas_ts ON consultas_externas (ts DESC);

ALTER TABLE alertas ADD COLUMN IF NOT EXISTS enriquecimento jsonb;
