-- Fase 7: investigações (incidentes), notas, consultas salvas de threat hunting

CREATE TABLE IF NOT EXISTS incidentes (
    id            bigserial PRIMARY KEY,
    titulo        text NOT NULL,
    descricao     text,
    severidade    text NOT NULL CHECK (severidade IN ('critica','alta','media','baixa','info')),
    status        text NOT NULL DEFAULT 'novo'
                  CHECK (status IN ('novo','em_investigacao','confirmado','falso_positivo','mitigado','encerrado')),
    responsavel   text,
    conclusao     text,
    criado_por    text NOT NULL,
    criado        timestamptz NOT NULL DEFAULT now(),
    atualizado    timestamptz NOT NULL DEFAULT now(),
    encerrado_em  timestamptz
);
CREATE INDEX IF NOT EXISTS incidentes_status ON incidentes (status, atualizado DESC);
CREATE INDEX IF NOT EXISTS alertas_incidente ON alertas (incidente_id) WHERE incidente_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS incidente_notas (
    id            bigserial PRIMARY KEY,
    incidente_id  bigint NOT NULL REFERENCES incidentes(id) ON DELETE CASCADE,
    ts            timestamptz NOT NULL DEFAULT now(),
    usuario       text NOT NULL,
    texto         text NOT NULL
);

CREATE TABLE IF NOT EXISTS incidente_historico (
    id            bigserial PRIMARY KEY,
    incidente_id  bigint NOT NULL REFERENCES incidentes(id) ON DELETE CASCADE,
    ts            timestamptz NOT NULL DEFAULT now(),
    usuario       text NOT NULL,
    campo         text NOT NULL,
    de            text,
    para          text
);
CREATE INDEX IF NOT EXISTS incidente_historico_inc ON incidente_historico (incidente_id, ts);

CREATE TABLE IF NOT EXISTS consultas_salvas (
    id          bigserial PRIMARY KEY,
    nome        text NOT NULL,
    descricao   text,
    consulta    jsonb NOT NULL,
    criado_por  text NOT NULL,
    criado      timestamptz NOT NULL DEFAULT now()
);
