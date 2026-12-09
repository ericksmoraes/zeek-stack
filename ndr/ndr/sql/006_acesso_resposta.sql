-- Fase 8: usuários e perfis, chaves de API, ações de resposta, envios (notificações/Wazuh)

CREATE TABLE IF NOT EXISTS usuarios (
    login          text PRIMARY KEY,
    nome           text,
    email          text,
    perfil         text NOT NULL CHECK (perfil IN ('admin', 'analista', 'leitura')),
    senha_hash     text NOT NULL,
    ativo          boolean NOT NULL DEFAULT true,
    trocar_senha   boolean NOT NULL DEFAULT true,     -- obriga a trocar no próximo login
    sessao_versao  integer NOT NULL DEFAULT 1,        -- muda ao trocar senha/desativar: derruba as sessões
    criado         timestamptz NOT NULL DEFAULT now(),
    criado_por     text,
    ultimo_login   timestamptz
);

CREATE TABLE IF NOT EXISTS chaves_api (
    id          bigserial PRIMARY KEY,
    nome        text NOT NULL,
    prefixo     text NOT NULL UNIQUE,
    hash        text NOT NULL,                         -- sha256 da chave inteira (a chave não é guardada)
    perfil      text NOT NULL CHECK (perfil IN ('leitura', 'analista')),
    ativo       boolean NOT NULL DEFAULT true,
    criado      timestamptz NOT NULL DEFAULT now(),
    criado_por  text NOT NULL,
    ultimo_uso  timestamptz,
    expira      timestamptz
);

CREATE TABLE IF NOT EXISTS acoes_resposta (
    id             bigserial PRIMARY KEY,
    tipo           text NOT NULL,                      -- bloquear_ip | isolar_maquina | webhook
    alvo           text NOT NULL,                      -- IP bloqueado / máquina isolada
    parametros     jsonb NOT NULL DEFAULT '{}',
    alerta_id      bigint REFERENCES alertas(id) ON DELETE SET NULL,
    incidente_id   bigint REFERENCES incidentes(id) ON DELETE SET NULL,
    justificativa  text,
    modo           text NOT NULL CHECK (modo IN ('simulacao', 'execucao')),
    status         text NOT NULL CHECK (status IN ('simulada', 'pendente', 'executada', 'falhou', 'rejeitada')),
    plano          jsonb,                              -- o que seria/será feito (agentes, comando)
    resultado      jsonb,
    solicitado_por text NOT NULL,
    solicitado_em  timestamptz NOT NULL DEFAULT now(),
    decidido_por   text,
    decidido_em    timestamptz
);
CREATE INDEX IF NOT EXISTS acoes_resposta_status ON acoes_resposta (status, solicitado_em DESC);

-- Registro de cada envio (notificação, Wazuh, webhook): saúde das integrações
CREATE TABLE IF NOT EXISTS envios (
    id         bigserial PRIMARY KEY,
    ts         timestamptz NOT NULL DEFAULT now(),
    canal      text NOT NULL,
    alerta_id  bigint,
    sucesso    boolean NOT NULL,
    detalhe    text
);
CREATE INDEX IF NOT EXISTS envios_ts ON envios (ts DESC);
