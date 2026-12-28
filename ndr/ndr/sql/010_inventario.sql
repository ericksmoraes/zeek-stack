-- Inventário autorizado da empresa: máquinas conhecidas por MAC e/ou hostname.
-- Uma máquina vista na rede que não bate com nenhuma linha gera NDR::Ativo_Nao_Autorizado.
CREATE TABLE IF NOT EXISTS ativos_autorizados (
    id           bigserial PRIMARY KEY,
    mac          macaddr,
    hostname     text,                  -- nome curto, minúsculo; aceita * e ?
    descricao    text,
    responsavel  text,
    ativo        boolean NOT NULL DEFAULT true,
    criado       timestamptz NOT NULL DEFAULT now(),
    criado_por   text NOT NULL,
    CHECK (mac IS NOT NULL OR hostname IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS ativos_autorizados_unico
    ON ativos_autorizados (coalesce(mac::text, ''), coalesce(hostname, ''));

-- nome curto e minúsculo para comparar (NB-JOAO.empresa.local -> nb-joao)
CREATE OR REPLACE FUNCTION ndr_host_curto(h text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT nullif(lower(split_part(btrim(coalesce(h, '')), '.', 1)), '')
$$;

-- a máquina (mac, hostname) está no inventário?
--   criterio 'qualquer': basta o MAC ou o hostname bater com uma linha
--   criterio 'ambos'   : a linha precisa bater em tudo que ela informa (MAC e hostname)
CREATE OR REPLACE FUNCTION ndr_autorizado(m macaddr, h text, criterio text) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM ativos_autorizados z
        WHERE z.ativo AND (
            CASE WHEN criterio = 'ambos' THEN
                (z.mac IS NULL OR z.mac = m)
                AND (z.hostname IS NULL OR ndr_host_curto(h) LIKE replace(replace(replace(z.hostname, '_', '\_'), '*', '%'), '?', '_'))
            ELSE
                (z.mac IS NOT NULL AND z.mac = m)
                OR (z.hostname IS NOT NULL AND ndr_host_curto(h) LIKE replace(replace(replace(z.hostname, '_', '\_'), '*', '%'), '?', '_'))
            END))
$$;
