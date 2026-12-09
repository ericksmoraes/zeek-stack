-- Sistema operacional por votação: cada evidência (software do Zeek, banner SSH, User-Agent de navegador)
-- vira um voto; o SO do ativo é o mais votado, com confiança. Antes era "a última evidência ganha",
-- e um único User-Agent falso (ferramentas e malware usam "Windows NT 5.1") trocava o SO.
ALTER TABLE ativos ADD COLUMN IF NOT EXISTS so_votos jsonb NOT NULL DEFAULT '{}';
ALTER TABLE ativos ADD COLUMN IF NOT EXISTS so_confianca text;

-- {"Windows 10/11": {"user-agent": 12, "software": 1, "ultimo": 1765000000}} + outro mapa igual = soma
CREATE OR REPLACE FUNCTION ndr_somar_votos(a jsonb, b jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(jsonb_object_agg(so, v), '{}'::jsonb) FROM (
        SELECT so, jsonb_object_agg(f, CASE WHEN f = 'ultimo' THEN mx ELSE sm END) AS v
        FROM (SELECT x.so, e.key AS f, sum(e.value::numeric) AS sm, max(e.value::numeric) AS mx
              FROM (SELECT key AS so, value FROM jsonb_each(coalesce(a, '{}'::jsonb))
                    UNION ALL SELECT key, value FROM jsonb_each(coalesce(b, '{}'::jsonb))) x,
                   jsonb_each(x.value) e
              GROUP BY x.so, e.key) y
        GROUP BY so) z
$$;

-- Decide o SO a partir dos votos dos últimos 30 dias. Pesos: software (Zeek) 5, SSH 4, navegador 1.
CREATE OR REPLACE FUNCTION ndr_decidir_so(v jsonb, OUT so text, OUT fonte text, OUT confianca text)
LANGUAGE sql STABLE AS $$
    WITH c AS (
        SELECT key AS so,
               least(coalesce((value ->> 'software')::numeric, 0), 20) * 5
             + least(coalesce((value ->> 'ssh')::numeric, 0), 20) * 4
             + least(coalesce((value ->> 'user-agent')::numeric, 0), 50) AS pontos,
               CASE WHEN coalesce((value ->> 'software')::numeric, 0) > 0 THEN 'software'
                    WHEN coalesce((value ->> 'ssh')::numeric, 0) > 0 THEN 'ssh' ELSE 'user-agent' END AS fonte
        FROM jsonb_each(coalesce(v, '{}'::jsonb))
        WHERE coalesce((value ->> 'ultimo')::float8, 0) > extract(epoch FROM now()) - 30 * 86400
    ), t AS (SELECT sum(pontos) AS tot, count(*) FILTER (WHERE pontos >= 3) AS n FROM c),
    topo AS (SELECT * FROM c ORDER BY pontos DESC, so LIMIT 1)
    SELECT CASE WHEN topo.pontos < 3 THEN NULL
                WHEN topo.pontos / t.tot < 0.5 AND t.n >= 3 THEN 'vários sistemas (proxy, NAT ou servidor de terminal?)'
                ELSE topo.so END,
           CASE WHEN topo.pontos < 3 THEN NULL
                WHEN topo.pontos / t.tot < 0.5 AND t.n >= 3 THEN 'votos' ELSE topo.fonte END,
           CASE WHEN topo.pontos < 3 THEN NULL
                WHEN topo.pontos >= 20 AND topo.pontos / t.tot >= 0.8 THEN 'alta'
                WHEN topo.pontos / t.tot >= 0.6 THEN 'media' ELSE 'baixa' END
    FROM topo, t
$$;

-- O SO aprendido do jeito antigo deixa de valer (exceto o informado manualmente) e é reaprendido.
UPDATE ativos SET so = NULL, so_fonte = NULL WHERE coalesce(so_fonte, '') <> 'manual';
UPDATE ativos SET so_confianca = 'manual' WHERE so_fonte = 'manual';
