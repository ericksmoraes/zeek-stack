-- Sem exceções duplicadas: junta as repetidas (mantém a mais antiga e soma os acertos)
WITH g AS (
    SELECT id, min(id) OVER w AS manter, sum(acertos) OVER w AS total, max(ultimo_acerto) OVER w AS ult,
           bool_or(ativo) OVER w AS algum_ativo
    FROM supressoes
    WINDOW w AS (PARTITION BY tipo, lower(valor), lower(coalesce(regra, '')), direcao)
)
UPDATE supressoes s SET acertos = g.total, ultimo_acerto = g.ult, ativo = g.algum_ativo
FROM g WHERE s.id = g.id AND g.id = g.manter;

DELETE FROM supressoes s USING supressoes o
WHERE s.tipo = o.tipo AND lower(s.valor) = lower(o.valor) AND lower(coalesce(s.regra, '')) = lower(coalesce(o.regra, ''))
  AND s.direcao = o.direcao AND s.id > o.id;

CREATE UNIQUE INDEX IF NOT EXISTS supressoes_unica
    ON supressoes (tipo, lower(valor), lower(coalesce(regra, '')), direcao);
