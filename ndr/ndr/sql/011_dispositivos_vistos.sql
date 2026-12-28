-- Máquinas fora do inventário: novas (alertam ao aparecer) e conhecidas (vistas em vários dias,
-- param de alertar, mas continuam fora do inventário até alguém autorizar).
CREATE TABLE IF NOT EXISTS dispositivos_vistos (
    chave       text PRIMARY KEY,            -- mac:aa:bb:..  |  host:nb-joao  |  ip:10.0.0.8
    mac         macaddr,
    hostname    text,
    ultimo_ip   inet,
    primeiro    timestamptz NOT NULL,
    ultimo      timestamptz NOT NULL,
    dias        integer NOT NULL DEFAULT 1,  -- dias diferentes em que apareceu
    ultimo_dia  date NOT NULL,
    estado      text NOT NULL DEFAULT 'novo' CHECK (estado IN ('novo', 'conhecido')),
    conhecido_em timestamptz,
    alertado    timestamptz
);
CREATE INDEX IF NOT EXISTS dispositivos_vistos_ip ON dispositivos_vistos (ultimo_ip);

-- mesma chave que o motor usa (o MAC de roteador chega aqui já como NULL)
CREATE OR REPLACE FUNCTION ndr_chave_dispositivo(m macaddr, h text, ip inet) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN m IS NOT NULL THEN 'mac:' || m::text
                WHEN ndr_host_curto(h) IS NOT NULL THEN 'host:' || ndr_host_curto(h)
                ELSE 'ip:' || host(ip) END
$$;
