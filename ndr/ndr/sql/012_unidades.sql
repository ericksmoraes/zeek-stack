-- Unidades remotas para a console concentradora (multi-sensor).
-- A concentradora guarda o endereço de cada unidade e uma chave de API dela,
-- cifrada (nunca em texto puro). A console seleciona a unidade e consulta a API
-- daquela unidade; não há soma entre unidades.
CREATE TABLE IF NOT EXISTS unidades (
    id             serial PRIMARY KEY,
    nome           text NOT NULL UNIQUE,
    base_url       text NOT NULL,              -- ex.: https://10.100.22.220:8443
    chave_cifrada  text NOT NULL,              -- chave de API da unidade, cifrada (Fernet)
    verificar_tls  boolean NOT NULL DEFAULT true,
    ativo          boolean NOT NULL DEFAULT true,
    criado         timestamptz NOT NULL DEFAULT now(),
    criado_por     text,
    ultimo_ok      timestamptz,               -- último teste de conexão bem-sucedido
    ultimo_erro    text                        -- última falha de conexão (para a tela)
);
