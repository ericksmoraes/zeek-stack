-- Permissões do papel ndr_console (a console web). Lê tudo; só altera o que a tela precisa.
GRANT CONNECT, TEMPORARY ON DATABASE ndr TO ndr_console;
GRANT USAGE ON SCHEMA public TO ndr_console;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ndr_console;
GRANT UPDATE (status, responsavel, atualizado, incidente_id) ON alertas TO ndr_console;
GRANT INSERT ON alertas_historico, consultas_externas TO ndr_console;
GRANT INSERT, UPDATE ON intel_cache TO ndr_console;
GRANT INSERT, UPDATE ON incidentes TO ndr_console;
GRANT INSERT ON incidente_notas, incidente_historico TO ndr_console;
GRANT INSERT, DELETE ON consultas_salvas TO ndr_console;
GRANT UPDATE (hostname, hostname_fonte, so, so_fonte, so_confianca, tags, notas, atualizado) ON ativos TO ndr_console;
-- fase 8: usuários, chaves de API e ações de resposta (envios só leitura)
GRANT INSERT ON usuarios TO ndr_console;
GRANT UPDATE (nome, email, perfil, senha_hash, ativo, trocar_senha, sessao_versao, ultimo_login) ON usuarios TO ndr_console;
GRANT INSERT ON chaves_api TO ndr_console;
GRANT UPDATE (ativo, ultimo_uso) ON chaves_api TO ndr_console;
GRANT INSERT ON acoes_resposta TO ndr_console;
GRANT UPDATE (status, plano, resultado, decidido_por, decidido_em) ON acoes_resposta TO ndr_console;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ndr_console;
ALTER DEFAULT PRIVILEGES FOR ROLE ndr IN SCHEMA public GRANT SELECT ON TABLES TO ndr_console;
-- exceções (whitelist)
GRANT INSERT, DELETE ON supressoes TO ndr_console;
GRANT UPDATE (ativo, motivo) ON supressoes TO ndr_console;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ndr_console;
-- inventário autorizado
GRANT INSERT, DELETE ON ativos_autorizados TO ndr_console;
GRANT UPDATE (ativo, descricao, responsavel) ON ativos_autorizados TO ndr_console;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ndr_console;
-- unidades remotas (console concentradora)
GRANT INSERT, DELETE ON unidades TO ndr_console;
GRANT UPDATE (base_url, chave_cifrada, verificar_tls, ativo, ultimo_ok, ultimo_erro) ON unidades TO ndr_console;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ndr_console;
