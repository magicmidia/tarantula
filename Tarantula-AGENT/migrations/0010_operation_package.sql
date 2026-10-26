-- 02-T13: o pacote de operacao assinado do SERVER (um banco SQLite por organizacao, entao um pacote
-- por (AGENT, organizacao)).
--
-- `operation_package` guarda o pacote COMPLETO como chegou (corpo serializado e assinatura Ed25519 do
-- SERVER) mais o resumo que as decisoes locais leem sem decodificar o corpo. `revision` e o PISO: so
-- cresce (o UPDATE exige uma revisao estritamente maior) e a linha nunca e apagada; um pacote com
-- revisao menor, ou igual com outro conteudo, e recusado. `sealed` e o selo AEAD da chave da
-- organizacao sobre (organizacao, revisao, validade, politica, primeiro vencimento, SHA-256 do corpo e
-- da assinatura): impede forjar a validade ou a politica editando a linha; a assinatura do SERVER
-- continua guardada para quem a quiser reverificar. NAO impede restaurar uma copia inteira e antiga do
-- arquivo (o piso volta junto): isso e do ambiente (ver CONTRATO-OND-03, "Pacote de operacao").
CREATE TABLE operation_package (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL CHECK (revision > 0),
    valid_until_unix INTEGER NOT NULL,
    expiration_policy TEXT NOT NULL CHECK (expiration_policy IN ('affected_operations', 'organization')),
    -- Menor vencimento entre as agendas ativas e as referencias de credencial do pacote (NULL: nenhum).
    earliest_item_expiry_unix INTEGER,
    body BLOB NOT NULL,
    body_sha256 BLOB NOT NULL CHECK (length(body_sha256) = 32),
    signature BLOB NOT NULL,
    sealed BLOB NOT NULL
);

-- Chaves de host entregues pelo pacote (03-T5 + 02-T13): `server_revision` e a revisao da chave no
-- SERVER e `package_revision` a revisao do pacote que a gravou; as duas entram na AAD do selo (a
-- migracao 0008 explica por que o selo, sozinho, nao impedia REVERTER uma linha). Uma linha aprovada
-- ou revogada so vale se `package_revision` for a do pacote corrente (0 enquanto nao ha pacote); uma
-- candidata, que nunca decide confianca, vale com qualquer valor. Linhas antigas (selo da versao 1
-- da AAD) deixam de abrir: so tiram confianca.
ALTER TABLE host_keys ADD COLUMN server_revision INTEGER NOT NULL DEFAULT 0 CHECK (server_revision >= 0);
ALTER TABLE host_keys ADD COLUMN package_revision INTEGER NOT NULL DEFAULT 0 CHECK (package_revision >= 0);
