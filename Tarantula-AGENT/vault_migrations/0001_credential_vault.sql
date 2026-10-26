-- 03-T10 (DEC-021): cofre local de credenciais de UMA organizacao, em arquivo proprio
-- (`vault.sqlite`), separado do spool (`state.sqlite`) e com migracoes proprias.
--
-- `issued_at` e o instante de emissao do pacote pelo SERVER: o pacote MAIS NOVO prevalece
-- (revisao, depois emissao), inclusive para ENCURTAR a validade.
-- O que vale como segredo ou como identificador de equipamento (tipo, usuario, campos) vive
-- SO dentro de `ciphertext` (AES-256-GCM). Em claro ficam `credential_id`, `revision` e
-- `valid_until`, porque o cofre precisa ordenar revisoes e achar vencimentos sem abrir tudo;
-- os tres entram na AAD de cada entrada, entao alterar um deles no arquivo faz a entrada deixar de
-- abrir (falha fechada), e trocar o texto cifrado entre credenciais tambem.
--
-- `vault_meta` guarda uma prova de chave: abrir o arquivo com outra chave (copia sem a chave
-- certa) falha antes de qualquer leitura.
CREATE TABLE vault_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    organization_id TEXT NOT NULL,
    key_check_nonce BLOB NOT NULL CHECK (length(key_check_nonce) = 12),
    key_check BLOB NOT NULL
);

CREATE TABLE credential_entries (
    credential_id TEXT PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 64),
    revision INTEGER NOT NULL CHECK (revision > 0),
    issued_at INTEGER NOT NULL,
    valid_until INTEGER NOT NULL,
    nonce BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 17 AND 65536)
);
CREATE INDEX credential_entries_valid_until ON credential_entries (valid_until);
