-- 03-T5: chaves de host SSH por ativo (um banco SQLite por organizacao) e contador local de falhas
-- de autenticacao. Impressao digital = SHA-256 da chave publica no formato do OpenSSH
-- (`SHA256:` + 43 caracteres base64); a chave publica em si nao e guardada.

-- `sealed` autentica (AES-256-GCM da chave da organizacao, AAD = organizacao, ativo, algoritmo,
-- impressao digital e estado) a tupla que decide a confianca. IMPEDE FORJAR: uma linha editada fora
-- do AGENT (promover candidata, trocar o estado) ou copiada de outra organizacao deixa de abrir e e
-- ignorada. NAO IMPEDE REVERTER: devolver uma linha antiga com selo valido (ex.: uma aprovada que
-- depois foi revogada), restaurar uma copia antiga do arquivo ou apagar linhas nao e detectado; essa
-- defesa e do SERVER (`revision` no que o selo autentica e piso por ativo na entrega, CONTRATO-OND-03).
-- Contadores e `reported` nao decidem confianca e ficam fora do selo.
-- `algorithm` e a lista canonica de tipos de chave (a mesma do SERVER, 0100): sinonimos de assinatura
-- como `rsa-sha2-512` nao sao tipos de chave.
CREATE TABLE host_keys (
    asset_id TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 64),
    algorithm TEXT NOT NULL CHECK (algorithm IN (
        'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')),
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 50 AND substr(fingerprint, 1, 7) = 'SHA256:'),
    state TEXT NOT NULL CHECK (state IN ('candidate', 'approved', 'revoked')),
    first_seen_unix INTEGER NOT NULL,
    last_seen_unix INTEGER NOT NULL,
    seen_count INTEGER NOT NULL CHECK (seen_count >= 0),
    -- 0 = candidata ainda nao entregue ao SERVER.
    reported INTEGER NOT NULL DEFAULT 0 CHECK (reported IN (0, 1)),
    sealed BLOB NOT NULL,
    PRIMARY KEY (asset_id, fingerprint)
) WITHOUT ROWID;

-- No maximo uma aprovada por ativo e algoritmo. (Sem outros indices: as tabelas sao pequenas e
-- limitadas, e o banco da organizacao tem teto de paginas que os testes de capacidade exercitam.)
CREATE UNIQUE INDEX host_keys_one_approved
    ON host_keys (asset_id, algorithm) WHERE state = 'approved';

-- Alertas de chave alterada (ou de chave revogada reapresentada), ate o SERVER confirmar a entrega
-- (entao a linha e apagada: a tabela so guarda o que falta entregar).
CREATE TABLE host_key_alerts (
    id INTEGER PRIMARY KEY,
    asset_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('changed', 'revoked_seen')),
    algorithm TEXT NOT NULL CHECK (algorithm IN (
        'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')),
    expected_fingerprint TEXT,
    seen_fingerprint TEXT NOT NULL,
    seen_unix INTEGER NOT NULL
);

-- Falhas consecutivas de senha/chave por ativo e perfil de credencial (`credential_ref` nao e
-- segredo: id do perfil + revisao do segredo, para que trocar a credencial zere a contagem).
-- A tentativa e contada ANTES de enviar a credencial e zerada no sucesso: uma queda no meio nao
-- apaga a falha.
CREATE TABLE ssh_auth_failures (
    asset_id TEXT NOT NULL,
    credential_ref TEXT NOT NULL CHECK (length(credential_ref) BETWEEN 1 AND 128),
    failures INTEGER NOT NULL CHECK (failures >= 0),
    last_attempt_unix INTEGER NOT NULL,
    PRIMARY KEY (asset_id, credential_ref)
) WITHOUT ROWID;
