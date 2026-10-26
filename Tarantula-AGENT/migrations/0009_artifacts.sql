-- 03-T11: artefatos de configuracao coletados, guardados cifrados no disco do AGENT (o conteudo fica
-- em `artifacts/<id>.tab`; aqui so o que o AGENT precisa saber para envia-los e para libera-los).
--
--   writing   o arquivo ainda esta sendo gravado: nunca e enviado e e descartado na recuperacao;
--   pending   gravado, hash final e tamanho conhecidos, ainda SEM commit no SERVER: nunca e apagado
--             (DEC-025), nem para abrir espaco;
--   committed o SERVER confirmou o commit duravel (recibo conferido): so agora o arquivo local pode
--             ser purgado, depois da retencao local.
CREATE TABLE artifacts (
    artifact_id TEXT PRIMARY KEY NOT NULL CHECK (length(artifact_id) = 32),
    organization_id TEXT NOT NULL,
    asset_id TEXT,
    representation TEXT NOT NULL CHECK (representation IN ('raw', 'normalized', 'sanitized')),
    sha256 BLOB NOT NULL CHECK (length(sha256) = 32),
    size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
    block_size INTEGER NOT NULL CHECK (block_size > 0),
    created_at_unix INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'writing' CHECK (state IN ('writing', 'pending', 'committed')),
    central_artifact_id BLOB CHECK (central_artifact_id IS NULL OR length(central_artifact_id) = 16),
    central_commit_id BLOB CHECK (central_commit_id IS NULL OR length(central_commit_id) = 16),
    committed_at_unix INTEGER,
    confirmed_at_unix INTEGER,
    CHECK ((state = 'committed') = (central_commit_id IS NOT NULL AND central_artifact_id IS NOT NULL
                                    AND confirmed_at_unix IS NOT NULL))
);

CREATE INDEX artifacts_by_state ON artifacts (state, created_at_unix);
