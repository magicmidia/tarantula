-- 05-T8 (terminal remoto, v1 somente leitura): o USO UNICO da `TerminalAuthorization`. O AGENT grava o `id` da
-- autorizacao ANTES de abrir qualquer socket (passo 5 da ordem fixa); uma repeticao (o mesmo quadro reenviado, ou o
-- reinicio do AGENT com o quadro ainda valido) bate na chave e e recusada (`refused_replay`). O reinicio nao apaga o
-- registro. Nao ha tabela de sessao: as sessoes vivem na memoria e morrem com o processo.
--
-- O banco e o da organizacao (um por organizacao), entao o `id` de uma organizacao nunca colide com o de outra.
-- Itens vencidos ha mais de 1 hora sao purgados (o AGENT recusa autorizacao vencida de qualquer modo).
CREATE TABLE terminal_authorization_uses (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    valid_until INTEGER NOT NULL,
    used_at INTEGER NOT NULL
) WITHOUT ROWID;
