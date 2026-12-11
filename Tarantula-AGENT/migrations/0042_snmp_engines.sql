-- B7: engine ID SNMPv3 por ativo (um banco SQLite por organizacao). `learned` = o primeiro engine confirmado por uma resposta
-- AUTENTICADA (confianca no primeiro uso): fixa o ativo localmente ate o pacote assinado trazer o do SERVER, e e relatado ate o
-- SERVER confirmar (`reported`). `changed` = engine diferente do fixado, vista e recusada: so existe ate o SERVER confirmar o
-- relato (entao a linha e apagada); no maximo 8 por ativo (o AGENT nao guarda lixo de um equipamento hostil).
-- NAO ha selo AEAD (diferente de `host_keys`): apagar uma linha so devolve o ativo ao primeiro uso e o SERVER, que decide pelo
-- registro dele, alerta a divergencia; editar a linha exige escrita no arquivo local (ver `docs/arquitetura/ond03/B7-snmp-engine-id.md`).
CREATE TABLE snmp_engines (
    asset_id TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 64),
    engine_id BLOB NOT NULL CHECK (length(engine_id) BETWEEN 5 AND 32),
    kind TEXT NOT NULL CHECK (kind IN ('learned', 'changed')),
    reported INTEGER NOT NULL DEFAULT 0 CHECK (reported IN (0, 1)),
    PRIMARY KEY (asset_id, engine_id)
) WITHOUT ROWID;

-- No maximo um engine aprendido por ativo.
CREATE UNIQUE INDEX snmp_engines_one_learned ON snmp_engines (asset_id) WHERE kind = 'learned';
