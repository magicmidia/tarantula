-- Retencao local pos-recibo (02-T15, P-22): instante (UTC, segundos) do commit
-- central contido no recibo autenticado. Coluna apenas de selecao: a purga
-- reabre o recibo cifrado e so apaga quando ele confirma este valor. Linhas
-- anteriores a esta migracao ficam NULL e sao preenchidas pela purga.
ALTER TABLE event_receipts ADD COLUMN confirmed_at_unix INTEGER;

CREATE INDEX event_receipts_confirmed_at
    ON event_receipts (confirmed_at_unix)
    WHERE confirmed_at_unix IS NOT NULL;
