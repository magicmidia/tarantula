-- Testemunha do ancora de tempo (02-T14): copia autenticada da geracao e do maior
-- instante confiavel ja aceitos, guardada FORA do arquivo da ancora. Se o arquivo
-- da ancora for apagado ou restaurado de uma copia antiga, a geracao dele fica
-- abaixo da testemunha e o retrocesso e detectado. So cresce.
CREATE TABLE time_witness (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    generation INTEGER NOT NULL CHECK (generation > 0),
    witness_ciphertext BLOB NOT NULL
);
