-- 05-T3, correção da revisão do Sênior (B1): um lote que o SERVER recusou de vez (`Rejected`: campo acima do teto,
-- vocabulário que ele não conhece) não vai ser aceito nunca, então é baixado do spool para a execução poder fechar,
-- mas a evidência que havia nele NÃO está no SERVER. A perda precisa aparecer: este contador vai ao resumo do fechamento
-- (`rejected_batches`) e faz a execução fechar `partial`, nunca `completed` limpo. Uma execução refeita (mesmo
-- `job_id`, nova tentativa) recomeça em zero (`insert_run`).
ALTER TABLE discovery_jobs ADD COLUMN rejected_batches INTEGER NOT NULL DEFAULT 0 CHECK (rejected_batches >= 0);
