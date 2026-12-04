-- 04-T6/T7 (DEC-070/071): o pacote assinado leva o estado da organizacao (campo 25 do corpo). O resumo local o guarda
-- (0 = ativa, 1 = suspensa pelo SERVER) e o selo o cobre so quando suspensa. Linhas antigas: 0 (ativa).
ALTER TABLE operation_package ADD COLUMN organization_suspended INTEGER NOT NULL DEFAULT 0 CHECK (organization_suspended IN (0, 1));
