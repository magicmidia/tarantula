-- 07-T8 (PERF): índice por AGENT das agendas de status. `assigned_agent_status_schedules` (0021/0027), chamada a cada
-- abertura de sessão por `operation_package_snapshot` (0140), lê TODAS as agendas do AGENT na organização, ativas e
-- revogadas (o pacote leva as revogadas como lápide). O único índice com esse prefixo, `agent_status_schedules_delivery`,
-- é parcial (`WHERE status = 'active'`) e o planejador não pode usá-lo para uma leitura que também quer as revogadas:
-- a leitura virava varredura sequencial da tabela inteira, com a política de linha avaliada em cada linha.
-- Medido (carga-2026-11-13.md): 899 ms por sessão com 100 000 agendas contra 4,8 ms com este índice; a 5 000 AGENTs o
-- SERVER colapsava sem ele.
-- CREATE INDEX comum, sem CONCURRENTLY: o executor de migrações (sqlx) roda cada arquivo numa transação, onde CONCURRENTLY
-- não existe. A construção bloqueia só a escrita da tabela (agendas mudam por ação de administrador; a leitura segue) e
-- leva segundos mesmo com 100 000 linhas.
CREATE INDEX agent_status_schedules_by_agent
    ON tarantula.agent_status_schedules (agent_instance_id, organization_id);
