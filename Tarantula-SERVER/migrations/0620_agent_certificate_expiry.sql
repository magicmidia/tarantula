-- A4 (tela de AGENTs da WEB): a validade (`not_after`) da folha ativa de cada AGENT, visivel ao administrador.
--
-- Leitura = `agent_certificate_expiries`, SECURITY DEFINER com search_path fixo, no molde de `agent_storage_states` (0610):
-- so quem pode ler os AGENTs da organizacao (`agent_admin_access`, 0061), so de vinculo ATIVO e so dos AGENTs pedidos.
-- Devolve so o instante (nunca o DER, o numero de serie ou o fingerprint). Um AGENT sem folha ativa com `not_after`
-- (modo `external`, cuja validade o SERVER nao conhece) nao tem linha: a API mostra `null`, nunca um palpite.
-- Com mais de uma folha ativa (renovacao ainda nao usada) vale a que vence por ultimo.

CREATE FUNCTION tarantula.agent_certificate_expiries(target_organization_id text, target_agent_ids bytea[])
RETURNS TABLE(agent_instance_id bytea, not_after_unix_seconds bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT certificate.agent_instance_id,
           floor(extract(epoch FROM max(certificate.not_after)))::bigint
    FROM tarantula.agent_certificates certificate
    JOIN tarantula.agent_organization_bindings binding
      ON binding.agent_instance_id = certificate.agent_instance_id
     AND binding.organization_id = target_organization_id
    WHERE binding.status = 'active'
      AND certificate.status = 'active'
      AND certificate.not_after IS NOT NULL
      AND certificate.agent_instance_id = ANY (target_agent_ids)
      AND tarantula.agent_admin_access(target_organization_id, false)
    GROUP BY certificate.agent_instance_id
$$;
REVOKE ALL ON FUNCTION tarantula.agent_certificate_expiries(text, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_certificate_expiries(text, bytea[]) TO tarantula_runtime;
