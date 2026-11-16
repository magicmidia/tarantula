-- 07-T19 (DEC-139, decisão do usuário em 16/11/2026): o segundo fator (TOTP) deixa de ser obrigatório por conta.
-- `users.mfa_enabled` (padrão TRUE para toda conta existente e nova) liga/desliga o fator DA CONTA; desligar exige sessão,
-- senha atual e um TOTP atual não reutilizado; ligar de novo exige um segredo NOVO provado com um código. O console do
-- SERVER liga/desliga sem o código (administrador global com senha). Nada aqui toca migração já integrada: toda rotina
-- refeita parte da ÚLTIMA definição (LICOES-REVISAO 12a): `consume_totp_step` (0005), `rotate_own_totp` (0016),
-- `change_own_password` (0035), `issue_recovery_material_body` e `recovery_actor_identity` (0031), `release_restore_hold`
-- (0512), `consume_recovery_material_body` (0030, única definição) e a política `audit_events_insert_scope` (0043).
--
-- Invariante que o BANCO impõe (além da API): um passo TOTP só é gasto numa conta com `mfa_enabled`. Quem gasta o
-- passo por `consume_totp_step`, `release_restore_hold` ou `issue_recovery_material_body` falha fechado numa conta com o
-- fator desligado, e `change_own_password` só aceita "sem TOTP" quando o fator está desligado. O runtime NÃO tem UPDATE
-- em `mfa_enabled` (só as rotinas abaixo, `SECURITY DEFINER`, o mudam). O segredo TOTP antigo permanece cifrado e
-- inerte enquanto o fator está desligado: ligar pelo console reativa o MESMO segredo, ligar pelo Perfil o troca.

ALTER TABLE tarantula.users ADD COLUMN mfa_enabled boolean NOT NULL DEFAULT true;

-- ---------------------------------------------------------------------------------------------
-- Leitura do login (sem sessão ainda): ausente = o chamador trata como ligado (falha fechada).
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.login_mfa_enabled(target_user_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT account.mfa_enabled INTO result FROM tarantula.users account WHERE account.id = target_user_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN result;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Um passo TOTP só é gasto numa conta com o fator ligado (0005 + `mfa_enabled`).
-- ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tarantula.consume_totp_step(target_user_id text, target_step bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id() THEN RETURN false; END IF;
    UPDATE tarantula.users SET last_totp_step = target_step
    WHERE id = target_user_id AND status = 'active' AND mfa_enabled AND last_totp_step < target_step;
    RETURN FOUND;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Desligar / ligar o PRÓPRIO fator (sessão viva, mesma checagem da rotação 0016). Auditoria na mesma transação.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.disable_own_mfa(
    target_user_id text,
    expected_last_step bigint,
    target_totp_step bigint,
    target_session_token_hash bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_last_step bigint;
    current_mfa boolean;
    is_global boolean;
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR target_session_token_hash IS DISTINCT FROM
            decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
        OR NOT EXISTS (
            SELECT 1 FROM tarantula.sessions session
            WHERE session.token_hash = target_session_token_hash
                AND session.user_id = target_user_id
                AND session.revoked_at IS NULL
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
            FOR UPDATE
        ) THEN
        RETURN false;
    END IF;

    SELECT last_totp_step, mfa_enabled, is_global_administrator INTO current_last_step, current_mfa, is_global
    FROM tarantula.users
    WHERE id = target_user_id AND status = 'active'
    FOR UPDATE;
    IF NOT FOUND OR NOT current_mfa OR current_last_step IS DISTINCT FROM expected_last_step
        OR target_totp_step IS NULL OR target_totp_step <= expected_last_step THEN
        RETURN false;
    END IF;

    UPDATE tarantula.users
    SET mfa_enabled = false,
        last_totp_step = target_totp_step,
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_user_id;

    -- As outras sessões nasceram com o fator ligado: caem; a atual (que acabou de provar senha e código) fica.
    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL AND token_hash <> target_session_token_hash;

    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (target_user_id, 'mfa.disabled', 'completed', gen_random_uuid()::text,
        jsonb_build_object('via', 'api', 'actor_is_global_administrator', is_global));
    RETURN true;
END
$$;

CREATE FUNCTION tarantula.enable_own_mfa(
    target_user_id text,
    target_encrypted_secret bytea,
    expected_last_step bigint,
    target_totp_step bigint,
    target_session_token_hash bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_last_step bigint;
    current_mfa boolean;
    is_global boolean;
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR target_encrypted_secret IS NULL
        OR target_session_token_hash IS DISTINCT FROM
            decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
        OR NOT EXISTS (
            SELECT 1 FROM tarantula.sessions session
            WHERE session.token_hash = target_session_token_hash
                AND session.user_id = target_user_id
                AND session.revoked_at IS NULL
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
            FOR UPDATE
        ) THEN
        RETURN false;
    END IF;

    SELECT last_totp_step, mfa_enabled, is_global_administrator INTO current_last_step, current_mfa, is_global
    FROM tarantula.users
    WHERE id = target_user_id AND status = 'active'
    FOR UPDATE;
    IF NOT FOUND OR current_mfa OR current_last_step IS DISTINCT FROM expected_last_step
        OR target_totp_step IS NULL OR target_totp_step <= expected_last_step THEN
        RETURN false;
    END IF;

    UPDATE tarantula.users
    SET encrypted_totp_secret = target_encrypted_secret,
        mfa_enabled = true,
        last_totp_step = target_totp_step,
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_user_id;

    -- As outras sessões nasceram sem o fator: caem; a atual (que acabou de provar senha e o autenticador novo) fica.
    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL AND token_hash <> target_session_token_hash;

    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (target_user_id, 'mfa.enabled', 'completed', gen_random_uuid()::text,
        jsonb_build_object('via', 'api', 'actor_is_global_administrator', is_global));
    RETURN true;
END
$$;

-- A rotação do TOTP (0016) é do fator LIGADO; com ele desligado o caminho é ligar de novo (`enable_own_mfa`).
CREATE OR REPLACE FUNCTION tarantula.rotate_own_totp(
    target_user_id text,
    target_encrypted_secret bytea,
    expected_last_step bigint,
    target_totp_step bigint,
    target_session_token_hash bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_last_step bigint;
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR target_session_token_hash IS DISTINCT FROM
            decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
        OR NOT EXISTS (
            SELECT 1 FROM tarantula.sessions session
            WHERE session.token_hash = target_session_token_hash
                AND session.user_id = target_user_id
                AND session.revoked_at IS NULL
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
            FOR UPDATE
        ) THEN
        RETURN false;
    END IF;

    SELECT last_totp_step INTO current_last_step
    FROM tarantula.users
    WHERE id = target_user_id AND status = 'active' AND mfa_enabled
    FOR UPDATE;
    IF NOT FOUND OR current_last_step IS DISTINCT FROM expected_last_step
        OR target_totp_step <= expected_last_step THEN
        RETURN false;
    END IF;

    UPDATE tarantula.users
    SET encrypted_totp_secret = target_encrypted_secret,
        last_totp_step = target_totp_step,
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_user_id;

    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL;
    RETURN true;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Troca de senha (0035): com o fator ligado o passo TOTP é obrigatório e maior que o guardado; com ele desligado o
-- passo é NULL (a senha atual já foi provada pela API) e nada é gasto. A combinação trocada falha fechada.
-- ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tarantula.change_own_password(
    target_user_id text,
    target_password_hash text,
    target_totp_step bigint,
    target_session_token_hash bytea,
    target_remote_verified boolean
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR target_remote_verified IS NULL
        OR target_session_token_hash IS DISTINCT FROM
            decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
        OR NOT EXISTS (
            SELECT 1 FROM tarantula.sessions session
            WHERE session.token_hash = target_session_token_hash
                AND session.user_id = target_user_id
                AND session.revoked_at IS NULL
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
            FOR UPDATE
        ) THEN
        RETURN false;
    END IF;

    UPDATE tarantula.users
    SET password_hash = target_password_hash,
        last_totp_step = COALESCE(target_totp_step, last_totp_step),
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_user_id AND status = 'active'
        AND CASE WHEN target_totp_step IS NULL THEN NOT mfa_enabled
                 ELSE mfa_enabled AND last_totp_step < target_totp_step END;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- After the trigger cleared it: true only when this very password was checked remotely.
    IF target_remote_verified THEN
        UPDATE tarantula.users SET password_remote_verified = true WHERE id = target_user_id;
    END IF;

    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL;
    RETURN true;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Console do SERVER: o administrador global (senha conferida pelo console) liga/desliga o fator de uma conta SEM o
-- código. A conta perde TODAS as sessões. O console não tem sessão de API, então a rotina põe o contexto do ator.
-- Resposta: 'changed' | 'unchanged' | 'target_not_found'; ator inválido é 42501.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.set_user_mfa_console(actor_user_id text, target_login text, enabled boolean)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_user text := current_setting('tarantula.user_id', true);
    target_row tarantula.users%ROWTYPE;
    -- Held in a variable like 0031: COLLATE "C" in the WHERE clause would defeat the unique index on username.
    normalized text := lower(btrim(target_login) COLLATE "C");
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF actor_user_id IS NULL OR enabled IS NULL OR NOT EXISTS (
        SELECT 1 FROM tarantula.users account
        WHERE account.id = actor_user_id AND account.is_global_administrator AND account.status = 'active'
    ) THEN
        RAISE EXCEPTION 'mfa console denied' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.user_id', actor_user_id, true);
    SELECT * INTO target_row FROM tarantula.users WHERE username = normalized FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
        RETURN 'target_not_found';
    END IF;
    IF target_row.mfa_enabled = enabled THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
        RETURN 'unchanged';
    END IF;
    UPDATE tarantula.users
    SET mfa_enabled = enabled, revision = revision + 1, updated_at = clock_timestamp()
    WHERE id = target_row.id;
    UPDATE tarantula.sessions SET revoked_at = clock_timestamp()
    WHERE user_id = target_row.id AND revoked_at IS NULL;
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (actor_user_id, CASE WHEN enabled THEN 'mfa.enabled' ELSE 'mfa.disabled' END, 'completed',
        gen_random_uuid()::text,
        jsonb_build_object('via', 'console', 'user_id', target_row.id, 'actor_is_global_administrator', true));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
    RETURN 'changed';
END
$$;

-- The failed login of the console operator (the console authenticates the actor itself, so the database cannot see the
-- failure). The event is the one of 0029 (`account.recovery_denied`, written only by the owner's routines), one closed
-- reason, no actor (nobody was authenticated) and the typed login only when it is a well-formed one.
CREATE FUNCTION tarantula.record_mfa_console_denial(claimed_operator text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (NULL, 'account.recovery_denied', 'denied', gen_random_uuid()::text,
        jsonb_strip_nulls(jsonb_build_object(
            'reason', 'mfa_console_invalid_credentials',
            'claimed_operator', CASE WHEN claimed_operator ~ '^[a-z0-9][a-z0-9._-]{2,63}$' THEN claimed_operator END
        )));
END
$$;

-- ---------------------------------------------------------------------------------------------
-- O console de recuperação lê também o estado do fator do administrador que autentica (0031 + `mfa_enabled`).
-- ---------------------------------------------------------------------------------------------
DROP FUNCTION tarantula.recovery_actor_identity(text);
CREATE FUNCTION tarantula.recovery_actor_identity(target_login text)
RETURNS TABLE(id text, username text, password_hash text, encrypted_totp_secret bytea,
    last_totp_step bigint, mfa_enabled boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    -- Held in a variable like 0028/0030: an expression carrying COLLATE "C" in the WHERE clause
    -- would compare with that collation and could not use the unique index on users.username.
    normalized text := lower(btrim(target_login) COLLATE "C");
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT account.id, account.username, account.password_hash,
        account.encrypted_totp_secret, account.last_totp_step, account.mfa_enabled
    FROM tarantula.users account
    WHERE account.username = normalized
        AND account.is_global_administrator AND account.status = 'active'
    LIMIT 1;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- A emissão do material de recuperação gasta o passo do administrador: só com o fator ligado (0031 + `mfa_enabled`).
CREATE OR REPLACE FUNCTION tarantula.issue_recovery_material_body(
    new_stored bytea, actor_user_id text, actor_totp_step bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    had_active boolean;
    new_revision bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:recovery-material'));
    IF new_stored IS NULL OR octet_length(new_stored) <> 32 OR actor_user_id IS NULL
        OR actor_totp_step IS NULL OR actor_totp_step < 0 THEN
        RAISE EXCEPTION 'invalid recovery material request' USING ERRCODE = '22023';
    END IF;
    -- The step is consumed in the same statement that re-checks the actor (an ACTIVE global
    -- administrator with the second factor ON), so two consoles cannot both use one code and a stale actor is refused.
    UPDATE tarantula.users account SET last_totp_step = actor_totp_step
    WHERE account.id = actor_user_id AND account.is_global_administrator
        AND account.status = 'active' AND account.mfa_enabled AND account.last_totp_step < actor_totp_step;
    IF NOT FOUND THEN
        IF EXISTS (SELECT 1 FROM tarantula.users account
            WHERE account.id = actor_user_id AND account.is_global_administrator
                AND account.status = 'active' AND account.mfa_enabled) THEN
            RAISE EXCEPTION 'recovery material totp step already used' USING ERRCODE = '42501';
        END IF;
        RAISE EXCEPTION 'recovery material issue denied' USING ERRCODE = '42501';
    END IF;
    had_active := EXISTS (
        SELECT 1 FROM tarantula.recovery_material WHERE consumed_at IS NULL AND retired_at IS NULL);
    new_revision := tarantula.recovery_material_emit(new_stored, actor_user_id, 'rotation');
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (actor_user_id,
        CASE WHEN had_active THEN 'recovery_material.rotated' ELSE 'recovery_material.issued' END,
        'completed', gen_random_uuid()::text,
        jsonb_build_object('revision', new_revision, 'origin', 'rotation'));
    RETURN new_revision;
END
$$;

-- A liberação da cerca de restauração (0512) é o ato mais forte do console/API: só com o fator ligado. Idêntica à
-- 0512, com um predicado a mais no UPDATE que gasta o passo.
CREATE OR REPLACE FUNCTION tarantula.release_restore_hold(p_actor_user_id text, p_actor_totp_step bigint, p_note text)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    held_row tarantula.restore_hold%ROWTYPE;
    row_present boolean;
    v_summary jsonb;
    v_effects jsonb := '{}'::jsonb;
    released timestamptz := clock_timestamp();
BEGIN
    IF p_actor_user_id IS NULL OR p_actor_totp_step IS NULL OR p_actor_totp_step < 0 OR p_note IS NULL
        OR char_length(p_note) NOT BETWEEN 1 AND 500 OR p_note ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid restore release request' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:restore-hold'));
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.users account SET last_totp_step = p_actor_totp_step
    WHERE account.id = p_actor_user_id AND account.is_global_administrator
        AND account.status = 'active' AND account.mfa_enabled AND account.last_totp_step < p_actor_totp_step;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'restore release denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO held_row FROM tarantula.restore_hold WHERE singleton FOR UPDATE;
    row_present := FOUND;
    IF row_present AND held_row.state <> 'held' THEN
        RAISE EXCEPTION 'the restore fence is not held' USING ERRCODE = '55000';
    END IF;
    -- A table that somebody emptied, or a restore that did not finish its last step, never went through the hold:
    -- the sessions and credentials it revokes are revoked here (a refusal below rolls this back with everything else).
    IF NOT row_present THEN
        v_effects := tarantula.restore_revoke_credentials();
    END IF;
    v_summary := tarantula.restore_reconcile_summary();
    -- A change that the worker could still hand out is cancelled by a person first (the API is up while held).
    IF (v_summary ->> 'changes_to_cancel')::bigint > 0 THEN
        RAISE EXCEPTION 'a change that may still write to equipment is not settled' USING ERRCODE = '55006';
    END IF;
    v_summary := v_summary || v_effects;
    IF row_present THEN
        UPDATE tarantula.restore_hold hold
        SET state = 'live', released_at = released, released_by = p_actor_user_id, release_note = p_note,
            summary = v_summary
        WHERE hold.singleton;
    ELSE
        INSERT INTO tarantula.restore_hold (singleton, state, released_at, released_by, release_note, summary)
        VALUES (true, 'live', released, p_actor_user_id, p_note, v_summary);
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (p_actor_user_id, NULL, 'restore.reconciled', 'completed', gen_random_uuid()::text,
        jsonb_build_object('backup_id', held_row.backup_id, 'note', p_note, 'summary', v_summary));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_summary;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Recuperação de conta (DEC-062) LIGA o fator (decisão do Gerente na revisão): o autenticador NOVO que a recuperação
-- provisiona neutraliza a senha roubada, o que só vale com o fator ligado. `consume_recovery_material_body` (0030, única
-- definição) ganha `mfa_enabled = true` e o estado anterior e novo na auditoria; `recovery_enable_mfa` é a porta do
-- `recover-account` (runtime): só LIGA, só com o contexto de um administrador global ativo, devolve o estado anterior.
-- ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tarantula.consume_recovery_material_body(
    candidate_digest bytea, target_login text, new_stored bytea,
    new_encrypted_totp_secret bytea, new_totp_step bigint, new_password_hash text
) RETURNS TABLE(outcome text, failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    normalized text := lower(btrim(target_login) COLLATE "C");
    lock_row tarantula.recovery_material_state%ROWTYPE;
    active_row tarantula.recovery_material%ROWTYPE;
    target_row record;
    counter record;
    new_revision bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:recovery-material'));
    IF candidate_digest IS NULL OR octet_length(candidate_digest) <> 32
        OR new_stored IS NULL OR octet_length(new_stored) <> 32
        OR new_stored = sha256(candidate_digest)
        OR target_login IS NULL
        OR new_encrypted_totp_secret IS NULL OR octet_length(new_encrypted_totp_secret) = 0
        OR new_totp_step IS NULL OR new_totp_step < 0
        OR new_password_hash = '' THEN
        RAISE EXCEPTION 'invalid recovery material request' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO lock_row FROM tarantula.recovery_material_state WHERE singleton FOR UPDATE;
    IF lock_row.locked_until IS NOT NULL AND lock_row.locked_until > clock_timestamp() THEN
        PERFORM tarantula.record_recovery_material_denial(normalized, 'material_locked');
        RETURN QUERY SELECT 'material_locked'::text, lock_row.failed_attempts,
            tarantula.recovery_material_lock_seconds(lock_row.locked_until);
        RETURN;
    END IF;

    SELECT * INTO active_row FROM tarantula.recovery_material
    WHERE consumed_at IS NULL AND retired_at IS NULL FOR UPDATE;
    IF NOT FOUND OR active_row.digest <> sha256(candidate_digest) THEN
        SELECT * INTO counter FROM tarantula.recovery_material_failed_attempt();
        PERFORM tarantula.record_recovery_material_denial(normalized, 'invalid_material');
        RETURN QUERY SELECT 'invalid_material'::text, counter.failed_attempts, counter.lock_remaining_seconds;
        RETURN;
    END IF;

    -- The RM is genuine from here on: the refusals below do not count as guesses. Lock every global
    -- administrator row (in id order) so a concurrent reactivation cannot slip an active
    -- administrator in between this check and the commit.
    PERFORM 1 FROM tarantula.users WHERE is_global_administrator ORDER BY id FOR UPDATE;
    SELECT account.id, account.mfa_enabled INTO target_row FROM tarantula.users account
    WHERE account.username = normalized AND account.is_global_administrator;
    IF NOT FOUND THEN
        PERFORM tarantula.record_recovery_material_denial(normalized, 'target_not_global_admin');
        RETURN QUERY SELECT 'target_not_global_admin'::text, 0, 0;
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM tarantula.users other
        WHERE other.is_global_administrator AND other.status = 'active' AND other.id <> target_row.id
    ) THEN
        PERFORM tarantula.record_recovery_material_denial(normalized, 'other_admin_available');
        RETURN QUERY SELECT 'other_admin_available'::text, 0, 0;
        RETURN;
    END IF;

    UPDATE tarantula.recovery_material SET consumed_at = clock_timestamp() WHERE id = active_row.id;
    new_revision := tarantula.recovery_material_emit(new_stored, target_row.id, 'recovery');
    UPDATE tarantula.users
    SET encrypted_totp_secret = new_encrypted_totp_secret,
        last_totp_step = new_totp_step,
        password_hash = COALESCE(new_password_hash, password_hash),
        status = 'active',
        -- DEC-139: the recovery provisions a NEW authenticator and the factor comes back ON (a stolen password alone
        -- must not open the recovered account).
        mfa_enabled = true,
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_row.id;
    -- Every session of the account, active or suspended: the credentials just changed.
    UPDATE tarantula.sessions SET revoked_at = clock_timestamp()
    WHERE user_id = target_row.id AND revoked_at IS NULL;
    UPDATE tarantula.recovery_material_state
    SET failed_attempts = 0, locked_until = NULL, updated_at = clock_timestamp() WHERE singleton;
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (NULL, 'account.recovered_with_material', 'completed', gen_random_uuid()::text,
        jsonb_build_object('user_id', target_row.id,
            'password_changed', new_password_hash IS NOT NULL,
            'target_mfa_enabled_before', target_row.mfa_enabled,
            'target_mfa_enabled', true,
            'material_revision', new_revision));
    RETURN QUERY SELECT 'recovered'::text, 0, 0;
END
$$;

CREATE FUNCTION tarantula.recovery_enable_mfa(target_user_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    previous boolean;
BEGIN
    IF NOT tarantula.is_global_administrator() OR NOT EXISTS (
        SELECT 1 FROM tarantula.users account
        WHERE account.id = tarantula.current_user_id() AND account.is_global_administrator AND account.status = 'active'
    ) THEN
        RAISE EXCEPTION 'recovery enable mfa denied' USING ERRCODE = '42501';
    END IF;
    SELECT account.mfa_enabled INTO previous FROM tarantula.users account WHERE account.id = target_user_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recovery enable mfa: no such account' USING ERRCODE = '02000';
    END IF;
    UPDATE tarantula.users SET mfa_enabled = true WHERE id = target_user_id AND NOT mfa_enabled;
    RETURN previous;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Auditoria dos eventos sem organização (0043 + `mfa.disabled`, `mfa.enabled`).
-- ---------------------------------------------------------------------------------------------
DROP POLICY audit_events_insert_scope ON tarantula.audit_events;
CREATE POLICY audit_events_insert_scope ON tarantula.audit_events FOR INSERT WITH CHECK (
    actor_user_id = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1
                FROM tarantula.memberships membership
                WHERE membership.organization_id = audit_events.organization_id
                    AND membership.user_id = tarantula.current_user_id()
            )
        )
        OR (organization_id IS NULL AND action IN ('auth.login', 'auth.logout', 'auth.password_changed', 'auth.totp_rotated', 'password_change.denied_remote_unavailable', 'mfa.disabled', 'mfa.enabled'))
    )
);

-- ---------------------------------------------------------------------------------------------
-- Grants: as rotinas da API são do runtime; as do console, do papel de recuperação (nenhuma é pública).
-- ---------------------------------------------------------------------------------------------
REVOKE ALL ON FUNCTION tarantula.login_mfa_enabled(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.recovery_enable_mfa(text) FROM PUBLIC, tarantula_recovery;
REVOKE ALL ON FUNCTION tarantula.disable_own_mfa(text, bigint, bigint, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.enable_own_mfa(text, bytea, bigint, bigint, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.set_user_mfa_console(text, text, boolean) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.record_mfa_console_denial(text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.recovery_actor_identity(text) FROM PUBLIC, tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.login_mfa_enabled(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.recovery_enable_mfa(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.disable_own_mfa(text, bigint, bigint, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.enable_own_mfa(text, bytea, bigint, bigint, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.set_user_mfa_console(text, text, boolean) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.record_mfa_console_denial(text) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.recovery_actor_identity(text) TO tarantula_recovery;
