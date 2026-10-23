-- Global account administrators may revoke sessions during an authorized account suspension.
-- Regular users remain limited to their own sessions.
DROP POLICY sessions_scope ON tarantula.sessions;

CREATE POLICY sessions_scope ON tarantula.sessions
    USING (
        tarantula.is_global_administrator()
        OR user_id = tarantula.current_user_id()
        OR token_hash = decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
    )
    WITH CHECK (
        tarantula.is_global_administrator()
        OR user_id = tarantula.current_user_id()
    );
