//! Startup invariant for every command that connects with a database login of its own: row-level
//! security is only a boundary if the login cannot bypass it, and the two application roles
//! (`tarantula_runtime` for the API and `serve`, `tarantula_recovery` for the recovery console)
//! only stay separate if no login holds both.
//!
//! Superusers and BYPASSRLS roles skip RLS entirely; CREATEROLE and REPLICATION roles can mint
//! privileges or read every change; the owner of the data is exempt from the non-forced policies
//! and passes the owner-role policies; the file/program roles (`pg_read_server_files` and
//! friends) reach outside the database, and `pg_read_all_data` / `pg_write_all_data` read or write
//! every table the roles can reach, RLS or not. One catalog query lists every role the login is a MEMBER
//! of (a role is a member of itself, so the login is covered) that is any of those, or is the
//! OTHER application role, and the error names them. The pools run `SET ROLE` after connecting,
//! so `session_user` is the real login and the application role itself is covered by the same
//! membership scan.
//!
//! The peer rule matters because `RESET ROLE` returns a connection to the login's own
//! privileges: a runtime login that was also a member of `tarantula_recovery` would let a
//! compromised API call the recovery routines, and a console login that was also a member of
//! `tarantula_runtime` would hold the API's powers.
//!
//! A privileged OWNER of the schema is only warned about: legacy installations may still have one,
//! but every SECURITY DEFINER routine then ignores RLS.

use sqlx::{PgPool, postgres::PgPoolOptions};

use crate::scale_limits::DEFAULT_ACQUIRE_TIMEOUT;

const SERVER_FILE_ROLES: [&str; 5] = [
    "pg_execute_server_program",
    "pg_write_server_files",
    "pg_read_server_files",
    "pg_read_all_data",
    "pg_write_all_data",
];

/// The two application roles a database login may assume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// `TARANTULA_DATABASE_URL`: the API, `serve`, `bootstrap`, `recover-account`.
    Runtime,
    /// `TARANTULA_RECOVERY_DATABASE_URL`: `recover-with-material`, `rotate-recovery-material`.
    Recovery,
}

impl Profile {
    const fn variable(self) -> &'static str {
        match self {
            Self::Runtime => "TARANTULA_DATABASE_URL",
            Self::Recovery => "TARANTULA_RECOVERY_DATABASE_URL",
        }
    }

    pub const fn role(self) -> &'static str {
        match self {
            Self::Runtime => "tarantula_runtime",
            Self::Recovery => "tarantula_recovery",
        }
    }

    const fn peer(self) -> &'static str {
        match self {
            Self::Runtime => "tarantula_recovery",
            Self::Recovery => "tarantula_runtime",
        }
    }
}

struct RoleRow {
    name: String,
    superuser: bool,
    bypass_rls: bool,
    owns_schema: bool,
    server_files: bool,
    is_login: bool,
    create_role: bool,
    replication: bool,
    is_peer: bool,
}

type RoleTuple = (String, bool, bool, bool, bool, bool, bool, bool, bool);

impl From<RoleTuple> for RoleRow {
    fn from(row: RoleTuple) -> Self {
        Self {
            name: row.0,
            superuser: row.1,
            bypass_rls: row.2,
            owns_schema: row.3,
            server_files: row.4,
            is_login: row.5,
            create_role: row.6,
            replication: row.7,
            is_peer: row.8,
        }
    }
}

// `MEMBER` follows every membership edge, direct or indirect, even `WITH INHERIT FALSE`; `USAGE`
// would skip the latter, and `RESET ROLE` plus `SET ROLE` still reach that role's powers.
const QUERY: &str = "SELECT r.rolname::text, r.rolsuper, r.rolbypassrls, r.oid = c.relowner, \
        r.rolname = ANY($1), r.rolname = session_user, r.rolcreaterole, r.rolreplication, \
        r.rolname = $2 \
    FROM pg_roles r, pg_class c \
    WHERE c.oid = 'tarantula.users'::regclass \
      AND pg_has_role(session_user, r.oid, 'MEMBER') \
      AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolreplication \
           OR r.oid = c.relowner OR r.rolname = ANY($1) OR r.rolname = $2) \
    ORDER BY r.rolname";

const OWNER_QUERY: &str = "SELECT o.rolname::text, o.rolsuper, o.rolbypassrls \
    FROM pg_class c JOIN pg_roles o ON o.oid = c.relowner WHERE c.oid = 'tarantula.users'::regclass";

fn names(rows: &[&RoleRow]) -> String {
    rows.iter()
        .map(|row| row.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Pure verdict over the catalog rows, so each refusal branch has its own message.
fn judge(rows: &[RoleRow], profile: Profile) -> Result<(), String> {
    let variable = profile.variable();
    let role = profile.role();
    if rows.iter().any(|row| row.is_login && row.superuser) {
        return Err(format!(
            "o login de {variable} é superusuário do PostgreSQL; use um login sem privilégios que apenas assuma o papel {role}."
        ));
    }
    // A SUPERUSER role the login is a member of (usually a NOLOGIN group) grants everything the
    // login itself being superuser would, as soon as the member does `RESET ROLE`.
    let superuser_roles: Vec<_> = rows
        .iter()
        .filter(|row| row.superuser && !row.is_login)
        .collect();
    if !superuser_roles.is_empty() {
        return Err(format!(
            "o login de {variable} pertence a papel(is) superusuário do PostgreSQL ({}), o que lhe dá todos os poderes do banco; remova essa associação.",
            names(&superuser_roles)
        ));
    }
    let bypass: Vec<_> = rows.iter().filter(|row| row.bypass_rls).collect();
    if !bypass.is_empty() {
        return Err(format!(
            "o login de {variable} pertence a papel(is) com BYPASSRLS ({}), o que anula o isolamento por organização.",
            names(&bypass)
        ));
    }
    let create_role: Vec<_> = rows.iter().filter(|row| row.create_role).collect();
    if !create_role.is_empty() {
        return Err(format!(
            "o login de {variable} pertence a papel(is) com CREATEROLE ({}), que podem criar papéis e conceder privilégios; remova essa associação.",
            names(&create_role)
        ));
    }
    let replication: Vec<_> = rows.iter().filter(|row| row.replication).collect();
    if !replication.is_empty() {
        return Err(format!(
            "o login de {variable} pertence a papel(is) com REPLICATION ({}), que podem ler todas as alterações do banco; remova essa associação.",
            names(&replication)
        ));
    }
    let owner: Vec<_> = rows.iter().filter(|row| row.owns_schema).collect();
    if !owner.is_empty() {
        return Err(format!(
            "o login de {variable} é o dono do schema tarantula ou membro dele ({}); use um login distinto, membro apenas de {role}.",
            names(&owner)
        ));
    }
    let files: Vec<_> = rows.iter().filter(|row| row.server_files).collect();
    if !files.is_empty() {
        return Err(format!(
            "o login de {variable} pertence a papel(is) com acesso a arquivos/programas do servidor ou a todos os dados do banco ({}); remova essa associação.",
            names(&files)
        ));
    }
    let peer = profile.peer();
    if rows.iter().any(|row| row.is_peer) {
        return Err(match profile {
            Profile::Runtime => format!(
                "o login de {variable} é membro de {peer}: uma API comprometida poderia assumir esse papel (RESET ROLE) e chamar as rotinas de recuperação; use logins distintos para a API e para o console de recuperação."
            ),
            Profile::Recovery => format!(
                "o login de {variable} é membro de {peer}: o console de recuperação não pode ter os poderes da API; use logins distintos."
            ),
        });
    }
    Ok(())
}

pub fn owner_warning(owner: &str, superuser: bool, bypass_rls: bool) -> Option<String> {
    (superuser || bypass_rls).then(|| {
        format!(
            "AVISO: o dono do schema tarantula ({owner}) é superusuário/BYPASSRLS: as rotinas SECURITY DEFINER ignoram a RLS; use um dono sem privilégio."
        )
    })
}

async fn verify(database: &PgPool, profile: Profile) -> Result<Option<String>, String> {
    let unavailable = |error: sqlx::Error| {
        format!("não foi possível verificar o papel de banco do SERVER: {error}")
    };
    let rows: Vec<RoleTuple> = sqlx::query_as(QUERY)
        .bind(SERVER_FILE_ROLES.map(String::from).to_vec())
        .bind(profile.peer())
        .fetch_all(database)
        .await
        .map_err(unavailable)?;
    let rows: Vec<RoleRow> = rows.into_iter().map(RoleRow::from).collect();
    judge(&rows, profile)?;
    let (owner, superuser, bypass): (String, bool, bool) = sqlx::query_as(OWNER_QUERY)
        .fetch_one(database)
        .await
        .map_err(unavailable)?;
    Ok(owner_warning(&owner, superuser, bypass))
}

/// Refuses to continue when the connected runtime login could bypass or become the owner of the
/// data, or could assume the recovery role. `Ok(Some(text))` carries a warning the caller must
/// show (privileged schema owner).
pub async fn verify_runtime_role(database: &PgPool) -> Result<Option<String>, String> {
    verify(database, Profile::Runtime).await
}

/// The same invariants for the recovery console login (and no membership of the runtime role).
pub async fn verify_recovery_role(database: &PgPool) -> Result<Option<String>, String> {
    verify(database, Profile::Recovery).await
}

async fn open(
    url: &str,
    max_connections: u32,
    acquire_timeout: std::time::Duration,
    profile: Profile,
) -> Result<PgPool, Box<dyn std::error::Error>> {
    let role = profile.role();
    let database = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(acquire_timeout)
        .after_connect(move |connection, _metadata| {
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {role}")))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .map_err(|error| match &error {
            // Server messages never carry the connection string; anything else might.
            sqlx::Error::Database(database) => format!(
                "não foi possível conectar com {}: {} (o login precisa ser membro de {role})",
                profile.variable(),
                database.message()
            ),
            _ => format!(
                "não foi possível conectar com {} (verifique o endereço, as credenciais e se o login é membro de {role})",
                profile.variable()
            ),
        })?;
    if let Some(warning) = verify(&database, profile).await? {
        eprintln!("{warning}");
    }
    Ok(database)
}

/// The runtime pool is opened only through here (`connect_runtime_pool` for `serve`, with its size and wait from the environment; this
/// one for `bootstrap`, `recover-account` and the tests, with the default wait): login,
/// `SET ROLE tarantula_runtime`, then the invariant above. Warnings go to stderr.
pub async fn connect_runtime(
    url: &str,
    max_connections: u32,
) -> Result<PgPool, Box<dyn std::error::Error>> {
    connect_runtime_pool(url, max_connections, DEFAULT_ACQUIRE_TIMEOUT).await
}

/// `connect_runtime` with the wait for a free connection set by the caller (`serve`: `TARANTULA_DB_ACQUIRE_TIMEOUT_SECONDS`).
pub async fn connect_runtime_pool(
    url: &str,
    max_connections: u32,
    acquire_timeout: std::time::Duration,
) -> Result<PgPool, Box<dyn std::error::Error>> {
    open(url, max_connections, acquire_timeout, Profile::Runtime).await
}

/// The single place that opens the recovery console pool (`recover-with-material`,
/// `rotate-recovery-material`): login, `SET ROLE tarantula_recovery`, then the invariant.
pub async fn connect_recovery(
    url: &str,
    max_connections: u32,
) -> Result<PgPool, Box<dyn std::error::Error>> {
    open(
        url,
        max_connections,
        DEFAULT_ACQUIRE_TIMEOUT,
        Profile::Recovery,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str) -> RoleRow {
        RoleRow {
            name: name.into(),
            superuser: false,
            bypass_rls: false,
            owns_schema: false,
            server_files: false,
            is_login: false,
            create_role: false,
            replication: false,
            is_peer: false,
        }
    }

    fn with(name: &str, set: impl FnOnce(&mut RoleRow)) -> Vec<RoleRow> {
        let mut role = row(name);
        set(&mut role);
        vec![role]
    }

    #[test]
    fn every_refusal_branch_has_its_own_message() {
        for profile in [Profile::Runtime, Profile::Recovery] {
            assert_eq!(judge(&[], profile), Ok(()));
            assert_eq!(judge(&[row("login")], profile), Ok(()));
            let sup = judge(
                &with("login", |r| {
                    r.superuser = true;
                    r.is_login = true;
                }),
                profile,
            )
            .unwrap_err();
            let group_super =
                judge(&with("grupo_super", |r| r.superuser = true), profile).unwrap_err();
            let bypass =
                judge(&with("grupo_bypass", |r| r.bypass_rls = true), profile).unwrap_err();
            let create =
                judge(&with("grupo_criador", |r| r.create_role = true), profile).unwrap_err();
            let replication =
                judge(&with("grupo_repl", |r| r.replication = true), profile).unwrap_err();
            let owner = judge(&with("dono", |r| r.owns_schema = true), profile).unwrap_err();
            let files = judge(
                &with("pg_read_server_files", |r| r.server_files = true),
                profile,
            )
            .unwrap_err();
            let peer = judge(&with(profile.peer(), |r| r.is_peer = true), profile).unwrap_err();
            assert!(sup.contains("superusuário") && !sup.contains("BYPASSRLS"));
            assert!(group_super.contains("superusuário") && group_super.contains("grupo_super"));
            assert!(
                group_super.contains("pertence a papel(is)")
                    && !sup.contains("pertence a papel(is)")
            );
            assert!(bypass.contains("BYPASSRLS") && bypass.contains("grupo_bypass"));
            assert!(create.contains("CREATEROLE") && create.contains("grupo_criador"));
            assert!(replication.contains("REPLICATION") && replication.contains("grupo_repl"));
            assert!(owner.contains("dono do schema") && owner.contains("(dono)"));
            assert!(files.contains("arquivos/programas") && files.contains("pg_read_server_files"));
            assert!(peer.contains(profile.peer()) && peer.contains("logins distintos"));
            for message in [
                &sup,
                &group_super,
                &bypass,
                &create,
                &replication,
                &owner,
                &files,
                &peer,
            ] {
                assert!(message.contains(profile.variable()), "{message}");
            }
            let all = [
                &sup,
                &group_super,
                &bypass,
                &create,
                &replication,
                &owner,
                &files,
                &peer,
            ];
            for (index, message) in all.iter().enumerate() {
                for other in &all[index + 1..] {
                    assert_ne!(message, other);
                }
            }
        }
        // the two profiles name their own role
        let runtime = judge(&with("dono", |r| r.owns_schema = true), Profile::Runtime).unwrap_err();
        let recovery =
            judge(&with("dono", |r| r.owns_schema = true), Profile::Recovery).unwrap_err();
        assert!(runtime.contains("tarantula_runtime") && !runtime.contains("tarantula_recovery"));
        assert!(recovery.contains("tarantula_recovery") && !recovery.contains("tarantula_runtime"));
    }

    #[test]
    fn privileged_schema_owner_only_warns() {
        assert!(owner_warning("tarantula_owner", false, false).is_none());
        for (superuser, bypass) in [(true, false), (false, true)] {
            let warning = owner_warning("legado", superuser, bypass).unwrap();
            assert!(warning.contains("legado") && warning.contains("SECURITY DEFINER"));
        }
    }
}
