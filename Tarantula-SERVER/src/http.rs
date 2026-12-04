use crate::{
    blocked_passwords::SignedPasswordBlocklist,
    password_check::{OutboundChecks, PasswordChecker},
};
use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderValue, StatusCode, Uri, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use sqlx::PgPool;
use std::{collections::BTreeMap, sync::Arc};

/// Seconds since the Unix epoch used by authorization windows (operator grants, T-04). The
/// production clock reads the system time; tests inject their own with `AppState::with_clock`.
pub(crate) type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs() as i64)
    })
}

#[derive(Clone)]
pub struct AppState {
    pub(crate) database: PgPool,
    pub(crate) totp_key: Option<[u8; 32]>,
    pub(crate) password_blocklist: Option<SignedPasswordBlocklist>,
    pub(crate) outbound_checks: OutboundChecks,
    pub(crate) clock: Clock,
    /// Modo de PKI desta instalacao; carimba os grants de enrollment emitidos (02-T9).
    pub(crate) pki_mode: crate::pki::PkiMode,
    /// Open CSV exports (01R-T8): each holds a database connection while it streams.
    pub(crate) export_slots: Arc<tokio::sync::Semaphore>,
    /// Encryption of credential secrets (03-T9). Absent: secrets cannot be stored (fail closed).
    pub(crate) credential_vault: Option<Arc<crate::credential_profiles::CredentialVault>>,
    /// Readiness of the message bus (03-T2); "unavailable" until `serve` configures one.
    pub(crate) messaging: crate::bus::Health,
    /// Storage of the configuration artifacts, for reading a version's content (03-T12). Absent:
    /// the content route answers 503 (nothing could have been uploaded without it).
    pub(crate) artifacts: Option<Arc<dyn crate::artifact_store::ArtifactBackend>>,
    /// The Git export (03-T17): absent, the routes that run or test a destination answer 503 and the
    /// rest of the destination API still works.
    pub(crate) git_exporter: Option<Arc<crate::git_export::GitExporter>>,
    /// The notification sender (04-T9): absent, the test of a channel answers 503 and the rest of the API works.
    pub(crate) notifier: Option<Arc<crate::notifications::Notifier>>,
    /// Provisional quotas of the policies (04-T2 review); the defaults are the constants of `policies`.
    pub(crate) policy_quotas: crate::policies::Quotas,
    /// What a change may WRITE (04-T5): by default nothing (no model declares how a rejected command shows,
    /// Pergunta 6 of the index). The suites of the state machine plug their own rule.
    pub(crate) change_writable: crate::changes::Writable,
    /// The signer of the `WriteAuthorization` (04-T7). Absent (the default): a confirmation issues nothing and the
    /// job of the change is never handed out (fail closed); `serve` wires it from the package-signing key.
    pub(crate) write_signer: Option<Arc<crate::write_authorizations::WriteSigner>>,
    /// The rate limiter of the service tokens (06-T2): in memory, so it starts empty on a restart (declared limit).
    pub(crate) service_limiter: Arc<crate::service_accounts::ServiceLimiter>,
    /// The remote terminal (05-T7): limits, the cap of unauthenticated WebSockets, the recording key, the AGENT links.
    pub(crate) terminal: crate::terminal_api::TerminalState,
    /// Contadores e log de requisicao (07-T7); `serve` compartilha o mesmo com o listener do `/metrics`.
    pub(crate) observability: Arc<crate::metrics::Observability>,
    /// Statement timeout of the global search (07-T15), in milliseconds; the suites shorten it.
    pub(crate) search_timeout_ms: u32,
    /// This process started on a HELD (restored) database: the AGENT channel is off, so the `last_seen_at` it knows is
    /// the one of the backup and says nothing about the AGENTs now (TFIX 4). `serve` sets it; the default is a live one.
    pub(crate) agent_channel_held: bool,
}

/// Simultaneous CSV exports (each keeps a database connection for the whole transfer).
const DEFAULT_EXPORT_SLOTS: usize = 4;

impl AppState {
    pub fn new(database: PgPool) -> Self {
        Self {
            database,
            totp_key: None,
            password_blocklist: None,
            outbound_checks: OutboundChecks::production(),
            clock: system_clock(),
            pki_mode: crate::pki::PkiMode::External,
            export_slots: Arc::new(tokio::sync::Semaphore::new(DEFAULT_EXPORT_SLOTS)),
            credential_vault: None,
            messaging: crate::bus::Health::default(),
            artifacts: None,
            git_exporter: None,
            notifier: None,
            policy_quotas: crate::policies::Quotas::default(),
            change_writable: crate::changes::nothing_is_writable,
            write_signer: None,
            service_limiter: Arc::new(crate::service_accounts::ServiceLimiter::new(
                crate::service_accounts::ServiceLimits::default(),
            )),
            terminal: crate::terminal_api::TerminalState::default(),
            observability: Arc::new(crate::metrics::Observability::quiet()),
            search_timeout_ms: crate::search_api::DEFAULT_TIMEOUT_MS,
            agent_channel_held: false,
        }
    }

    pub fn with_totp_key(database: PgPool, key: [u8; 32]) -> Self {
        Self {
            database,
            totp_key: Some(key),
            password_blocklist: None,
            outbound_checks: OutboundChecks::production(),
            clock: system_clock(),
            pki_mode: crate::pki::PkiMode::External,
            export_slots: Arc::new(tokio::sync::Semaphore::new(DEFAULT_EXPORT_SLOTS)),
            credential_vault: None,
            messaging: crate::bus::Health::default(),
            artifacts: None,
            git_exporter: None,
            notifier: None,
            policy_quotas: crate::policies::Quotas::default(),
            change_writable: crate::changes::nothing_is_writable,
            write_signer: None,
            service_limiter: Arc::new(crate::service_accounts::ServiceLimiter::new(
                crate::service_accounts::ServiceLimits::default(),
            )),
            terminal: crate::terminal_api::TerminalState::default(),
            observability: Arc::new(crate::metrics::Observability::quiet()),
            search_timeout_ms: crate::search_api::DEFAULT_TIMEOUT_MS,
            agent_channel_held: false,
        }
    }

    /// Replaces what the remote terminal runs with (05-T7): the suites give it short times, their own cap of
    /// unauthenticated WebSockets and a recording key.
    pub fn with_terminal(mut self, terminal: crate::terminal_api::TerminalState) -> Self {
        self.terminal = terminal;
        self
    }

    /// A SERVER started on a held database (`restore_hold`): the presence of the AGENTs is not derived from the contact
    /// of the backup (TFIX 4).
    pub fn with_agent_channel_held(mut self, held: bool) -> Self {
        self.agent_channel_held = held;
        self
    }

    /// Replaces the counters and the request log (07-T7): `serve` gives it the stderr log and shares it with the
    /// `/metrics` listener.
    pub fn with_observability(mut self, observability: Arc<crate::metrics::Observability>) -> Self {
        self.observability = observability;
        self
    }

    /// Gives the Git export routes the exporter that runs and tests the destinations (03-T17).
    pub fn with_git_exporter(mut self, exporter: Arc<crate::git_export::GitExporter>) -> Self {
        self.git_exporter = Some(exporter);
        self
    }

    /// Gives the test of a notification channel the sender that delivers it (04-T9).
    pub fn with_notifier(mut self, notifier: Arc<crate::notifications::Notifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Gives the content route the storage the artifacts were committed to (03-T12).
    pub fn with_artifact_backend(
        mut self,
        backend: Arc<dyn crate::artifact_store::ArtifactBackend>,
    ) -> Self {
        self.artifacts = Some(backend);
        self
    }

    /// Shares the bus health that `/healthz/ready` reports as `messaging` (03-T2).
    pub fn with_messaging(mut self, health: crate::bus::Health) -> Self {
        self.messaging = health;
        self
    }

    /// Enables the storage of credential secrets with `TARANTULA_CREDENTIAL_KEY` (03-T9).
    pub fn with_credential_key(
        mut self,
        key: &[u8; 32],
    ) -> Result<Self, crate::credential_profiles::VaultError> {
        self.credential_vault = Some(Arc::new(crate::credential_profiles::CredentialVault::new(
            key,
        )?));
        Ok(self)
    }

    /// The production wiring of writing to equipment (DEC-135; 07-T16): the signer of the write authorizations and of
    /// the terminal authorizations (the package-signing key, each under its own domain label) AND the rule
    /// `changes::writable_by_model` come together or not at all. A rule without a signer would accept a change that
    /// the SERVER can never authorize (it would sit `authorized` and never be handed out); a signer without a rule
    /// would sign what no model says how to write. `main.rs` calls it only with a key that passed its checks.
    pub fn with_write_authority(
        self,
        seed: &[u8; 32],
    ) -> Result<Self, crate::credential_delivery::DeliveryError> {
        let signer = crate::credential_delivery::PackageSigner::from_seed(seed)?;
        Ok(self
            .with_write_signer(Arc::new(crate::write_authorizations::WriteSigner::new(
                signer,
            )))
            .with_change_writable(crate::changes::writable_by_model))
    }

    /// Replaces how many CSV exports may stream at the same time.
    pub fn with_export_limit(mut self, slots: usize) -> Self {
        self.export_slots = Arc::new(tokio::sync::Semaphore::new(slots));
        self
    }

    /// Replaces the rule of which actions a change may write (04-T5). Production keeps the default: nothing.
    pub fn with_change_writable(mut self, writable: crate::changes::Writable) -> Self {
        self.change_writable = writable;
        self
    }

    /// Gives the confirmation of a change the signer of its `WriteAuthorization` (04-T7).
    pub fn with_write_signer(
        mut self,
        signer: Arc<crate::write_authorizations::WriteSigner>,
    ) -> Self {
        self.write_signer = Some(signer);
        self
    }

    /// Replaces the rate limiter of the service tokens (06-T2): the suites give it a clock they move by hand.
    pub fn with_service_limiter(
        mut self,
        limiter: crate::service_accounts::ServiceLimiter,
    ) -> Self {
        self.service_limiter = Arc::new(limiter);
        self
    }

    /// Replaces the statement timeout of the global search (07-T15).
    pub fn with_search_timeout_ms(mut self, milliseconds: u32) -> Self {
        self.search_timeout_ms = milliseconds;
        self
    }

    /// Replaces the provisional quotas of policies, revisions and exceptions in force.
    pub fn with_policy_quotas(mut self, quotas: crate::policies::Quotas) -> Self {
        self.policy_quotas = quotas;
        self
    }

    /// Replaces the clock that decides authorization windows. Sessions and rate limits keep using
    /// the database clock; only grant validity follows this one.
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Modo de PKI da instalacao (`serve` o escolhe pela configuracao).
    pub fn with_pki_mode(mut self, mode: crate::pki::PkiMode) -> Self {
        self.pki_mode = mode;
        self
    }

    pub(crate) fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn with_password_blocklist(mut self, blocklist: SignedPasswordBlocklist) -> Self {
        self.password_blocklist = Some(blocklist);
        self
    }

    /// Replaces the outbound HTTPS checker (DEC-098). Production uses the real one by default; the
    /// integration tests inject a fake because the transport's test exception is `cfg(test)`.
    pub fn with_password_checker(mut self, checker: Arc<dyn PasswordChecker>) -> Self {
        self.outbound_checks = OutboundChecks::new(checker);
        self
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz/live", get(liveness))
        .route("/healthz/ready", get(readiness))
        .route("/api/v1", get(api_info))
        .nest("/api/v1", crate::auth::routes())
        .nest("/api/v1", crate::agent_admin::routes())
        .nest("/api/v1", crate::agent_lifecycle_api::routes())
        .nest("/api/v1", crate::agent_logs_api::routes())
        .nest("/api/v1", crate::agent_enrollment::routes())
        .nest("/api/v1", crate::alerts_api::routes())
        .nest("/api/v1", crate::assets::routes())
        .nest("/api/v1", crate::assets_csv::routes())
        .nest("/api/v1", crate::audit_read::routes())
        .nest("/api/v1", crate::changelog::routes())
        .nest("/api/v1", crate::changes_api::routes())
        .nest("/api/v1", crate::write_authorizations_api::routes())
        .nest("/api/v1", crate::automation_api::routes())
        .nest("/api/v1", crate::collections_api::routes())
        .nest("/api/v1", crate::config_versions::routes())
        .nest("/api/v1", crate::credential_profiles::routes())
        .nest("/api/v1", crate::diff_api::routes())
        .nest("/api/v1", crate::discovery_api::routes())
        .nest("/api/v1", crate::port_checks_api::routes())
        .nest("/api/v1", crate::evaluation_api::routes())
        .nest("/api/v1", crate::host_keys::routes())
        .nest("/api/v1", crate::snmp_engines::routes())
        .nest("/api/v1", crate::rest_trust::routes())
        .nest("/api/v1", crate::instance::routes())
        .nest("/api/v1", crate::maintenance::routes())
        .nest("/api/v1", crate::models::routes())
        .nest("/api/v1", crate::notifications_api::routes())
        .nest("/api/v1", crate::notifications_inapp_api::routes())
        .nest("/api/v1", crate::operator_grants::routes())
        .nest("/api/v1", crate::organizations::routes())
        .nest("/api/v1", crate::password_check::routes())
        .nest("/api/v1", crate::policies_api::routes())
        .nest("/api/v1", crate::problem_reports_api::routes())
        .nest("/api/v1", crate::policy_simulation_api::routes())
        .nest("/api/v1", crate::recovery_material::routes())
        .nest("/api/v1", crate::restore_hold_api::routes())
        .nest("/api/v1", crate::retention::routes())
        .nest("/api/v1", crate::second_factor_policy::routes())
        .nest("/api/v1", crate::git_export::routes())
        .nest("/api/v1", crate::roles::routes())
        .nest("/api/v1", crate::change_windows::routes())
        .nest("/api/v1", crate::schedules_api::routes())
        .nest("/api/v1", crate::search_api::routes())
        .nest("/api/v1", crate::sessions::routes())
        .nest("/api/v1", crate::sites::routes())
        .nest("/api/v1", crate::terminal_api::routes())
        .nest("/api/v1", crate::terminal_ws::routes())
        .nest("/api/v1", crate::topology_api::routes())
        .nest("/api/v1", crate::transport_policy::routes())
        .nest("/api/v1", crate::credential_policy::routes())
        .nest("/api/v1", crate::users::routes())
        .nest("/api/v1", crate::service_accounts_api::routes())
        // Keep these two LAST: `method_not_allowed_fallback` applies only to the routes registered
        // before it, so a route added below this line would answer 405 with an empty body.
        .fallback(unknown_route)
        .method_not_allowed_fallback(wrong_method)
        // 06-T2: the layer of the service tokens wraps every route above (and the fallbacks): with no `tsa_` token in
        // the request it does nothing.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::service_accounts::service_gate,
        ))
        // 07-T6: the maintenance mode refuses every write before anything below runs (the service-token layer included).
        .layer(axum::middleware::from_fn(crate::maintenance::gate))
        // 07-T7: the OUTERMOST layer, so the counters and the log see every answer (a refusal of the layers below
        // included) and every answer carries the correlation ID.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::metrics::observe,
        ))
        .with_state(state)
}

/// An unknown path is a Problem like every other error, never an empty `404`. A path under another
/// MAJOR version of the API (`/api/v2/...`) says so, so a client built for it sees why (DEC-064:
/// only version 1 is served; an incompatible version is refused, never reinterpreted).
async fn unknown_route(uri: Uri) -> Problem {
    let major = uri
        .path()
        .strip_prefix("/api/v")
        .and_then(|rest| rest.split('/').next())
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    match major {
        Some(version) if version != "1" => Problem::new(
            StatusCode::NOT_FOUND,
            "Unsupported API version",
            "This server speaks the API major version 1 only, under /api/v1.",
            "unsupported_api_version",
        ),
        _ => Problem::not_found(),
    }
}

async fn wrong_method() -> Problem {
    Problem::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "Method not allowed",
        "This resource does not support the method of the request.",
        "method_not_allowed",
    )
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

async fn liveness() -> Json<HealthResponse> {
    Json(HealthResponse { status: "live" })
}

/// `messaging` is a capability, not a gate: with the broker down or absent the SERVER is still
/// ready (the database is) and accepted work stays pending (DEC-071). It never carries an address.
#[derive(Serialize)]
struct ReadyResponse {
    status: &'static str,
    messaging: &'static str,
    /// Why messaging is degraded (a static code such as `stream_full`), when the publisher knows.
    #[serde(skip_serializing_if = "Option::is_none")]
    messaging_reason: Option<&'static str>,
    /// Present (true) only while the installation is in maintenance (07-T6): a load balancer can drain on it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    maintenance: bool,
}

async fn readiness(State(state): State<AppState>) -> Result<Json<ReadyResponse>, Problem> {
    sqlx::query("SELECT 1")
        .execute(&state.database)
        .await
        .map_err(|_| Problem::database_unavailable())?;

    Ok(Json(ReadyResponse {
        status: "ready",
        messaging: state.messaging.status().as_str(),
        messaging_reason: state.messaging.reason(),
        maintenance: crate::maintenance::Maintenance::installation()
            .snapshot()
            .enabled,
    }))
}

async fn api_info() -> Json<ApiInfo> {
    Json(ApiInfo {
        name: "Tarantula SERVER",
        api_version: "v1",
    })
}

#[derive(Serialize)]
struct ApiInfo {
    name: &'static str,
    api_version: &'static str,
}

#[derive(Serialize)]
struct ProblemBody {
    #[serde(rename = "type")]
    kind: &'static str,
    title: &'static str,
    status: u16,
    detail: &'static str,
    code: &'static str,
    /// RFC 9457 extension member: failed field -> short code. Both sides are static strings, so
    /// request text can never be echoed back.
    #[serde(skip_serializing_if = "Option::is_none")]
    errors: Option<BTreeMap<&'static str, &'static str>>,
    /// RFC 9457 extension members that are COUNTS (never text): `credential_in_use` says how many
    /// assets still link to the profile.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    counts: Option<Box<Counts>>,
}

/// Boxed so that `Problem`, returned by almost every function, stays small.
#[derive(Serialize)]
#[serde(transparent)]
struct Counts(BTreeMap<&'static str, i64>);

/// Validation failures collected per field, reported as the `errors` member of a 400 problem.
#[derive(Default)]
pub(crate) struct FieldErrors(BTreeMap<&'static str, &'static str>);

impl FieldErrors {
    pub(crate) fn add(&mut self, field: &'static str, code: &'static str) {
        self.0.entry(field).or_insert(code);
    }

    /// Records the failure under `field` and yields the default value; callers must run
    /// `finish` before using the collected values.
    pub(crate) fn check<T: Default>(
        &mut self,
        field: &'static str,
        result: Result<T, &'static str>,
    ) -> T {
        result.unwrap_or_else(|code| {
            self.add(field, code);
            T::default()
        })
    }

    pub(crate) fn finish(self) -> Result<(), Problem> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Problem::invalid_fields(self))
        }
    }
}

/// Converts the `Json` extractor outcome into the body or a problem without any serde text.
/// Handlers take `Result<Json<T>, JsonRejection>` and call this AFTER `authenticate`, so an
/// unauthenticated caller always gets 401 first, never a parser detail (M1).
pub(crate) fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, Problem> {
    match body {
        Ok(Json(value)) => Ok(value),
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            Err(Problem::payload_too_large())
        }
        Err(_) => Err(Problem::invalid_request()),
    }
}

/// Same contract as `json_body` for path parameters (e.g. invalid percent-encoding) (B4).
pub(crate) fn path_param<T>(path: Result<Path<T>, PathRejection>) -> Result<T, Problem> {
    path.map(|Path(value)| value)
        .map_err(|_| Problem::invalid_request())
}

/// Same contract as `json_body` for query strings (e.g. `?limit=abc`) (B4).
pub(crate) fn query_params<T>(query: Result<Query<T>, QueryRejection>) -> Result<T, Problem> {
    query
        .map(|Query(value)| value)
        .map_err(|_| Problem::invalid_request())
}

pub struct Problem {
    status: StatusCode,
    body: ProblemBody,
}

impl Problem {
    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    pub(crate) fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "Authentication required",
            "Invalid credentials or expired session.",
            "unauthorized",
        )
    }

    pub(crate) fn password_change_unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "Password confirmation failed",
            "The current password or TOTP code is invalid.",
            "password_change_unauthorized",
        )
    }

    pub(crate) fn factor_rotation_unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "Factor confirmation failed",
            "The current password or TOTP code is invalid.",
            "factor_rotation_unauthorized",
        )
    }

    /// DEC-139: the operation proves the person with the second factor, which is OFF for this account.
    pub(crate) fn mfa_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "Second factor required",
            "This operation needs the second factor, which is off for this account. Turn it on in the profile first.",
            "mfa_required",
        )
    }

    /// 07-T21: an organization of the account requires the second factor (`403`): it cannot be turned off while the account is a
    /// member of one, and a member whose factor is off is blocked in that organization until it is back on.
    pub(crate) fn organization_second_factor_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "Second factor required by the organization",
            "An organization of this account requires the second factor: it cannot be turned off, and while it is off this organization is blocked. Turn it on in the profile.",
            "organization_second_factor_required",
        )
    }

    /// DEC-139: the second factor is already in the state that was asked for.
    pub(crate) fn mfa_state_conflict() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "Second factor already in that state",
            "The second factor of this account is already in the requested state.",
            "mfa_state_conflict",
        )
    }

    pub(crate) fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "Forbidden",
            "This operation is not allowed for the current account.",
            "forbidden",
        )
    }

    pub(crate) fn invalid_request() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "Invalid request",
            "The request is missing required or valid fields.",
            "invalid_request",
        )
    }

    pub(crate) fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Payload too large",
            "The request body exceeds the limit for this operation.",
            "payload_too_large",
        )
    }

    /// Adds numeric extension members (counts) to the problem.
    pub(crate) fn with_counts(mut self, counts: &[(&'static str, i64)]) -> Self {
        self.body.counts = Some(Box::new(Counts(counts.iter().copied().collect())));
        self
    }

    pub(crate) fn invalid_fields(errors: FieldErrors) -> Self {
        let mut problem = Self::invalid_request();
        problem.body.errors = Some(errors.0);
        problem
    }

    pub(crate) fn invalid_field(field: &'static str, code: &'static str) -> Self {
        let mut errors = FieldErrors::default();
        errors.add(field, code);
        Self::invalid_fields(errors)
    }

    pub(crate) fn conflict() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "Conflict",
            "The idempotency key was already used for a different request.",
            "idempotency_conflict",
        )
    }

    pub(crate) fn membership_exists() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "Membership already exists",
            "The account already has a membership in this organization.",
            "membership_exists",
        )
    }

    pub(crate) fn organization_name_exists() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "Organization name already exists",
            "Another organization already uses this name (names are compared ignoring case).",
            "organization_name_exists",
        )
    }

    pub(crate) fn username_exists() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "Username already exists",
            "The username is already registered in this installation.",
            "username_exists",
        )
    }

    pub(crate) fn password_blocked() -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Password is blocked",
            "Choose a different password: this one was found in a list of compromised passwords.",
            "password_blocked",
        )
    }

    /// DEC-063: the remote check is on for this account and could not answer; the password is not
    /// accepted. The detail never says why (network, malformed, too large) nor what was sent.
    pub(crate) fn remote_password_check_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Password check unavailable",
            "The password cannot be verified right now. Try again later or ask an administrator.",
            "remote_password_check_unavailable",
        )
    }

    /// The account changed (password or TOTP step) between the checks and the write; retry.
    pub(crate) fn password_change_conflict() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "Password change conflict",
            "The account changed while the password was being checked. Try again.",
            "password_change_conflict",
        )
    }

    /// DEC-108 #3: the account must replace a password that was never checked remotely.
    pub(crate) fn password_change_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "Password change required",
            "Change your password before using other operations.",
            "password_change_required",
        )
    }

    pub(crate) fn password_policy() -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Password does not meet policy",
            "Choose a password with at least 15 characters and no more than 1024 bytes.",
            "password_policy",
        )
    }

    pub(crate) fn account_unavailable() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "Account unavailable",
            "Only an active account can be linked to an organization.",
            "account_unavailable",
        )
    }

    pub(crate) fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "Not found",
            "The requested resource does not exist.",
            "not_found",
        )
    }

    pub(crate) fn precondition_required() -> Self {
        Self::new(
            StatusCode::PRECONDITION_REQUIRED,
            "Precondition required",
            "The request must include the current resource revision.",
            "precondition_required",
        )
    }

    pub(crate) fn precondition_failed() -> Self {
        Self::new(
            StatusCode::PRECONDITION_FAILED,
            "Precondition failed",
            "The resource changed since the supplied revision was read.",
            "revision_conflict",
        )
    }

    pub(crate) fn throttled() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            "Authentication is temporarily locked.",
            "authentication_throttled",
        )
    }

    pub(crate) fn unavailable() -> Self {
        Self::database_unavailable()
    }

    pub(crate) fn new(
        status: StatusCode,
        title: &'static str,
        detail: &'static str,
        code: &'static str,
    ) -> Self {
        Self {
            status,
            body: ProblemBody {
                kind: "about:blank",
                title,
                status: status.as_u16(),
                detail,
                code,
                errors: None,
                counts: None,
            },
        }
    }

    /// A lock that ends: the seconds go in the body (`retry_after_seconds`, a count like the others) and in the
    /// `Retry-After` header.
    pub(crate) fn with_retry_after(self, seconds: u64) -> Self {
        self.with_counts(&[(
            "retry_after_seconds",
            i64::try_from(seconds).unwrap_or(i64::MAX),
        )])
    }

    fn database_unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: ProblemBody {
                kind: "about:blank",
                title: "Service unavailable",
                status: StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                detail: "A required service is currently unavailable.",
                code: "database_unavailable",
                errors: None,
                counts: None,
            },
        }
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let retry_after = self
            .body
            .counts
            .as_ref()
            .and_then(|counts| counts.0.get("retry_after_seconds").copied());
        let mut response = (self.status, Json(self.body)).into_response();
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(seconds) = retry_after.and_then(|seconds| u64::try_from(seconds).ok()) {
            response
                .headers_mut()
                .insert("Retry-After", HeaderValue::from(seconds));
        }
        response
    }
}
