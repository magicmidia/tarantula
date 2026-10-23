//! Installation-wide "Geral" settings (DEC-094): name, public URL, display time zone and locale.
//! Reads are open to any active session (the name appears in the shell); changes are limited to
//! global administrators and go through SECURITY DEFINER functions with optimistic revisions,
//! idempotency and audit, exactly like the other administrative resources.

use std::net::Ipv6Addr;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use crate::{
    auth::{
        authenticate, bearer_hash, idempotency_key, if_match_revision, refresh_session, set_context,
    },
    http::{AppState, FieldErrors, Problem, json_body},
};

const OPERATION: &str = "instance.update";
const NAME_MAX_CHARS: usize = 80;
const URL_MAX_BYTES: usize = 2048;
const SUPPORTED_LOCALES: [&str; 1] = ["pt-BR"];

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/instance",
        get(read_instance)
            .patch(update_instance)
            .layer(DefaultBodyLimit::max(8192)),
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
struct InstanceSettings {
    instance_name: String,
    public_url: Option<String>,
    timezone: String,
    locale: String,
    revision: i64,
    updated_at_unix_seconds: i64,
    // Only global administrators see who last changed the settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated_by: Option<String>,
}

#[derive(sqlx::FromRow)]
struct UpdateOutcome {
    updated: bool,
    #[sqlx(flatten)]
    settings: InstanceSettings,
}

/// Absent = unchanged. An explicit `null` is an error for these fields: the URL is cleared with
/// `clear_fields`, and the others always have a value.
fn present_not_null<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstancePatch {
    #[serde(default, deserialize_with = "present_not_null")]
    instance_name: Option<String>,
    #[serde(default, deserialize_with = "present_not_null")]
    public_url: Option<String>,
    #[serde(default, deserialize_with = "present_not_null")]
    timezone: Option<String>,
    #[serde(default, deserialize_with = "present_not_null")]
    locale: Option<String>,
    /// Only `public_url` can be cleared; the other fields always have a value.
    clear_fields: Option<Vec<String>>,
}

/// Validated, normalized change; also the canonical form hashed for idempotency.
#[derive(Serialize)]
struct Change {
    instance_name: Option<String>,
    public_url: Option<String>,
    clear_public_url: bool,
    timezone: Option<String>,
    locale: Option<String>,
}

impl Change {
    fn from_patch(patch: InstancePatch) -> Result<Self, Problem> {
        let mut errors = FieldErrors::default();
        let clear_public_url = match patch.clear_fields.as_deref() {
            None | Some([]) => false,
            Some([field]) if field == "public_url" => true,
            Some(_) => {
                errors.add("clear_fields", "invalid_value");
                false
            }
        };
        if clear_public_url && patch.public_url.is_some() {
            errors.add("public_url", "conflicts_with_clear");
        }
        let change = Self {
            instance_name: errors.check(
                "instance_name",
                patch.instance_name.as_deref().map(valid_name).transpose(),
            ),
            public_url: errors.check(
                "public_url",
                patch
                    .public_url
                    .as_deref()
                    .map(|value| normalize_public_url(value).ok_or("invalid_format"))
                    .transpose(),
            ),
            clear_public_url,
            timezone: errors.check(
                "timezone",
                patch
                    .timezone
                    .map(|value| {
                        valid_timezone_name(&value)
                            .then_some(value)
                            .ok_or("invalid_format")
                    })
                    .transpose(),
            ),
            locale: errors.check(
                "locale",
                patch
                    .locale
                    .map(|value| {
                        SUPPORTED_LOCALES
                            .contains(&value.as_str())
                            .then_some(value)
                            .ok_or("unsupported")
                    })
                    .transpose(),
            ),
        };
        errors.finish()?;
        let changes_something = change.instance_name.is_some()
            || change.public_url.is_some()
            || change.clear_public_url
            || change.timezone.is_some()
            || change.locale.is_some();
        changes_something
            .then_some(change)
            .ok_or_else(Problem::invalid_request)
    }

    fn fields(&self) -> Vec<&'static str> {
        [
            (self.instance_name.is_some(), "instance_name"),
            (
                self.public_url.is_some() || self.clear_public_url,
                "public_url",
            ),
            (self.timezone.is_some(), "timezone"),
            (self.locale.is_some(), "locale"),
        ]
        .into_iter()
        .filter_map(|(changed, name)| changed.then_some(name))
        .collect()
    }
}

fn valid_name(value: &str) -> Result<String, &'static str> {
    let name = value.trim();
    let length = name.chars().count();
    // Control and invisible/bidirectional formatting characters could disguise the name in the
    // shell and in audit views.
    let disguised = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{061C}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{00AD}'
                    | '\u{180E}'
                    | '\u{115F}'
                    | '\u{3164}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    };
    if length == 0 {
        Err("required")
    } else if length > NAME_MAX_CHARS {
        Err("too_long")
    } else if name.chars().any(disguised) {
        Err("invalid_format")
    } else {
        Ok(name.to_owned())
    }
}

/// Shape of an IANA name only; membership is decided by `pg_timezone_names` in the database.
fn valid_timezone_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'+' | b'-'))
        && !value.contains("//")
        && !value.ends_with('/')
        && !value.starts_with("posix/")
        && !value.starts_with("right/")
}

/// `http(s)://host[:port][/path][?query]`: ASCII only, no credentials, no fragment. Scheme and
/// host are lowercased, the default port and a lone trailing slash are dropped. IDN hosts must
/// be sent as punycode.
fn normalize_public_url(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty()
        || value.len() > URL_MAX_BYTES
        || !value.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let (scheme, rest) = value.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") || rest.contains(['#', '\\']) {
        return None;
    }
    let (authority, tail) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = split_authority(authority)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = port.filter(|port| *port != default_port);
    if !valid_uri_tail(tail) {
        return None;
    }
    let tail = if tail == "/" { "" } else { tail };
    let url = format!(
        "{scheme}://{host}{}{tail}",
        port.map(|port| format!(":{port}")).unwrap_or_default()
    );
    (url.len() <= URL_MAX_BYTES).then_some(url)
}

/// Path and query may only contain characters close to RFC 3986: unreserved, the reserved
/// characters except `[`/`]` (host-only; `#` is already refused) and `%` followed by two hex
/// digits. It is not a full URI parser.
fn valid_uri_tail(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if !(bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
                    && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit))
                {
                    return false;
                }
                index += 3;
            }
            byte if byte.is_ascii_alphanumeric() || b"-._~:/?@!$&'()*+,;=".contains(&byte) => {
                index += 1;
            }
            _ => return false,
        }
    }
    true
}

fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (address, after) = bracketed.split_once(']')?;
        let address: Ipv6Addr = address.parse().ok()?;
        let port = if after.is_empty() {
            ""
        } else {
            after.strip_prefix(':')?
        };
        (format!("[{address}]"), port)
    } else {
        let (host, port) = authority.rsplit_once(':').unwrap_or((authority, ""));
        (valid_dns_host(&host.to_ascii_lowercase())?, port)
    };
    if port.is_empty() && authority.ends_with(':') {
        return None;
    }
    let port = if port.is_empty() {
        None
    } else if port.bytes().all(|byte| byte.is_ascii_digit()) {
        Some(port.parse::<u16>().ok().filter(|port| *port != 0)?)
    } else {
        return None;
    };
    Some((host, port))
}

fn valid_dns_host(host: &str) -> Option<String> {
    // Anything a WHATWG parser would read as an IPv4 address (last label all digits, or 0x-hex:
    // `0x7f.1`, `0x7f000001`, octal `0177.0.0.1`, `example.123`) must be a strict dotted-decimal
    // IPv4 address, otherwise the host is refused. This also rejects 999.999.999.999.
    let last_label = host.rsplit('.').next().unwrap_or_default();
    let numeric_label = !last_label.is_empty()
        && (last_label.bytes().all(|byte| byte.is_ascii_digit())
            || last_label
                .strip_prefix("0x")
                .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit())));
    if numeric_label {
        return host
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .map(|address| address.to_string());
    }
    let labels_ok = host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    labels_ok.then(|| host.to_owned())
}

fn database_problem(error: sqlx::Error) -> Problem {
    match &error {
        sqlx::Error::Database(database) => match database.code().as_deref() {
            Some("42501") => Problem::forbidden(),
            // The only 22023 raised after request validation is a time zone unknown to PostgreSQL.
            Some("22023") => Problem::invalid_field("timezone", "unknown_timezone"),
            Some("23514") => Problem::invalid_request(),
            _ => Problem::unavailable(),
        },
        _ => Problem::unavailable(),
    }
}

fn etag(settings: &InstanceSettings) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{}\"", settings.revision))]
}

async fn read_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let settings =
        sqlx::query_as::<_, InstanceSettings>("SELECT * FROM tarantula.read_instance_settings()")
            .fetch_optional(&mut *transaction)
            .await
            .map_err(database_problem)?
            .ok_or_else(Problem::unavailable)?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    // Every active session reads name, locale and time zone (they drive the shell); the public
    // URL and the editor identity are administrative data, absent for everyone else.
    let mut body = serde_json::to_value(&settings).map_err(|_| Problem::unavailable())?;
    if !identity.global
        && let Some(object) = body.as_object_mut()
    {
        object.remove("public_url");
        object.remove("updated_by");
    }
    Ok((StatusCode::OK, etag(&settings), Json(body)))
}

async fn update_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    patch: Result<Json<InstancePatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let patch = json_body(patch)?;
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let change = Change::from_patch(patch)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&(expected_revision, &change)).map_err(|_| Problem::unavailable())?,
    );

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:instance-update:{}:{}", identity.id, key))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation=$2 AND idempotency_key=$3",
    )
    .bind(&identity.id)
    .bind(OPERATION)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let settings: InstanceSettings =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::OK, etag(&settings), Json(settings)));
    }

    let outcome = sqlx::query_as::<_, UpdateOutcome>(
        "SELECT * FROM tarantula.update_instance_settings($1,$2,$3,$4,$5,$6)",
    )
    .bind(expected_revision)
    .bind(&change.instance_name)
    .bind(change.public_url.is_some() || change.clear_public_url)
    .bind(&change.public_url)
    .bind(&change.timezone)
    .bind(&change.locale)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if !outcome.updated {
        return Err(Problem::precondition_failed());
    }
    let settings = outcome.settings;
    let body = serde_json::to_value(&settings).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'',$2,$3,$4,200,$5)")
        .bind(&identity.id)
        .bind(OPERATION)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&body)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    // Field names only: values (notably the public URL) stay out of the audit trail.
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'instance.updated','completed',gen_random_uuid()::text,jsonb_build_object('revision',$2::bigint,'fields',$3::jsonb))")
        .bind(&identity.id)
        .bind(settings.revision)
        .bind(serde_json::json!(change.fields()))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::OK, etag(&settings), Json(settings)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_is_normalized_or_refused() {
        for (raw, expected) in [
            (
                "https://Painel.Example.TEST/",
                "https://painel.example.test",
            ),
            ("HTTP://example.test:80/app", "http://example.test/app"),
            (
                "https://example.test:8443?x=1",
                "https://example.test:8443?x=1",
            ),
            ("https://[::1]:8443/", "https://[::1]:8443"),
            ("  https://10.0.0.5  ", "https://10.0.0.5"),
            (
                "https://example.test/a%20b?x=(1)&y=2",
                "https://example.test/a%20b?x=(1)&y=2",
            ),
        ] {
            assert_eq!(
                normalize_public_url(raw).as_deref(),
                Some(expected),
                "{raw}"
            );
        }
        for refused in [
            "",
            "ftp://example.test",
            "javascript://example.test/%0Aalert(1)",
            "example.test",
            "https://",
            "https://user:secret@example.test",
            "https://@example.test",
            "https://example.test#frag",
            "https://exa mple.test",
            "https://example.test/\u{e9}",
            "https://xn--bad-.test",
            "https://example.test:0",
            "https://example.test:65536",
            "https://example.test:80a",
            "https://example.test:",
            "https://[::1",
            "https://[nope]/",
            "https://example..test",
            "https://exa\\mple.test",
            "https://example.test/a\"b",
            "https://example.test/<x>",
            "https://example.test/a|b",
            "https://example.test/a^b",
            "https://example.test/%zz",
            "https://example.test/%4",
            "https://example.test/a{b}",
            "https://example.test/?q=a`b",
            "https://example.test/?y=[2]",
            "https://example.test/a]b",
            "https://999.999.999.999",
            "https://256.1.1.1",
            "https://1.2.3",
            "https://123/",
            "https://01.02.03.04",
            "https://0x7f.1",
            "https://0x7f000001",
            "https://0x7f.0x0.0x0.0x1",
            "https://0177.0.0.1",
            "https://example.123",
            "https://example.0x1f",
            "https://2130706433",
        ] {
            assert_eq!(normalize_public_url(refused), None, "{refused}");
        }
        let long = format!("https://example.test/{}", "a".repeat(URL_MAX_BYTES));
        assert_eq!(normalize_public_url(&long), None);
    }

    #[test]
    fn instance_name_refuses_invisible_and_directional_characters() {
        assert_eq!(
            valid_name("  Matriz SP ").ok().as_deref(),
            Some("Matriz SP")
        );
        for bad in [
            "",
            "a\u{202E}b",
            "a\u{2066}b",
            "a\u{2069}b",
            "a\u{200B}b",
            "a\u{200F}b",
            "a\u{FEFF}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{061C}b",
            "a\u{2060}b",
            "a\u{2064}b",
            "a\u{00AD}b",
            "a\u{180E}b",
            "a\u{115F}b",
            "a\u{3164}b",
            "a\u{FFF9}b",
            "a\u{FFFB}b",
            "a\u{E0001}b",
            "a\u{E007F}b",
            "a\nb",
        ] {
            assert!(valid_name(bad).is_err(), "{bad:?}");
        }
        assert!(valid_name(&"x".repeat(81)).is_err());
    }

    #[test]
    fn explicit_null_in_a_patch_field_is_rejected() {
        for body in [
            r#"{"instance_name":null}"#,
            r#"{"public_url":null}"#,
            r#"{"timezone":null}"#,
            r#"{"locale":null}"#,
        ] {
            assert!(
                serde_json::from_str::<InstancePatch>(body).is_err(),
                "{body}"
            );
        }
        let patch: InstancePatch = serde_json::from_str(r#"{"timezone":"UTC"}"#).unwrap();
        assert_eq!(patch.timezone.as_deref(), Some("UTC"));
        assert!(patch.instance_name.is_none());
    }

    #[test]
    fn timezone_shape_excludes_odd_names() {
        for good in [
            "America/Sao_Paulo",
            "UTC",
            "Etc/GMT+3",
            "America/Argentina/Buenos_Aires",
        ] {
            assert!(valid_timezone_name(good), "{good}");
        }
        for bad in [
            "",
            "posix/UTC",
            "right/UTC",
            "../etc",
            "UTC ",
            "America//X",
            "America/",
            "1UTC",
        ] {
            assert!(!valid_timezone_name(bad), "{bad}");
        }
    }
}
