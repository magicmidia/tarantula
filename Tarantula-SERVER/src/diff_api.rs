//! `POST /organizations/{id}/diff` (03-T15): compara dois textos enviados no corpo. Sem
//! persistencia e sem acesso a versoes (03-T12 ainda nao existe); e a mesma funcao que o
//! armazenamento de versoes vai chamar, e e como se prova o motor pela fronteira HTTP.
//!
//! Autorizacao: `AssetRead` (todo membro; o administrador global entra auditado quando nao tem
//! vinculo, DEC-105). So as representacoes `normalized` e `sanitized` sao comparaveis; `raw` e
//! recusada com `403 raw_not_allowed` para TODOS os papeis ate existir a permissao de P-14 (a
//! configuracao bruta carrega segredos). A conta e a organizacao sao decididas ANTES de qualquer
//! validacao do corpo, e `401` vem antes de tudo.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::{
    auth::{
        authenticate, bearer_hash, record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    diff::{self, Diff, DiffError, Options, Overrun},
    http::{AppState, FieldErrors, Problem, json_body, path_param},
};

/// Dois textos de ate 2 MiB cada, mais o envelope JSON.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_LABEL_CHARS: usize = 120;
/// Comparacoes simultaneas: cada uma ocupa uma thread por ate o orcamento de tempo.
pub(crate) static SLOTS: Semaphore = Semaphore::const_new(4);

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/organizations/{organization_id}/diff",
        post(compare).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompareRequest {
    representation: String,
    left: String,
    right: String,
    context: Option<usize>,
    volatile_patterns: Option<Vec<String>>,
    include_patch: Option<bool>,
    left_label: Option<String>,
    right_label: Option<String>,
}

#[derive(Serialize)]
struct CompareResponse {
    representation: &'static str,
    #[serde(flatten)]
    diff: Diff,
    #[serde(skip_serializing_if = "Option::is_none")]
    patch: Option<String>,
}

fn too_large(overrun: Overrun) -> Problem {
    match overrun {
        Overrun::Bytes | Overrun::Lines => Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Input too large",
            "Each text is limited to 2 MiB and 50,000 lines.",
            "diff_input_too_large",
        ),
        Overrun::Time => Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Comparison budget exceeded",
            "The texts are too different to compare within the time budget; no partial result is given.",
            "diff_budget_exceeded",
        ),
    }
}

pub(crate) fn problem(error: DiffError) -> Problem {
    match error {
        DiffError::TooLarge(overrun) => too_large(overrun),
        DiffError::ContextOutOfRange => Problem::invalid_field("context", "out_of_range"),
        DiffError::TooManyPatterns => Problem::invalid_field("volatile_patterns", "too_many"),
        DiffError::InvalidPattern { code, .. } => Problem::invalid_field("volatile_patterns", code),
    }
}

async fn compare(
    State(state): State<AppState>,
    organization: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<CompareRequest>, JsonRejection>,
) -> Result<Json<CompareResponse>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::AssetRead,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    let request = json_body(body)?;

    let representation = match request.representation.as_str() {
        "normalized" => "normalized",
        "sanitized" => "sanitized",
        // Segredos em claro: sem a permissao de P-14 ninguem compara a representacao bruta.
        "raw" => {
            return Err(Problem::new(
                StatusCode::FORBIDDEN,
                "Raw configuration not comparable",
                "Only the normalized and sanitized representations can be compared.",
                "raw_not_allowed",
            ));
        }
        _ => return Err(Problem::invalid_field("representation", "invalid_value")),
    };
    let mut errors = FieldErrors::default();
    for (field, label) in [
        ("left_label", &request.left_label),
        ("right_label", &request.right_label),
    ] {
        if label
            .as_deref()
            .is_some_and(|text| text.chars().count() > MAX_LABEL_CHARS)
        {
            errors.add(field, "too_long");
        }
    }
    errors.finish()?;

    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "diff.compared",
            serde_json::json!({"representation":representation}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;

    let permit = SLOTS.try_acquire().map_err(|_| {
        Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many comparisons",
            "Other comparisons are running; try again shortly.",
            "diff_busy",
        )
    })?;
    // O algoritmo e CPU puro por ate o orcamento: fora do executor assincrono, com a vaga presa
    // a tarefa (se o cliente desistir, a vaga so volta quando a tarefa termina).
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let patterns: Vec<&str> = request
            .volatile_patterns
            .iter()
            .flatten()
            .map(String::as_str)
            .collect();
        let options = Options {
            context: request.context.unwrap_or(diff::DEFAULT_CONTEXT),
            volatile_patterns: &patterns,
            ..Options::default()
        };
        diff::compare(&request.left, &request.right, &options).map(|result| {
            let patch = request.include_patch.unwrap_or(false).then(|| {
                result.unified_patch(
                    request.left_label.as_deref().unwrap_or("left"),
                    request.right_label.as_deref().unwrap_or("right"),
                )
            });
            (result, patch)
        })
    })
    .await
    .map_err(|_| Problem::unavailable())?
    .map_err(problem)?;
    let (diff, patch) = outcome;
    Ok(Json(CompareResponse {
        representation,
        diff,
        patch,
    }))
}
