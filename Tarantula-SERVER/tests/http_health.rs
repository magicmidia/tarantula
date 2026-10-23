use axum::{body::to_bytes, http::Request};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

use tarantula_server::http::{AppState, router};

fn test_pool() -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(100))
        .connect_lazy("postgres://tarantula:unused@127.0.0.1:1/tarantula")
        .expect("valid lazy test connection")
}

#[tokio::test]
async fn liveness_does_not_depend_on_database_availability() {
    let response = router(AppState::new(test_pool()))
        .oneshot(
            Request::builder()
                .uri("/healthz/live")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router response");

    assert_eq!(response.status(), 200);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body");
    assert_eq!(&body[..], br#"{"status":"live"}"#);
}

#[tokio::test]
async fn readiness_returns_problem_details_when_database_is_unavailable() {
    let response = router(AppState::new(test_pool()))
        .oneshot(
            Request::builder()
                .uri("/healthz/ready")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router response");

    assert_eq!(response.status(), 503);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap(),
        "application/problem+json"
    );
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body");
    let problem: serde_json::Value = serde_json::from_slice(&body).expect("problem JSON");
    assert_eq!(problem["status"], 503);
    assert_eq!(problem["code"], "database_unavailable");
    assert!(!body.windows(8).any(|window| window == b"password"));
}
