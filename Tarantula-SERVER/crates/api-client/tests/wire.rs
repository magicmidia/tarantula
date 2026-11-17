//! The client on the wire, against a fake HTTP server in loopback (`support`): what it sends, how many
//! times, to whom, what it refuses, and what it never lets out. The faults here (a connection closed after
//! the request, a `503`, a redirect, a body over the limit, silence) are the ones the real SERVER cannot be
//! asked to commit; `live.rs` is the same client against the real SERVER.

mod support;

use std::time::Duration;

use support::{Answer, Fake, Plan, SITE, TOKEN, client, client_with};
use tarantula_api_client::{
    Client, Config, ConfigError, Error, Malformed, Phase, ProblemKind, Revision, Secret,
    TransportKind, collect_pages,
    models::{
        ExportOrganizationAssetsQuery, ListSitesQuery, LocalRole, LoginRequest, SiteInput,
        SitePatch, SitePatchClearFieldsItem,
    },
};
use tokio::net::TcpListener;

fn site_input() -> SiteInput {
    SiteInput {
        name: "Matriz".into(),
        description: None,
        cidrs: None,
    }
}

fn created() -> Answer {
    Answer::json(201, SITE).header("etag", "\"1\"")
}

fn current() -> Answer {
    Answer::json(200, SITE).header("etag", "\"3\"")
}

fn every_text(error: &Error) -> String {
    format!("{error:?} | {error}")
}

#[tokio::test]
async fn a_repeated_mutation_carries_the_same_key_and_a_new_operation_gets_a_new_one() {
    let fake = Fake::start(|n| match n {
        0 => Plan::DropAfterRequest,
        _ => Plan::Answer(created()),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let site = client
        .create_site("org", &site_input())
        .await
        .expect("settled by the repetition");
    assert_eq!(site.value.name, "Matriz");
    assert_eq!(site.etag.as_header(), "\"1\"");
    let seen = fake.requests();
    assert_eq!(seen.len(), 2, "one attempt, one repetition");
    let key = seen[0]
        .header("idempotency-key")
        .expect("a key on the first attempt");
    assert_eq!(
        seen[1].header("idempotency-key"),
        Some(key),
        "the repetition reuses the key"
    );
    assert_eq!(key.len(), 32);
    assert_eq!(seen[0].body, seen[1].body, "same body");
    // A second logical operation is a new key (control: the key is not a constant).
    client
        .create_site("org", &site_input())
        .await
        .expect("second creation");
    let seen = fake.requests();
    assert_ne!(seen[2].header("idempotency-key"), Some(key));
}

#[tokio::test]
async fn a_key_the_caller_keeps_is_the_one_sent() {
    let fake = Fake::start(|_| Plan::Answer(created())).await;
    let key = tarantula_api_client::IdempotencyKey::new("resume-after-crash-0001").unwrap();
    let client = client(&fake.url(), Some(TOKEN)).with_idempotency_key(key);
    client.create_site("org", &site_input()).await.unwrap();
    assert_eq!(
        fake.requests()[0].header("idempotency-key"),
        Some("resume-after-crash-0001")
    );
}

#[tokio::test]
async fn an_unsettled_mutation_is_an_unknown_outcome_with_the_key_and_is_never_resent_without_it() {
    // Keyed mutation: attempts = 1 + 2 repetitions, all with the same key, then OutcomeUnknown carrying it.
    let fake = Fake::start(|_| Plan::DropAfterRequest).await;
    let client = client(&fake.url(), Some(TOKEN));
    let error = client
        .create_site("org", &site_input())
        .await
        .expect_err("never answered");
    let seen = fake.requests();
    let Error::OutcomeUnknown {
        key: Some(key),
        cause,
        ..
    } = &error
    else {
        panic!("expected OutcomeUnknown, got {error:?}");
    };
    assert!(cause.request_may_have_been_sent);
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter()
            .all(|request| request.header("idempotency-key") == Some(key.as_str()))
    );
    assert!(
        error.to_string().contains(key.as_str()),
        "the person is told which key to repeat with"
    );

    // Idempotent by nature (no key to carry): repeated like a keyed one, and the unknown outcome has no key.
    let fake = Fake::start(|_| Plan::DropAfterRequest).await;
    let revision = Revision::parse("2").unwrap();
    let error = self::client(&fake.url(), Some(TOKEN))
        .cancel_change("org", "change-1", &revision)
        .await
        .expect_err("never answered");
    assert!(
        matches!(error, Error::OutcomeUnknown { key: None, .. }),
        "{error:?}"
    );
    assert_eq!(fake.requests().len(), 3);

    // Neither a key nor idempotence by nature (only `login` today): never repeated after an ambiguous failure.
    let fake = Fake::start(|_| Plan::DropAfterRequest).await;
    let error = self::client(&fake.url(), Some(TOKEN))
        .login(None, &login_request())
        .await
        .expect_err("never answered");
    assert!(
        matches!(error, Error::OutcomeUnknown { key: None, .. }),
        "{error:?}"
    );
    assert_eq!(fake.requests().len(), 1, "nothing safe to resend");

    // A read is not a mutation: the failure is a plain transport error, not an unknown outcome, not repeated.
    let fake = Fake::start(|_| Plan::DropAfterRequest).await;
    let error = self::client(&fake.url(), Some(TOKEN))
        .get_site("org", "s-1")
        .await
        .expect_err("never answered");
    assert!(matches!(error, Error::Transport(_)), "{error:?}");
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn nothing_sent_means_everything_is_repeatable_and_never_an_unknown_outcome() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener); // nobody listens there any more
    let client = client_with(&format!("http://{address}"), Some(TOKEN), |config| {
        config.timeouts(tarantula_api_client::Timeouts {
            connect: Duration::from_millis(300),
            ..tarantula_api_client::Timeouts::default()
        })
    });
    let error = client
        .create_site("org", &site_input())
        .await
        .expect_err("nobody home");
    let Error::Transport(failure) = &error else {
        panic!("a mutation that never left is not an unknown outcome: {error:?}");
    };
    assert!(!failure.request_may_have_been_sent);
    assert!(matches!(
        failure.kind,
        TransportKind::Connect(_) | TransportKind::Timeout(Phase::Connect)
    ));
}

#[tokio::test]
async fn throttling_and_unavailability_are_repeated_only_as_the_contract_says() {
    let revision = Revision::parse("2").unwrap();
    // 429 with a short Retry-After: repeated, same key.
    let fake = Fake::start(|n| match n {
        0 => Plan::Answer(
            Answer::problem(429, "rate_limited", "Too many").header("retry-after", "0"),
        ),
        _ => Plan::Answer(created()),
    })
    .await;
    client(&fake.url(), Some(TOKEN))
        .create_site("org", &site_input())
        .await
        .expect("repeated after 429");
    let seen = fake.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[0].header("idempotency-key"),
        seen[1].header("idempotency-key")
    );

    // 503 with Retry-After: repeated for a keyed mutation; without Retry-After: not repeated.
    let fake = Fake::start(|n| match n {
        0 => Plan::Answer(Answer::problem(503, "unavailable", "Down").header("retry-after", "0")),
        _ => Plan::Answer(created()),
    })
    .await;
    client(&fake.url(), Some(TOKEN))
        .create_site("org", &site_input())
        .await
        .expect("repeated after 503");
    assert_eq!(fake.requests().len(), 2);
    let fake = Fake::start(|_| Plan::Answer(Answer::problem(503, "unavailable", "Down"))).await;
    let error = client(&fake.url(), Some(TOKEN))
        .create_site("org", &site_input())
        .await
        .expect_err("503");
    assert!(
        matches!(&error, Error::Problem(p) if p.kind == ProblemKind::Server && p.code == "unavailable")
    );
    assert_eq!(fake.requests().len(), 1, "no Retry-After, no repetition");

    // A Retry-After above the ceiling (30 s) is reported, not waited for.
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::problem(429, "rate_limited", "Slow down").header("retry-after", "31"))
    })
    .await;
    let error = client(&fake.url(), Some(TOKEN))
        .create_site("org", &site_input())
        .await
        .expect_err("429");
    let Error::Problem(problem) = &error else {
        panic!("{error:?}")
    };
    assert_eq!(
        (problem.kind, problem.retry_after),
        (ProblemKind::RateLimited, Some(31))
    );
    assert_eq!(fake.requests().len(), 1);

    // Persistent 429: one attempt and at most two repetitions, then the Problem.
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::problem(429, "rate_limited", "Slow").header("retry-after", "0"))
    })
    .await;
    let error = client(&fake.url(), Some(TOKEN))
        .create_site("org", &site_input())
        .await
        .expect_err("429");
    assert!(matches!(&error, Error::Problem(p) if p.kind == ProblemKind::RateLimited));
    assert_eq!(fake.requests().len(), 3);

    // Neither key nor idempotence by nature (`login`): 503 is not repeated (the SERVER may have run it), 429 is
    // (it did not). Control: an operation idempotent by nature IS repeated after the same 503.
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::problem(503, "unavailable", "Down").header("retry-after", "0"))
    })
    .await;
    client(&fake.url(), Some(TOKEN))
        .login(None, &login_request())
        .await
        .expect_err("503");
    assert_eq!(fake.requests().len(), 1);
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::problem(503, "unavailable", "Down").header("retry-after", "0"))
    })
    .await;
    client(&fake.url(), Some(TOKEN))
        .cancel_change("org", "c", &revision)
        .await
        .expect_err("503");
    assert_eq!(fake.requests().len(), 3);
    let session = "cd".repeat(32);
    let reply = format!(
        r#"{{"token":"{session}","token_type":"Bearer","expires_in":28800,"must_change_password":false}}"#
    );
    let fake = Fake::start(move |n| match n {
        0 => Plan::Answer(Answer::problem(429, "rate_limited", "Slow").header("retry-after", "0")),
        _ => Plan::Answer(Answer::json(200, &reply)),
    })
    .await;
    client(&fake.url(), Some(TOKEN))
        .login(None, &login_request())
        .await
        .expect("repeated after 429");
    assert_eq!(fake.requests().len(), 2);
}

fn login_request() -> LoginRequest {
    LoginRequest {
        username: "ana".into(),
        password: Secret::new("pw-not-a-real-one"),
        totp: Some(Secret::new("123456")),
    }
}

#[tokio::test]
async fn refusals_are_typed_and_never_repeated() {
    let revision = Revision::parse("2").unwrap();
    for (status, code, kind) in [
        (400, "invalid_request", ProblemKind::BadRequest),
        (401, "unauthorized", ProblemKind::Unauthorized),
        (403, "forbidden", ProblemKind::Forbidden),
        (404, "not_found", ProblemKind::NotFound),
        (409, "conflict", ProblemKind::Conflict),
        (412, "revision_conflict", ProblemKind::RevisionConflict),
        (413, "payload_too_large", ProblemKind::PayloadTooLarge),
        (422, "scope_exceeds_owner", ProblemKind::Unprocessable),
        (428, "revision_required", ProblemKind::RevisionRequired),
        (500, "internal", ProblemKind::Server),
    ] {
        let fake = Fake::start(move |_| Plan::Answer(Answer::problem(status, code, "Title"))).await;
        let client = client(&fake.url(), Some(TOKEN));
        let reads = client.get_site("org", "s-1").await.expect_err("refused");
        let writes = client
            .update_site("org", "s-1", &revision, &SitePatch::default())
            .await
            .expect_err("refused");
        for error in [reads, writes] {
            let Error::Problem(problem) = &error else {
                panic!("{status}: {error:?}")
            };
            assert_eq!(
                (problem.status, problem.kind, problem.code.as_str()),
                (status, kind, code)
            );
        }
        assert_eq!(
            fake.requests().len(),
            2,
            "{status}: one request per call, never repeated"
        );
    }

    // A 400 carries its fields and counters as the SERVER sent them.
    let body = r#"{"type":"about:blank","title":"Invalid request","status":400,"detail":"d","code":"invalid_request","errors":{"name":"required","cidrs":"too_many"},"limit":8}"#;
    let fake = Fake::start(move |_| {
        Plan::Answer(Answer {
            status: 400,
            headers: vec![("content-type".into(), "application/problem+json".into())],
            body: body.as_bytes().to_vec(),
        })
    })
    .await;
    let error = client(&fake.url(), Some(TOKEN))
        .create_site("org", &site_input())
        .await
        .expect_err("400");
    let Error::Problem(problem) = &error else {
        panic!("{error:?}")
    };
    assert_eq!(
        problem.errors.get("name").map(String::as_str),
        Some("required")
    );
    assert_eq!(
        problem.errors.get("cidrs").map(String::as_str),
        Some("too_many")
    );
    assert_eq!(problem.extra.get("limit"), Some(&serde_json::json!(8)));
}

#[tokio::test]
async fn an_update_sends_the_revision_it_was_given_and_a_stale_one_is_a_conflict_not_a_retry() {
    let fake = Fake::start(|n| match n {
        0 => Plan::Answer(current()),
        1 => Plan::Answer(Answer::json(200, SITE).header("etag", "\"4\"")),
        _ => Plan::Answer(Answer::problem(412, "revision_conflict", "Stale")),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let site = client.get_site("org", "s-1").await.unwrap();
    assert_eq!(site.etag.as_header(), "\"3\"");
    let patch = SitePatch {
        name: Some("Filial".into()),
        clear_fields: Some(vec![SitePatchClearFieldsItem::Description]),
        ..SitePatch::default()
    };
    let updated = client
        .update_site("org", "s-1", &site.etag, &patch)
        .await
        .unwrap();
    assert_eq!(updated.etag.as_header(), "\"4\"");
    let update = &fake.requests()[1];
    assert_eq!(
        (update.method.as_str(), update.target.as_str()),
        ("PATCH", "/api/v1/organizations/org/sites/s-1")
    );
    assert_eq!(update.header("if-match"), Some("\"3\""));
    assert!(update.header("idempotency-key").is_some());
    assert_eq!(update.header("content-type"), Some("application/json"));
    let body: serde_json::Value = serde_json::from_slice(&update.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"name": "Filial", "clear_fields": ["description"]})
    );

    // The old revision: 412 as a typed conflict, ONE request, no automatic "try again with the new one".
    let error = client
        .update_site("org", "s-1", &site.etag, &patch)
        .await
        .expect_err("stale");
    assert!(matches!(&error, Error::Problem(p) if p.kind == ProblemKind::RevisionConflict));
    assert_eq!(fake.requests().len(), 3);
}

#[tokio::test]
async fn a_resource_without_its_revision_is_a_malformed_answer() {
    let fake = Fake::start(|_| Plan::Answer(Answer::json(200, SITE))).await;
    let error = client(&fake.url(), Some(TOKEN))
        .get_site("org", "s-1")
        .await
        .expect_err("no ETag");
    assert!(
        matches!(error, Error::MalformedResponse(Malformed::MissingRevision)),
        "{error:?}"
    );
    let fake =
        Fake::start(|_| Plan::Answer(Answer::json(200, SITE).header("etag", "W/\"3\""))).await;
    let error = client(&fake.url(), Some(TOKEN))
        .get_site("org", "s-1")
        .await
        .expect_err("weak ETag");
    assert!(
        matches!(error, Error::MalformedResponse(Malformed::MissingRevision)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_cursor_list_is_walked_page_by_page_without_repeating_or_skipping() {
    let item = |id: &str| {
        format!(
            r#"{{"id":"{id}","organization_id":"org","name":"{id}","description":null,"cidrs":[],"revision":1}}"#
        )
    };
    let fake = Fake::start(move |_| {
        Plan::Dynamic(Box::new(move |request| {
            let (data, next) = match request.query("cursor").as_deref() {
                None => (vec![item("a"), item("b")], r#""c1""#),
                Some("c1") => (vec![item("c"), item("d")], r#""c2""#),
                Some("c2") => (vec![item("e")], "null"),
                Some(other) => panic!("unexpected cursor {other}"),
            };
            Answer::json(
                200,
                &format!(r#"{{"data":[{}],"next_cursor":{next}}}"#, data.join(",")),
            )
        }))
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let fetch = async |cursor: Option<String>| {
        client
            .list_sites(
                "org",
                &ListSitesQuery {
                    cursor,
                    limit: Some(2),
                    q: Some("a b".into()),
                },
            )
            .await
    };
    let all = collect_pages(fetch, 100).await.unwrap();
    let ids: Vec<_> = all.items.iter().map(|site| site.id.as_str()).collect();
    assert_eq!(ids, ["a", "b", "c", "d", "e"]);
    assert!(!all.truncated);
    let seen = fake.requests();
    let cursors: Vec<_> = seen.iter().map(|request| request.query("cursor")).collect();
    assert_eq!(cursors, [None, Some("c1".into()), Some("c2".into())]);
    assert!(
        seen.iter().all(|r| r.query("limit").as_deref() == Some("2")
            && r.query("q").as_deref() == Some("a%20b"))
    );

    // The ceiling is reported, never silent.
    let cut = collect_pages(
        async |cursor: Option<String>| {
            client
                .list_sites(
                    "org",
                    &ListSitesQuery {
                        cursor,
                        ..Default::default()
                    },
                )
                .await
        },
        3,
    )
    .await
    .unwrap();
    assert_eq!(cut.items.len(), 3);
    assert!(cut.truncated);
}

#[tokio::test]
async fn an_error_that_is_not_a_problem_document_is_never_passed_on() {
    let hostile = "<html><body>SECRET-INTERNAL-TEXT \u{1b}]52;c;QQ==\u{7}</body></html>";
    for answer in [
        Answer {
            status: 502,
            headers: vec![("content-type".into(), "text/html".into())],
            body: hostile.as_bytes().to_vec(),
        },
        // JSON but not a Problem (no `code`).
        Answer::json(500, r#"{"message":"SECRET-INTERNAL-TEXT"}"#),
        // A Problem-shaped body with the wrong media type.
        Answer {
            status: 500,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: br#"{"title":"t","code":"c"}"#.to_vec(),
        },
    ] {
        let status = answer.status;
        let fake = Fake::start(move |_| Plan::Answer(answer.clone())).await;
        let error = client(&fake.url(), Some(TOKEN))
            .get_site("org", "s-1")
            .await
            .expect_err("error");
        assert!(
            matches!(error, Error::UnexpectedStatus { status: s } if s == status),
            "{error:?}"
        );
        assert!(!every_text(&error).contains("SECRET-INTERNAL-TEXT"));
    }
    // A real Problem keeps the server's text raw in its fields and safe in `Display`.
    let body = r#"{"type":"about:blank","title":"Nope\u001b[2J","status":403,"detail":"x\u001b]52;c;QQ==\u0007y","code":"forbidden"}"#;
    let fake = Fake::start(move |_| {
        Plan::Answer(Answer {
            status: 403,
            headers: vec![("content-type".into(), "application/problem+json".into())],
            body: body.as_bytes().to_vec(),
        })
    })
    .await;
    let error = client(&fake.url(), Some(TOKEN))
        .get_site("org", "s-1")
        .await
        .expect_err("403");
    let Error::Problem(problem) = &error else {
        panic!("{error:?}")
    };
    assert!(
        problem.detail.contains('\u{1b}'),
        "the field is the server's text, untouched"
    );
    let shown = error.to_string();
    assert!(
        !shown.contains('\u{1b}') && !shown.contains("52;c"),
        "{shown:?}"
    );
    assert!(shown.contains("forbidden"));
}

#[tokio::test]
async fn unknown_members_and_enum_values_are_tolerated_and_a_missing_required_one_is_not() {
    let member = |role: &str, extra: &str| {
        format!(
            r#"{{"user_id":"u-1","username":"ana",{extra}"display_name":"Ana","role":"{role}","status":"active","revision":1}}"#
        )
    };
    let page = |item: String| format!(r#"{{"data":[{item}],"next_cursor":null,"future":true}}"#);
    let known = member("reader", "");
    let novel = member("superuser", r#""added_later":{"a":[1,2]},"#);
    let missing =
        r#"{"user_id":"u-1","display_name":"Ana","role":"reader","status":"active","revision":1}"#
            .to_owned();
    let fake = Fake::start(move |n| {
        Plan::Answer(Answer::json(
            200,
            &page(match n {
                0 => known.clone(),
                1 => novel.clone(),
                _ => missing.clone(),
            }),
        ))
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let query = tarantula_api_client::PageQuery::default();
    let list = || client.list_organization_memberships("org", &query);
    assert_eq!(list().await.unwrap().data[0].role, LocalRole::Reader);
    let tolerated = list().await.unwrap();
    assert_eq!(tolerated.data[0].role, LocalRole::Other("superuser".into()));
    assert_eq!(tolerated.data[0].role.as_str(), "superuser");
    let error = list().await.expect_err("a required member is absent");
    assert!(
        matches!(error, Error::MalformedResponse(Malformed::InvalidJson)),
        "{error:?}"
    );
}

#[tokio::test]
async fn silence_is_a_timeout_and_a_mutation_that_timed_out_is_an_unknown_outcome() {
    let fake = Fake::start(|_| Plan::Hang).await;
    let client = client_with(&fake.url(), Some(TOKEN), |config| {
        config.timeouts(tarantula_api_client::Timeouts {
            response: Duration::from_millis(150),
            ..tarantula_api_client::Timeouts::default()
        })
    });
    let error = client.get_site("org", "s-1").await.expect_err("silence");
    assert!(
        matches!(&error, Error::Transport(t) if t.kind == TransportKind::Timeout(Phase::Response) && t.request_may_have_been_sent),
        "{error:?}"
    );
    assert_eq!(
        fake.requests().len(),
        1,
        "a read is not repeated after an ambiguous failure"
    );
    let error = client
        .create_site("org", &site_input())
        .await
        .expect_err("silence");
    let Error::OutcomeUnknown { key: Some(key), .. } = &error else {
        panic!("{error:?}")
    };
    let seen = fake.requests();
    assert_eq!(
        seen.len(),
        1 + 3,
        "the read, then the attempt and its two repetitions"
    );
    assert!(
        seen[1..]
            .iter()
            .all(|r| r.header("idempotency-key") == Some(key.as_str()))
    );
}

#[tokio::test]
async fn a_redirect_is_an_error_and_the_bearer_goes_nowhere_else() {
    let elsewhere = Fake::start(|_| Plan::Answer(current())).await;
    let target = elsewhere.url();
    for status in [301_u16, 302, 303, 307, 308] {
        let target = target.clone();
        let configured = Fake::start(move |_| {
            Plan::Answer(
                Answer {
                    status,
                    headers: vec![],
                    body: vec![],
                }
                .header(
                    "location",
                    &format!("{target}/api/v1/organizations/org/sites/s-1"),
                ),
            )
        })
        .await;
        let client = client(&configured.url(), Some(TOKEN));
        let error = client.get_site("org", "s-1").await.expect_err("redirect");
        assert!(
            matches!(error, Error::Redirect { status: s } if s == status),
            "{error:?}"
        );
        let error = client
            .create_site("org", &site_input())
            .await
            .expect_err("redirect");
        assert!(
            matches!(error, Error::Redirect { status: s } if s == status),
            "{error:?}"
        );
        // Control: the credential DID reach the host that was configured ...
        let seen = configured.requests();
        assert_eq!(seen.len(), 2, "{status}: never repeated");
        assert_eq!(
            seen[0].header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
    }
    // ... and nothing reached the host the redirect pointed at.
    assert_eq!(elsewhere.requests().len(), 0);
    assert_eq!(
        elsewhere
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn the_credential_never_leaves_except_in_the_authorization_header() {
    // Several outcomes in a row, each of which may print an error; the planted token must be in none of them.
    let fake = Fake::start(|n| match n {
        0 => Plan::Answer(current()),
        1 => Plan::Answer(Answer::problem(403, "forbidden", "No")),
        2 => Plan::Answer(Answer::json(502, "<html>")),
        3 => Plan::DropAfterRequest,
        4 => Plan::Answer(
            Answer::json(200, SITE)
                .header("etag", "\"3\"")
                .header("x-pad", &"p".repeat(10)),
        ),
        _ => Plan::DropAfterRequest,
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let mut texts = Vec::new();
    client.get_site("org", "s-1").await.expect("ok");
    for _ in 0..2 {
        texts.push(every_text(
            &client.get_site("org", "s-1").await.expect_err("error"),
        ));
    }
    texts.push(every_text(
        &client.get_site("org", "s-1").await.expect_err("dropped"),
    ));
    for text in &texts {
        assert!(
            !text.contains(&TOKEN[4..]) && !text.contains("tsa_"),
            "{text}"
        );
    }
    assert_eq!(texts.len(), 3);
    // The configuration and the secret print redacted; control: the deliberate way out is the only one.
    let config = Config::new("https://server.example")
        .unwrap()
        .credential(Secret::new(TOKEN), None)
        .unwrap();
    assert!(!format!("{config:?}").contains(&TOKEN[4..]));
    assert_eq!(Secret::new(TOKEN).expose(), TOKEN);

    // What the server received: the token once, in `Authorization`, and nowhere else in any request.
    let seen = fake.requests();
    assert!(seen.len() >= 3);
    for request in &seen {
        let raw = String::from_utf8_lossy(&request.raw);
        assert_eq!(
            raw.matches(&TOKEN[4..]).count(),
            1,
            "exactly once in the whole request"
        );
        assert_eq!(
            request.header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert!(!request.target.contains(&TOKEN[4..]));
        assert!(!String::from_utf8_lossy(&request.body).contains(&TOKEN[4..]));
    }
}

#[tokio::test]
async fn login_and_the_handshake_carry_no_credential_and_a_password_never_prints() {
    let session = "ab".repeat(32);
    let reply = format!(
        r#"{{"token":"{session}","token_type":"Bearer","expires_in":28800,"must_change_password":false}}"#
    );
    let fake = Fake::start(move |_| Plan::Answer(Answer::json(200, &reply))).await;
    // The client HAS a credential; login and the handshake must not send it (control: other calls do).
    let client = client(&fake.url(), Some(TOKEN));
    let request = LoginRequest {
        username: "ana".into(),
        password: Secret::new("planted-password-9f3a"),
        totp: Some(Secret::new("123456")),
    };
    assert!(
        !format!("{request:?}").contains("planted-password"),
        "Debug of the request is redacted"
    );
    let login = client
        .login(Some("tarantula-cli test"), &request)
        .await
        .expect("login");
    assert!(
        !format!("{login:?}").contains(&session),
        "Debug of the answer is redacted"
    );
    assert_eq!(login.token.expose(), session);
    let _ = client.api_info().await;
    let seen = fake.requests();
    assert_eq!(seen[0].header("authorization"), None);
    assert_eq!(seen[0].header("x-client-info"), Some("tarantula-cli test"));
    assert_eq!(seen[1].header("authorization"), None);
    assert_eq!(seen[1].target, "/api/v1");
    assert!(
        String::from_utf8_lossy(&seen[0].body).contains("planted-password-9f3a"),
        "control: the body does carry it"
    );
    client.get_site("org", "s-1").await.ok();
    assert!(fake.requests()[2].header("authorization").is_some());
}

#[tokio::test]
async fn without_a_credential_nothing_is_sent_and_a_bad_path_never_leaves_the_process() {
    let fake = Fake::start(|_| Plan::Answer(current())).await;
    let anonymous = client(&fake.url(), None);
    let error = anonymous
        .get_site("org", "s-1")
        .await
        .expect_err("no credential");
    assert!(
        matches!(error, Error::Config(ConfigError::MissingCredential)),
        "{error:?}"
    );
    assert_eq!(fake.requests().len(), 0);

    let client = client(&fake.url(), Some(TOKEN));
    for bad in ["../x", "a/b", "a b", "", "a?x=1", "%2e%2e"] {
        let error = client.get_site("org", bad).await.expect_err(bad);
        assert!(
            matches!(error, Error::InvalidInput(_)),
            "{bad:?}: {error:?}"
        );
    }
    assert_eq!(
        fake.requests().len(),
        0,
        "form errors are caught before any byte is sent"
    );
    client
        .get_site("org", "s-1")
        .await
        .expect("control: a good path goes through");
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn the_handshake_refuses_another_major_version() {
    for (body, ok) in [
        (r#"{"name":"Tarantula SERVER","api_version":"v1"}"#, true),
        (r#"{"name":"x","api_version":"v2"}"#, false),
    ] {
        let fake = Fake::start(move |_| Plan::Answer(Answer::json(200, body))).await;
        let result = client(&fake.url(), None).api_info().await;
        assert_eq!(result.is_ok(), ok, "{body}: {result:?}");
        if !ok {
            assert!(matches!(result, Err(Error::UnsupportedApiVersion { .. })));
        }
    }
}

#[tokio::test]
async fn accepted_work_is_a_receipt_and_never_presented_as_done() {
    let receipt = r#"{"id":"r-1","schedule_id":"sc-1","revision":2,"kind":"config","asset_count":0,"jobs":[]}"#;
    let fake = Fake::start(move |n| match n {
        0 => Plan::Answer(
            Answer::json(202, receipt)
                .header("location", "/api/v1/organizations/org/server-runs/r-1"),
        ),
        _ => Plan::Answer(
            Answer::json(202, receipt).header("location", "https://elsewhere.example/x"),
        ),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let accepted = client.run_schedule("org", "sc-1").await.expect("202");
    assert_eq!(
        accepted.location.as_deref(),
        Some("/api/v1/organizations/org/server-runs/r-1")
    );
    assert!(matches!(
        accepted.receipt,
        tarantula_api_client::models::RunScheduleResponse::ScheduleRunReceipt(_)
    ));
    // A `Location` that points to another host is not trusted.
    let error = client
        .run_schedule("org", "sc-1")
        .await
        .expect_err("foreign Location");
    // The SERVER accepted the work (202): the header is untrusted, and the person still gets the key.
    assert!(
        matches!(
            error,
            Error::AppliedUnreadable {
                key: Some(_),
                status: 202,
                cause: tarantula_api_client::Unreadable::Malformed(Malformed::InvalidHeader)
            }
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_answer_over_the_limit_fails_visibly_and_one_at_the_limit_does_not() {
    // `description` padded so the whole body is exactly `len` bytes.
    let body_of = |len: usize| {
        let shell = SITE.replace("null", "\"\"");
        let pad = len - shell.len();
        shell.replace(
            "\"description\":\"\"",
            &format!("\"description\":\"{}\"", "x".repeat(pad)),
        )
    };
    let raw = |body: &str, declare: bool| {
        let length = if declare {
            format!("content-length: {}\r\n", body.len())
        } else {
            String::new()
        };
        format!("HTTP/1.1 200 X\r\ncontent-type: application/json\r\netag: \"3\"\r\n{length}connection: close\r\n\r\n{body}").into_bytes()
    };
    let limit = 1024;
    assert_eq!(body_of(limit).len(), limit);
    for (len, declare, ok) in [
        (limit, true, true),
        (limit, false, true),
        (limit + 1, true, false),
        (limit + 1, false, false),
        (5000, true, false),
        (5000, false, false),
    ] {
        let bytes = raw(&body_of(len), declare);
        let fake = Fake::start(move |_| Plan::Raw(bytes.clone())).await;
        let client = client_with(&fake.url(), Some(TOKEN), |config| {
            config.max_response_bytes(limit)
        });
        let result = client.get_site("org", "s-1").await;
        if ok {
            assert!(result.is_ok(), "{len} declared={declare}: {result:?}");
        } else {
            assert!(
                matches!(result, Err(Error::ResponseTooLarge { limit: l }) if l == limit),
                "{len} declared={declare}: {result:?}"
            );
        }
    }
}

fn chunked(pieces: &[&str]) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 X\r\ncontent-type: text/csv\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_vec();
    for piece in pieces {
        out.extend_from_slice(format!("{:x}\r\n{piece}\r\n", piece.len()).as_bytes());
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[tokio::test]
async fn a_download_is_streamed_and_one_that_stops_early_is_an_error_not_a_short_file() {
    let whole = chunked(&["id,name\r\n", "1,a\r\n", "2,b\r\n"]);
    let fake = Fake::start(move |_| Plan::Raw(whole.clone())).await;
    let client = client(&fake.url(), Some(TOKEN));
    let mut download = client
        .export_organization_assets("org", &ExportOrganizationAssetsQuery::default())
        .await
        .expect("download");
    assert_eq!(download.content_type.as_deref(), Some("text/csv"));
    let mut text = Vec::new();
    while let Some(chunk) = download.next_chunk().await.expect("chunk") {
        text.extend_from_slice(&chunk);
    }
    assert_eq!(
        String::from_utf8(text).unwrap(),
        "id,name\r\n1,a\r\n2,b\r\n"
    );

    // Declared 100 bytes, 10 delivered, connection closed: the end must be an error.
    let short = b"HTTP/1.1 200 X\r\ncontent-type: text/csv\r\ncontent-length: 100\r\nconnection: close\r\n\r\n0123456789".to_vec();
    let fake = Fake::start(move |_| Plan::Raw(short.clone())).await;
    let mut download = self::client(&fake.url(), Some(TOKEN))
        .export_organization_assets("org", &ExportOrganizationAssetsQuery::default())
        .await
        .expect("the head arrived");
    let mut ended_cleanly = false;
    let mut failed = false;
    for _ in 0..4 {
        match download.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => {
                ended_cleanly = true;
                break;
            }
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    assert!(failed && !ended_cleanly, "a truncated download must fail");

    // A refusal before the file is a typed Problem.
    let fake = Fake::start(|_| Plan::Answer(Answer::problem(404, "not_found", "Not found"))).await;
    let error = self::client(&fake.url(), Some(TOKEN))
        .export_organization_assets("org", &ExportOrganizationAssetsQuery::default())
        .await
        .err()
        .expect("404");
    assert!(matches!(&error, Error::Problem(p) if p.kind == ProblemKind::NotFound));
}

#[tokio::test]
async fn http_on_a_loopback_name_works_and_a_name_that_is_not_loopback_is_refused_by_the_url() {
    let fake = Fake::start(|_| Plan::Answer(current())).await;
    let by_name = format!("http://localhost:{}", fake.addr.port());
    client(&by_name, Some(TOKEN))
        .get_site("org", "s-1")
        .await
        .expect("localhost resolves to loopback");
    assert!(matches!(
        Config::new("http://192.0.2.1:8080"),
        Err(Error::Config(ConfigError::InsecureTransport))
    ));
    assert!(matches!(
        Config::new("http://server.example.com"),
        Err(Error::Config(ConfigError::InsecureTransport))
    ));
    let _: Client = client(&fake.url(), None);
}

const SCOPE: &str = r#"{"id":"d-1","revision":3,"state":"quarantined","name":"Matriz","site_id":null,"agent_id":"0123456789abcdef0123456789abcdef","allow":["10.0.0.0/24"],"exclude":[],"tcp_ports":[22],"protocols":["icmp","tcp"],"snmp_credentials":[],"allow_snmp_v2c":false,"window":null,"max_hosts":256,"rate_hosts_per_second":10,"concurrency":16,"changed_by":"u-1","created_at_unix_seconds":1,"updated_at_unix_seconds":2,"future_member":true}"#;

#[tokio::test]
async fn a_discovery_run_is_accepted_not_done_and_a_repetition_keeps_the_key_and_the_body() {
    use tarantula_api_client::models::{DiscoveryRunReceiptState, DiscoveryRunRequest};
    let receipt = r#"{"id":"run-1","state":"queued","wait_reason":"waiting_agent","scope_id":"d-1","scope_revision":3,"effective_hosts":254,"authorized_until_unix_seconds":99,"created_at_unix_seconds":1}"#;
    let fake = Fake::start(move |n| match n {
        0 => Plan::DropAfterRequest,
        _ => Plan::Answer(
            Answer::json(202, receipt)
                .header("location", "/api/v1/organizations/org/discovery-runs/run-1"),
        ),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let request = DiscoveryRunRequest {
        scope_id: "d-1".into(),
        targets: vec!["10.0.0.0/24".into()],
        tcp_ports: None,
        protocols: None,
    };
    let accepted = client
        .create_discovery_run("org", &request)
        .await
        .expect("settled by the repetition");
    assert_eq!(accepted.receipt.state, DiscoveryRunReceiptState::Queued);
    assert_eq!(accepted.receipt.effective_hosts, 254);
    assert_eq!(
        accepted.location.as_deref(),
        Some("/api/v1/organizations/org/discovery-runs/run-1")
    );
    let seen = fake.requests();
    assert_eq!(seen.len(), 2, "one attempt, one repetition");
    assert_eq!(
        (seen[0].method.as_str(), seen[0].target.as_str()),
        ("POST", "/api/v1/organizations/org/discovery-runs")
    );
    let key = seen[0].header("idempotency-key").expect("a key");
    assert_eq!(seen[1].header("idempotency-key"), Some(key));
    assert_eq!(seen[0].body, seen[1].body);
    let body: serde_json::Value = serde_json::from_slice(&seen[1].body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"scope_id": "d-1", "targets": ["10.0.0.0/24"]}),
        "optional members left out are not sent"
    );
}

#[tokio::test]
async fn a_discovery_scope_update_sends_the_revision_and_the_whole_scope_and_keeps_an_unknown_state()
 {
    use tarantula_api_client::models::{
        DiscoveryScopeInput, DiscoveryScopeInputProtocolsItem, DiscoveryScopeState,
    };
    let fake = Fake::start(|n| match n {
        0 => Plan::Answer(Answer::json(200, SCOPE).header("etag", "\"4\"")),
        _ => Plan::Answer(Answer::problem(412, "revision_conflict", "Stale")),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let revision = Revision::parse("\"3\"").unwrap();
    let body = DiscoveryScopeInput {
        name: "Matriz".into(),
        site_id: Some(None),
        agent_id: "0123456789abcdef0123456789abcdef".into(),
        allow: vec!["10.0.0.0/24".into()],
        exclude: None,
        tcp_ports: Some(vec![22]),
        protocols: vec![DiscoveryScopeInputProtocolsItem::Icmp],
        snmp_credentials: None,
        allow_snmp_v2c: None,
        window: Some(None),
        max_hosts: None,
        rate_hosts_per_second: None,
        concurrency: None,
        state: None,
    };
    let updated = client
        .update_discovery_scope("org", "d-1", &revision, &body)
        .await
        .expect("updated");
    assert_eq!(updated.etag.as_header(), "\"4\"");
    assert_eq!(
        updated.value.state,
        DiscoveryScopeState::Other("quarantined".into()),
        "an unknown state is kept, not an error"
    );
    let sent = &fake.requests()[0];
    assert_eq!(
        (sent.method.as_str(), sent.target.as_str()),
        ("PUT", "/api/v1/organizations/org/discovery-scopes/d-1")
    );
    assert_eq!(sent.header("if-match"), Some("\"3\""));
    assert!(sent.header("idempotency-key").is_some());
    let json: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "name": "Matriz", "site_id": null,
            "agent_id": "0123456789abcdef0123456789abcdef", "allow": ["10.0.0.0/24"],
            "tcp_ports": [22], "protocols": ["icmp"], "window": null
        }),
        "an explicit null is sent, an omitted member is not"
    );
    // A stale revision is a typed conflict after ONE request, never retried with another revision.
    let error = client
        .update_discovery_scope("org", "d-1", &revision, &body)
        .await
        .expect_err("stale");
    assert!(matches!(&error, Error::Problem(p) if p.kind == ProblemKind::RevisionConflict));
    assert_eq!(fake.requests().len(), 2);
}

const LINK: &str = r#"{"id":"l-1","a":{"node_id":"n-1","port":"p1","name":"sw-a","kind":"asset","asset_id":"a-1"},"b":{"node_id":"n-2","port":"q1","name":"core","kind":"neighbor","asset_id":null},"source":"snmp_lldp_mib","protocol":"lldp","confidence":"quantum","state":"active","stale":false,"first_observed_at_unix_seconds":1,"last_observed_at_unix_seconds":2,"observed_by_a_unix_seconds":2,"observed_by_b_unix_seconds":null,"note":null,"revision":3,"future_member":true}"#;

#[tokio::test]
async fn a_refresh_is_accepted_with_its_refusals_and_a_repetition_keeps_the_key_and_the_body() {
    use tarantula_api_client::models::{TopologyRefreshInput, TopologyRefreshRefusedReason};
    let receipt = r#"{"id":"c-1","accepted_at_unix_seconds":5,"accepted":[{"asset_id":"a-1","job_id":"j-1"}],"refused":[{"asset_id":"a-2","reason":"agent_outdated"},{"asset_id":"a-3","reason":"a_new_reason"}]}"#;
    let fake = Fake::start(move |n| match n {
        0 => Plan::DropAfterRequest,
        _ => Plan::Answer(Answer::json(202, receipt)),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let request = TopologyRefreshInput {
        model_sha256: "ab".repeat(32),
        flow: None,
        asset_ids: Some(vec!["a-1".into(), "a-2".into(), "a-3".into()]),
        site_id: None,
    };
    let accepted = client
        .refresh_topology("org", &request)
        .await
        .expect("settled by the repetition");
    assert_eq!(accepted.receipt.accepted[0].job_id, "j-1");
    assert_eq!(
        accepted.receipt.refused[0].reason,
        TopologyRefreshRefusedReason::AgentOutdated
    );
    assert_eq!(
        accepted.receipt.refused[1].reason,
        TopologyRefreshRefusedReason::Other("a_new_reason".into()),
        "a reason this client does not know is kept, not an error"
    );
    let seen = fake.requests();
    assert_eq!(seen.len(), 2, "one attempt, one repetition");
    assert_eq!(
        (seen[0].method.as_str(), seen[0].target.as_str()),
        ("POST", "/api/v1/organizations/org/topology/refresh")
    );
    let key = seen[0].header("idempotency-key").expect("a key");
    assert_eq!(seen[1].header("idempotency-key"), Some(key));
    assert_eq!(seen[0].body, seen[1].body);
    let body: serde_json::Value = serde_json::from_slice(&seen[1].body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"model_sha256": "ab".repeat(32), "asset_ids": ["a-1", "a-2", "a-3"]}),
        "optional members left out are not sent"
    );
}

// ---------------------------------------------------------------------------------------------
// REV2 (review of the Senior)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn after_an_ambiguous_attempt_no_answer_that_is_not_a_2xx_settles_the_outcome() {
    let revision = Revision::parse("2").unwrap();
    // The first attempt reaches the SERVER and the connection dies; the repetition meets a `409` (a keyed mutation),
    // a `412` (idempotent by nature, with `If-Match`: the revision moved because the first attempt WAS applied) or an
    // exhausted `429`/`503`: every one of them is `OutcomeUnknown`, never the plain refusal.
    for (name, status, code, retry_after) in [
        ("409", 409_u16, "conflict", None),
        ("422", 422, "unprocessable", None),
        ("429 out of repetitions", 429, "rate_limited", Some("0")),
        ("503 out of repetitions", 503, "unavailable", Some("0")),
    ] {
        let fake = Fake::start(move |n| match n {
            0 => Plan::DropAfterRequest,
            _ => {
                let answer = Answer::problem(status, code, "later");
                Plan::Answer(match retry_after {
                    Some(seconds) => answer.header("retry-after", seconds),
                    None => answer,
                })
            }
        })
        .await;
        let error = client(&fake.url(), Some(TOKEN))
            .create_site("org", &site_input())
            .await
            .expect_err(name);
        let seen = fake.requests();
        let Error::OutcomeUnknown {
            key: Some(key),
            cause,
            later,
        } = &error
        else {
            panic!("{name}: expected OutcomeUnknown, got {error:?}");
        };
        assert!(cause.request_may_have_been_sent, "{name}");
        assert_eq!(*later, Some(status), "{name}");
        assert!(
            seen.iter()
                .all(|request| request.header("idempotency-key") == Some(key.as_str())),
            "{name}: one key for every attempt"
        );
        assert!(error.to_string().contains(key.as_str()), "{name}");
    }
    // Idempotent by nature, with `If-Match`: the `412` after the ambiguous attempt carries no key (there is none) and
    // is still unknown.
    let fake = Fake::start(|n| match n {
        0 => Plan::DropAfterRequest,
        _ => Plan::Answer(Answer::problem(412, "precondition_failed", "stale")),
    })
    .await;
    let error = client(&fake.url(), Some(TOKEN))
        .cancel_change("org", "change-1", &revision)
        .await
        .expect_err("412 after the drop");
    assert!(
        matches!(
            &error,
            Error::OutcomeUnknown {
                key: None,
                later: Some(412),
                ..
            }
        ),
        "{error:?}"
    );
    // The controls: the same answers WITHOUT an ambiguous first attempt are the plain refusals, and a `2xx` after
    // the ambiguous attempt settles it.
    for (status, code) in [(409_u16, "conflict"), (412, "precondition_failed")] {
        let fake = Fake::start(move |_| Plan::Answer(Answer::problem(status, code, "now"))).await;
        let error = client(&fake.url(), Some(TOKEN))
            .create_site("org", &site_input())
            .await
            .expect_err("plain refusal");
        assert!(
            matches!(&error, Error::Problem(problem) if problem.status == status),
            "{error:?}"
        );
    }
    let fake = Fake::start(|n| match n {
        0 => Plan::DropAfterRequest,
        _ => Plan::Answer(created()),
    })
    .await;
    assert!(
        client(&fake.url(), Some(TOKEN))
            .create_site("org", &site_input())
            .await
            .is_ok()
    );
    // A read is never unknown: the same sequence on a read is a plain refusal.
    let fake = Fake::start(|n| match n {
        0 => Plan::DropAfterRequest,
        _ => Plan::Answer(Answer::problem(404, "not_found", "no")),
    })
    .await;
    let error = client(&fake.url(), Some(TOKEN))
        .get_site("org", "s-1")
        .await
        .expect_err("a read");
    assert!(matches!(error, Error::Transport(_)), "{error:?}");
}

#[tokio::test]
async fn a_mutation_answered_2xx_whose_answer_cannot_be_read_is_applied_with_its_key_and_status() {
    // Invalid JSON, wrong media type, a missing revision: the SERVER APPLIED it, so it is never a bare contract error.
    let cases: [(&str, Answer, Malformed); 3] = [
        (
            "invalid json",
            Answer::json(201, "{not json").header("etag", "\"1\""),
            Malformed::InvalidJson,
        ),
        (
            "wrong media type",
            Answer {
                status: 201,
                headers: vec![("content-type".into(), "text/html".into())],
                body: b"<html>".to_vec(),
            },
            Malformed::WrongContentType,
        ),
        (
            "no etag",
            Answer::json(201, SITE),
            Malformed::MissingRevision,
        ),
    ];
    for (name, answer, malformed) in cases {
        let fake = Fake::start(move |_| Plan::Answer(answer.clone())).await;
        let error = client(&fake.url(), Some(TOKEN))
            .create_site("org", &site_input())
            .await
            .expect_err(name);
        let seen = fake.requests();
        let Error::AppliedUnreadable {
            key: Some(key),
            status,
            cause,
        } = &error
        else {
            panic!("{name}: {error:?}");
        };
        assert_eq!(*status, 201, "{name}");
        assert_eq!(
            *cause,
            tarantula_api_client::Unreadable::Malformed(malformed),
            "{name}"
        );
        assert_eq!(seen.len(), 1, "{name}: an applied mutation is not repeated");
        assert_eq!(seen[0].header("idempotency-key"), Some(key.as_str()));
        assert!(error.to_string().contains(key.as_str()), "{name}");
    }
    // Too large: the same, with the limit.
    let limit = 1024;
    let body = "x".repeat(limit + 1);
    let bytes = format!(
        "HTTP/1.1 201 Created\r\ncontent-type: application/json\r\netag: \"1\"\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    let fake = Fake::start(move |_| Plan::Raw(bytes.clone())).await;
    let error = client_with(&fake.url(), Some(TOKEN), |config| {
        config.max_response_bytes(limit)
    })
    .create_site("org", &site_input())
    .await
    .expect_err("too large");
    assert!(
        matches!(
            &error,
            Error::AppliedUnreadable { key: Some(_), status: 201, cause: tarantula_api_client::Unreadable::TooLarge { limit: l } } if *l == limit
        ),
        "{error:?}"
    );
    // The controls: a READ with the same defects is the plain contract error (nothing was applied), and a readable
    // answer of the mutation is a value.
    let fake =
        Fake::start(|_| Plan::Answer(Answer::json(200, "{not json").header("etag", "\"1\""))).await;
    let error = client(&fake.url(), Some(TOKEN))
        .get_site("org", "s-1")
        .await
        .expect_err("a read");
    assert!(
        matches!(error, Error::MalformedResponse(Malformed::InvalidJson)),
        "{error:?}"
    );
    let fake = Fake::start(|_| Plan::Answer(created())).await;
    assert!(
        client(&fake.url(), Some(TOKEN))
            .create_site("org", &site_input())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_topology_link_is_changed_with_if_match_and_the_graph_etag_is_not_a_revision() {
    use tarantula_api_client::models::{
        GetTopologyGraphQuery, TopologyLinkConfidence, TopologyLinkPatch,
    };
    let graph = r#"{"nodes":[],"links":[],"clusters":[],"grouped":true,"node_count":0,"link_count":0,"truncated":false,"omitted_nodes":0,"omitted_links":0,"generated_at_unix_seconds":1,"latest_observation_at_unix_seconds":null,"stale_after_seconds":259200}"#;
    let fake = Fake::start(move |n| match n {
        0 => Plan::Answer(Answer::json(200, LINK).header("etag", "\"4\"")),
        _ => Plan::Answer(Answer::json(200, graph).header("etag", "\"7.0.ab12cd34ef56\"")),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let revision = Revision::parse("\"3\"").unwrap();
    let updated = client
        .update_topology_link(
            "org",
            "l-1",
            &revision,
            &TopologyLinkPatch {
                note: "patch panel 3".into(),
            },
        )
        .await
        .expect("updated");
    assert_eq!(updated.etag.as_header(), "\"4\"");
    assert_eq!(
        updated.value.confidence,
        TopologyLinkConfidence::Other("quantum".into()),
        "an unknown confidence is kept, not an error"
    );
    let sent = &fake.requests()[0];
    assert_eq!(
        (sent.method.as_str(), sent.target.as_str()),
        ("PATCH", "/api/v1/organizations/org/topology/links/l-1")
    );
    assert_eq!(sent.header("if-match"), Some("\"3\""));
    assert!(sent.header("idempotency-key").is_some());
    // The ETag of the graph is a cache validator ("7.0.<hash>"), not a revision: reading the graph must not fail on it.
    let query = GetTopologyGraphQuery {
        include_stale: Some(true),
        depth: Some(2),
        ..Default::default()
    };
    let read = client
        .get_topology_graph("org", &query)
        .await
        .expect("graph");
    assert!(read.grouped && !read.truncated);
    let target = &fake.requests()[1].target;
    assert!(
        target.starts_with("/api/v1/organizations/org/topology/graph?"),
        "{target}"
    );
    assert!(
        target.contains("include_stale=true") && target.contains("depth=2"),
        "{target}"
    );
}

#[tokio::test]
async fn an_unknown_value_of_an_open_enum_is_terminal_safe_when_shown_and_raw_when_kept() {
    use tarantula_api_client::models::StatusScheduleStatus;
    let hostile = "\u{1b}[2Jrevoked\u{202e}\u{200b}\u{2028}x";
    let status: StatusScheduleStatus =
        serde_json::from_str(&serde_json::to_string(hostile).unwrap()).unwrap();
    assert_eq!(status, StatusScheduleStatus::Other(hostile.to_owned()));
    // Shown: nothing that moves the cursor, hides text or breaks the line.
    assert_eq!(status.to_string(), "revokedx");
    // Kept exactly as the SERVER sent it (a serialization back is faithful).
    assert_eq!(status.as_str(), hostile);
    // The control: a known value and an ordinary unknown one are shown as they are.
    assert_eq!(StatusScheduleStatus::Active.to_string(), "active");
    assert_eq!(StatusScheduleStatus::from("paused").to_string(), "paused");
}

#[tokio::test]
async fn a_port_check_is_accepted_not_done_and_its_cancel_carries_the_revision() {
    use tarantula_api_client::models::{PortCheckMode, PortCheckReceiptState, PortCheckRequest};
    let receipt = r#"{"id":"pc-1","state":"queued","wait_reason":"waiting_agent","mode":"scope","scope_id":"d-1","scope_revision":3,"authorized_until_unix_seconds":99,"created_at_unix_seconds":1}"#;
    let check = r#"{"id":"pc-1","mode":"scope","scope_id":"d-1","scope_revision":3,"asset_id":null,"ip":"10.0.0.5","ports":[22],"state":"cancelled","wait_reason":null,"failure_code":null,"results":[{"port":22,"state":"banner","latency_ms":null}],"requested_by":"u-1","authorized_until_unix_seconds":99,"created_at_unix_seconds":1,"started_at_unix_seconds":null,"finished_at_unix_seconds":2,"revision":3}"#;
    let fake = Fake::start(move |n| match n {
        0 => Plan::Answer(
            Answer::json(202, receipt)
                .header("location", "/api/v1/organizations/org/port-checks/pc-1"),
        ),
        _ => Plan::Answer(Answer::json(200, check).header("etag", "\"3\"")),
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let request = PortCheckRequest {
        scope_id: Some("d-1".into()),
        ip: Some("10.0.0.5".into()),
        asset_id: None,
        ports: vec![22],
    };
    let accepted = client
        .create_port_check("org", &request)
        .await
        .expect("accepted");
    assert_eq!(accepted.receipt.state, PortCheckReceiptState::Queued);
    assert_eq!(accepted.receipt.mode, PortCheckMode::Scope);
    let cancelled = client
        .cancel_port_check("org", "pc-1", &Revision::parse("2").unwrap())
        .await
        .expect("cancelled");
    assert_eq!(cancelled.value.revision, 3);
    // A state this client does not know is kept, not an error.
    assert_eq!(cancelled.value.results[0].state.as_str(), "banner");
    let seen = fake.requests();
    assert!(seen[0].header("idempotency-key").is_some());
    assert_eq!(
        (seen[1].method.as_str(), seen[1].target.as_str()),
        ("POST", "/api/v1/organizations/org/port-checks/pc-1/cancel")
    );
    assert_eq!(seen[1].header("if-match"), Some("\"2\""));
    assert!(
        seen[1].header("idempotency-key").is_none(),
        "idempotent by nature"
    );
    let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"scope_id": "d-1", "ip": "10.0.0.5", "ports": [22]})
    );
}

#[tokio::test]
async fn the_raw_capture_is_the_body_the_server_sent_and_the_typed_value_still_validates_it() {
    // `description` is `null` (the model skips it when serializing) and `added_later` is unknown to the model.
    let site = r#"{"id":"s-1","organization_id":"org","name":"Matriz","description":null,"cidrs":[],"revision":3,"added_later":{"a":[1,2]}}"#;
    let page = format!(r#"{{"data":[{site}],"next_cursor":null,"future":true}}"#);
    let broken =
        r#"{"id":"s-1","organization_id":"org","description":null,"cidrs":[],"revision":3}"#;
    let (site_body, page_body) = (site.to_owned(), page.clone());
    let fake = Fake::start(move |n| match n {
        0 => Plan::Answer(Answer::json(200, &site_body).header("etag", "\"3\"")),
        1 => Plan::Answer(Answer::json(200, &page_body)),
        _ => Plan::Answer(Answer::json(200, broken).header("etag", "\"3\"")),
    })
    .await;
    let plain = client(&fake.url(), Some(TOKEN));
    let (client, raw) = plain.with_raw_capture();
    let exact = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();

    let one = client.get_site("org", "s-1").await.unwrap();
    assert_eq!(one.value.name, "Matriz");
    assert_eq!(raw.take(), Some(exact(site)), "versioned: the body as sent");
    assert_eq!(raw.take(), None, "taking it empties the slot");
    // Control: what the typed model would have shown differs (it omits the `null` and the unknown member).
    let reserialized = serde_json::to_value(&one.value).unwrap();
    assert_ne!(reserialized, exact(site));
    assert!(reserialized.get("added_later").is_none());

    client
        .list_sites("org", &ListSitesQuery::default())
        .await
        .unwrap();
    assert_eq!(
        raw.take(),
        Some(exact(&page)),
        "a plain list: the body as sent"
    );

    // An answer the model rejects stays an error and leaves nothing to show.
    let error = client.get_site("org", "s-1").await.expect_err("no name");
    assert!(
        matches!(error, Error::MalformedResponse(Malformed::InvalidJson)),
        "{error:?}"
    );
    assert_eq!(raw.take(), None);
}

#[tokio::test]
async fn a_client_that_did_not_ask_for_the_raw_body_captures_nothing() {
    let fake = Fake::start(|_| Plan::Answer(current())).await;
    let plain = client(&fake.url(), Some(TOKEN));
    let (copy, raw) = plain.with_raw_capture();
    plain.get_site("org", "s-1").await.unwrap();
    assert_eq!(raw.take(), None, "the capture belongs to the copy only");
    copy.get_site("org", "s-1").await.unwrap();
    assert!(raw.take().is_some());
}

/// FIM-B: the AGENT carries the volume state it reported (REQ-019); an older SERVER that omits the member, and a
/// level this client does not know, are both read without failing (DEC-064: tolerant reading).
#[test]
fn an_agent_reads_its_storage_state_and_tolerates_a_server_without_it() {
    use tarantula_api_client::models::{Agent, AgentStorageLevel};
    let base = |storage: &str| {
        format!(
            r#"{{"id":"0123456789abcdef0123456789abcdef","organization_id":"org","label":null,"binding_status":"active","identity_status":"active","bound_at_unix_seconds":1,"binding_revoked_at_unix_seconds":null,"presence":{{"state":"online","last_seen_at_unix_seconds":2}},"reported":{{"version":null,"platform":null,"reported_at_unix_seconds":null}}{storage},"revision":1}}"#
        )
    };
    let full: Agent = serde_json::from_str(&base(
        r#","storage":{"level":"full","free_mib":9,"collection_paused":true,"reported_at_unix_seconds":3}"#,
    ))
    .expect("an agent with a storage state");
    let storage = full.storage.expect("the state");
    assert_eq!(storage.level, AgentStorageLevel::Full);
    assert_eq!((storage.free_mib, storage.collection_paused), (9, true));
    let never: Agent = serde_json::from_str(&base(r#","storage":null"#)).expect("never reported");
    assert!(never.storage.is_none());
    let older: Agent = serde_json::from_str(&base("")).expect("a SERVER without the member");
    assert!(older.storage.is_none());
    let future: Agent = serde_json::from_str(&base(
        r#","storage":{"level":"critical","free_mib":0,"collection_paused":true,"reported_at_unix_seconds":3}"#,
    ))
    .expect("a level of the future");
    assert_eq!(
        future.storage.expect("the state").level,
        AgentStorageLevel::Other("critical".into())
    );
}
