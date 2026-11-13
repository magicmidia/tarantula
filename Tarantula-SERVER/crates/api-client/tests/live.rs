//! The client against the REAL SERVER: the router of the SERVER on a loopback socket, a disposable PostgreSQL
//! (`TARANTULA_TEST_REQUIRE_DB=1`), and the client over real HTTP. No SERVER mock. The harness is the SERVER's
//! own (`tests/common`, `tests/org_fixture`), included by path, so the fixtures cannot drift from it.
//!
//! What it adds to `wire.rs`: the typed models read what the SERVER really sends (every read below), the
//! idempotency, the revision and the cursor mean what the SERVER means by them, and the Problem Details are
//! the SERVER's own. The lost-answer test puts a proxy in front of the real SERVER that lets it run the request
//! and swallows the answer: the client repeats with the same key and the SERVER shows ONE effect.

#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/org_fixture/mod.rs"]
mod org_fixture;
mod support;

use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use org_fixture::{Env, Person};
use serde_json::json;
use support::Proxy;
use tarantula_api_client::{
    Client, Config, Error, IdempotencyKey, PageQuery, ProblemKind, Retry, Revision, Secret,
    collect_pages,
    models::{
        AssetInput, AssetPatch, AssetPatchClearFieldsItem, CreateOrganizationMembershipRequest,
        ImportOrganizationAssetsQuery, ImportOrganizationAssetsResponse, ListSitesQuery, LocalRole,
        SearchGlobalQuery, ServiceAccountInput, ServiceAccountInputRole, ServiceTokenIssue,
        SiteInput, SitePatch,
    },
};
use tarantula_server::service_accounts::{ServiceLimiter, ServiceLimits};

/// Every scene opens pools of its own; with all the tests at once the SERVER of the suite answers 503 to a
/// perfectly good request. Three at a time.
static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

struct Scene {
    _slot: tokio::sync::OwnedSemaphorePermit,
    env: Env,
    addr: SocketAddr,
    _server: tokio::task::JoinHandle<()>,
    org: String,
    admin: Person,
}

async fn serve(app: axum::Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (addr, task)
}

async fn scene_with(
    adjust: impl FnOnce(tarantula_server::http::AppState) -> tarantula_server::http::AppState,
) -> Option<Scene> {
    let slot = SLOTS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(3)))
        .clone()
        .acquire_owned()
        .await
        .expect("slot");
    let mut env = Env::new().await?;
    env.app = common::app_with_state(env.db.runtime.clone(), adjust);
    let org = env.org("api").await;
    let admin = env
        .person("api-admin", Some((&org, "organization_administrator")))
        .await;
    let (addr, server) = serve(env.app.clone()).await;
    Some(Scene {
        _slot: slot,
        env,
        addr,
        _server: server,
        org,
        admin,
    })
}

async fn scene() -> Option<Scene> {
    scene_with(|state| state).await
}

fn client_at(url: &str, token: &str) -> Client {
    Client::new(
        Config::new(url)
            .expect("url")
            .credential(Secret::new(token), None)
            .expect("credential"),
    )
    .expect("client")
}

impl Scene {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn client(&self, who: &Person) -> Client {
        client_at(&self.url(), &who.token)
    }

    fn admin(&self) -> Client {
        self.client(&self.admin)
    }
}

fn site(name: &str) -> SiteInput {
    SiteInput {
        name: name.to_owned(),
        description: None,
        cidrs: None,
    }
}

fn problem(error: &Error) -> &tarantula_api_client::Problem {
    match error {
        Error::Problem(problem) => problem,
        other => panic!("expected a Problem, got {other:?}"),
    }
}

#[tokio::test]
async fn a_lost_answer_is_repeated_with_the_same_key_and_the_server_shows_one_effect() {
    let Some(scene) = scene().await else { return };
    let proxy = Proxy::start(scene.addr, true).await;
    let through_proxy = client_at(&proxy.url(), &scene.admin.token);
    let created = through_proxy
        .create_site(&scene.org, &site("Lost answer"))
        .await
        .expect("the repetition settles it");
    assert_eq!(created.value.name, "Lost answer");

    // The proxy saw the first attempt (whose answer it swallowed) and the repetition, with the SAME key.
    let seen = proxy.requests();
    assert_eq!(seen.len(), 2);
    let key = seen[0].header("idempotency-key").expect("key");
    assert_eq!(seen[1].header("idempotency-key"), Some(key));

    // The SERVER ran it ONCE: one site, and the repetition got the stored result (the same id).
    let direct = scene.admin();
    let all = collect_pages(
        async |cursor| {
            direct
                .list_sites(
                    &scene.org,
                    &ListSitesQuery {
                        cursor,
                        ..Default::default()
                    },
                )
                .await
        },
        100,
    )
    .await
    .expect("list");
    let named: Vec<_> = all
        .items
        .iter()
        .filter(|s| s.name == "Lost answer")
        .collect();
    assert_eq!(named.len(), 1, "one effect for two requests");
    assert_eq!(named[0].id, created.value.id);

    // Control: without a swallowed answer the same call is one request, and a NEW operation is a new site.
    let clean = Proxy::start(scene.addr, false).await;
    client_at(&clean.url(), &scene.admin.token)
        .create_site(&scene.org, &site("Lost answer again"))
        .await
        .expect("second site");
    assert_eq!(clean.requests().len(), 1);
}

#[tokio::test]
async fn the_same_key_twice_is_one_effect_and_the_same_key_with_another_body_is_a_conflict() {
    let Some(scene) = scene().await else { return };
    let key = IdempotencyKey::new(format!("live-{}", common::random_hex())).unwrap();
    let client = scene.admin().with_idempotency_key(key);
    let first = client
        .create_site(&scene.org, &site("Once"))
        .await
        .expect("first");
    let replay = client
        .create_site(&scene.org, &site("Once"))
        .await
        .expect("replay");
    assert_eq!(
        first.value.id, replay.value.id,
        "the stored result is replayed"
    );
    let error = client
        .create_site(&scene.org, &site("Another body"))
        .await
        .expect_err("same key, other body");
    assert_eq!(problem(&error).kind, ProblemKind::Conflict, "{error:?}");
    let plain = scene.admin();
    let page = plain
        .list_sites(&scene.org, &Default::default())
        .await
        .unwrap();
    assert_eq!(
        page.data.len(),
        1,
        "two accepted calls and one refused: one site"
    );
}

#[tokio::test]
async fn a_stale_revision_is_a_conflict_and_changes_nothing() {
    let Some(scene) = scene().await else { return };
    let client = scene.admin();
    let created = client
        .create_site(&scene.org, &site("Revision"))
        .await
        .unwrap();
    let id = created.value.id.clone();
    let renamed = client
        .update_site(
            &scene.org,
            &id,
            &created.etag,
            &SitePatch {
                name: Some("Renamed".into()),
                ..Default::default()
            },
        )
        .await
        .expect("current revision");
    assert_ne!(renamed.etag, created.etag, "the revision moved");
    let error = client
        .update_site(
            &scene.org,
            &id,
            &created.etag,
            &SitePatch {
                name: Some("Lost update".into()),
                ..Default::default()
            },
        )
        .await
        .expect_err("stale revision");
    assert_eq!(
        problem(&error).kind,
        ProblemKind::RevisionConflict,
        "{error:?}"
    );
    let now = client.get_site(&scene.org, &id).await.unwrap();
    assert_eq!(
        now.value.name, "Renamed",
        "the stale update changed nothing"
    );
    assert_eq!(now.etag, renamed.etag);
    // A revision as a person would type it is accepted too (control for the parser, and the same SERVER answer).
    let typed = Revision::parse(renamed.etag.as_header().trim_matches('"')).unwrap();
    client
        .update_site(
            &scene.org,
            &id,
            &typed,
            &SitePatch {
                name: Some("Typed".into()),
                ..Default::default()
            },
        )
        .await
        .expect("typed revision");
}

#[tokio::test]
async fn a_cursor_crosses_three_pages_without_repeating_or_skipping() {
    let Some(scene) = scene().await else { return };
    let client = scene.admin();
    let mut created = Vec::new();
    for index in 0..5 {
        created.push(
            client
                .create_site(&scene.org, &site(&format!("Page {index}")))
                .await
                .unwrap()
                .value
                .id,
        );
    }
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        let page = client
            .list_sites(
                &scene.org,
                &ListSitesQuery {
                    cursor: cursor.clone(),
                    limit: Some(2),
                    q: None,
                },
            )
            .await
            .expect("page");
        pages.push(page.data.iter().map(|s| s.id.clone()).collect::<Vec<_>>());
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), [2, 2, 1]);
    let mut walked: Vec<_> = pages.concat();
    walked.sort();
    created.sort();
    assert_eq!(walked, created, "every site once");
    // The helper does the same walk, and the ceiling is reported.
    let all = collect_pages(
        async |c| {
            client
                .list_sites(
                    &scene.org,
                    &ListSitesQuery {
                        cursor: c,
                        limit: Some(2),
                        q: None,
                    },
                )
                .await
        },
        100,
    )
    .await
    .unwrap();
    assert_eq!((all.items.len(), all.truncated), (5, false));
    let cut = collect_pages(
        async |c| {
            client
                .list_sites(
                    &scene.org,
                    &ListSitesQuery {
                        cursor: c,
                        limit: Some(2),
                        q: None,
                    },
                )
                .await
        },
        3,
    )
    .await
    .unwrap();
    assert_eq!((cut.items.len(), cut.truncated), (3, true));
}

#[tokio::test]
async fn an_asset_goes_round_the_whole_cycle_and_its_export_is_streamed_and_can_be_dry_run_back() {
    let Some(scene) = scene().await else { return };
    let client = scene.admin();
    let org = scene.org.as_str();
    let input: AssetInput =
        serde_json::from_value(json!({"hostname": "sw-live-1", "management_ip": "192.0.2.10"}))
            .unwrap();
    // The OpenAPI declares an `ETag` only on the read of an asset: the other answers are the asset itself,
    // whose `revision` member is what `If-Match` quotes.
    let created = client
        .create_organization_asset(org, &input)
        .await
        .expect("create");
    let id = created.id.clone();
    let read = client.get_organization_asset(org, &id).await.expect("get");
    assert_eq!(read.value.hostname, "sw-live-1");
    assert_eq!(read.etag.as_header(), format!("\"{}\"", created.revision));
    // A field is cleared by `clear_fields` (a `null` is read as absent by the SERVER); the others are left alone.
    let patch = AssetPatch {
        display_name: Some("Core".into()),
        clear_fields: Some(vec![AssetPatchClearFieldsItem::ManagementIp]),
        ..Default::default()
    };
    let updated = client
        .update_organization_asset(org, &id, &read.etag, &patch)
        .await
        .expect("update");
    assert_eq!(updated.display_name, "Core");
    assert_eq!(updated.management_ip, None, "`clear_fields` cleared it");
    assert_eq!(
        updated.hostname, "sw-live-1",
        "what the patch did not name is untouched"
    );
    // Only a decommissioned asset is deleted; then delete and restore, each with the revision it needs.
    let retire: AssetPatch = serde_json::from_value(json!({"status": "decommissioned"})).unwrap();
    let retired = client
        .update_organization_asset(
            org,
            &id,
            &Revision::parse(&updated.revision.to_string()).unwrap(),
            &retire,
        )
        .await
        .expect("decommission");
    let after_update = Revision::parse(&retired.revision.to_string()).unwrap();
    let deleted = client
        .delete_organization_asset(org, &id, &after_update)
        .await
        .expect("delete");
    let after_delete = Revision::parse(&deleted.revision.to_string()).unwrap();
    let restored = client
        .restore_organization_asset(org, &id, &after_delete)
        .await
        .expect("restore");
    assert_eq!(restored.hostname, "sw-live-1");

    // The CSV export arrives as a stream; what it carries can be sent back as a dry run (a CSV request body).
    let mut download = client
        .export_organization_assets(org, &Default::default())
        .await
        .expect("export");
    let mut csv = Vec::new();
    while let Some(chunk) = download.next_chunk().await.expect("chunk") {
        csv.extend_from_slice(&chunk);
    }
    assert!(String::from_utf8_lossy(&csv).contains("sw-live-1"));
    let report = client
        .import_organization_assets(
            org,
            &ImportOrganizationAssetsQuery {
                mode: "dry-run".into(),
            },
            &csv,
        )
        .await
        .expect("dry run");
    assert!(
        matches!(
            report,
            ImportOrganizationAssetsResponse::AssetImportReport(_)
        ),
        "{report:?}"
    );
}

#[tokio::test]
async fn the_servers_refusals_arrive_as_typed_problems() {
    let Some(scene) = scene().await else { return };
    let admin = scene.admin();
    let reader = scene
        .env
        .person("api-reader", Some((&scene.org, "reader")))
        .await;
    let other_org = scene.env.org("other").await;
    let stranger = scene
        .env
        .person(
            "api-stranger",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let created = admin.create_site(&scene.org, &site("Mine")).await.unwrap();

    // 400 with the fields.
    let error = admin
        .create_site(&scene.org, &site(""))
        .await
        .expect_err("empty name");
    let bad = problem(&error);
    assert_eq!(
        (bad.status, bad.kind, bad.code.as_str()),
        (400, ProblemKind::BadRequest, "invalid_request")
    );
    assert!(bad.errors.contains_key("name"), "{bad:?}");
    // 401: a session the SERVER does not know.
    let error = client_at(&scene.url(), &"ab".repeat(32))
        .get_site(&scene.org, &created.value.id)
        .await
        .expect_err("unknown session");
    assert_eq!(problem(&error).kind, ProblemKind::Unauthorized);
    // 403: a reader cannot create (control: the same reader reads).
    let as_reader = scene.client(&reader);
    as_reader
        .get_site(&scene.org, &created.value.id)
        .await
        .expect("a reader reads");
    let error = as_reader
        .create_site(&scene.org, &site("Nope"))
        .await
        .expect_err("reader cannot write");
    assert_eq!(problem(&error).kind, ProblemKind::Forbidden, "{error:?}");
    // 404: unknown, and another organization's, look the same.
    let error = admin
        .get_site(&scene.org, "00000000-0000-4000-8000-000000000000")
        .await
        .expect_err("unknown");
    assert_eq!(problem(&error).kind, ProblemKind::NotFound);
    let error = scene
        .client(&stranger)
        .get_site(&scene.org, &created.value.id)
        .await
        .expect_err("other organization");
    assert_eq!(
        problem(&error).kind,
        ProblemKind::NotFound,
        "IDOR is a 404: {error:?}"
    );
    // 409: the same key with another body.
    let key = IdempotencyKey::new(format!("c-{}", common::random_hex())).unwrap();
    let keyed = admin.with_idempotency_key(key);
    keyed.create_site(&scene.org, &site("K")).await.unwrap();
    let error = keyed
        .create_site(&scene.org, &site("K2"))
        .await
        .expect_err("conflict");
    assert_eq!(problem(&error).kind, ProblemKind::Conflict);
    // 422: an account whose scope is beyond its role.
    let error = admin
        .create_service_account(
            &scene.org,
            &ServiceAccountInput {
                name: "too wide".into(),
                description: None,
                role: ServiceAccountInputRole::Reader,
                scopes: vec!["asset.create".into()],
            },
        )
        .await
        .expect_err("scope beyond the role");
    let wide = problem(&error);
    assert_eq!(
        (wide.status, wide.kind),
        (422, ProblemKind::Unprocessable),
        "{wide:?}"
    );
    // Control: a legitimate scope is accepted.
    admin
        .create_service_account(
            &scene.org,
            &ServiceAccountInput {
                name: "fits".into(),
                description: None,
                role: ServiceAccountInputRole::Reader,
                scopes: vec!["asset.read".into()],
            },
        )
        .await
        .expect("a scope within the role");
}

#[tokio::test]
async fn a_service_token_is_shown_once_works_as_a_credential_and_is_rate_limited_with_a_retry_after()
 {
    let limits = ServiceLimits {
        per_minute: 60,
        burst: 2,
        unknown_per_minute: 600_000,
        max_entries: 100,
    };
    let Some(scene) =
        scene_with(move |state| state.with_service_limiter(ServiceLimiter::new(limits))).await
    else {
        return;
    };
    let admin = scene.admin();
    let account = admin
        .create_service_account(
            &scene.org,
            &ServiceAccountInput {
                name: "ci".into(),
                description: None,
                role: ServiceAccountInputRole::Reader,
                scopes: vec!["asset.read".into(), "site.read".into()],
            },
        )
        .await
        .expect("account");
    // The owner's anti-replay mark of the fixture is rolled back so the code of this step is accepted.
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
        .bind(&scene.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let key = IdempotencyKey::new(format!("tok-{}", common::random_hex())).unwrap();
    let issuing = admin.with_idempotency_key(key);
    let body = ServiceTokenIssue {
        label: Some(Some("pipeline".into())),
        expires_in_seconds: Some(3600),
        totp_code: Secret::new(common::totp_code(&scene.admin.username, common::now())),
    };
    let issued = issuing
        .issue_service_account_token(&scene.org, &account.value.id, &body)
        .await
        .expect("issued");
    let token = issued.token.clone().expect("the value is shown once");
    assert!(token.expose().starts_with("tsa_") && token.expose().len() == 68);
    assert!(
        !format!("{issued:?}").contains(&token.expose()[4..]),
        "Debug of the answer never shows it"
    );
    // The replay of the same request (a lost answer, say) returns the metadata and NO value.
    let replay = issuing
        .issue_service_account_token(&scene.org, &account.value.id, &body)
        .await
        .expect("replay");
    assert!(
        replay.token.is_none(),
        "the SERVER does not keep the value to show it again"
    );
    assert_eq!(replay.id, issued.id);

    // The token works as a credential, and `whoami` says what it is.
    let impatient = Client::new(
        Config::new(&scene.url())
            .unwrap()
            .credential(token.clone(), None)
            .unwrap()
            .retry(Retry {
                backoff: [Duration::from_millis(5); 2],
                max_retry_after: Duration::ZERO,
            }),
    )
    .unwrap();
    let me = impatient
        .get_own_service_token()
        .await
        .expect("whoami with the token");
    assert_eq!(me.service_account_id, account.value.id);
    impatient
        .list_sites(&scene.org, &Default::default())
        .await
        .expect("a reader token reads");
    // Burst of 2 is spent: the third is 429 with the delay the SERVER asks, and the client does NOT wait for it
    // when the ceiling is lower (control below: with a ceiling it waits and succeeds).
    let error = impatient
        .get_own_service_token()
        .await
        .expect_err("rate limited");
    let limited = problem(&error);
    assert_eq!(limited.kind, ProblemKind::RateLimited, "{error:?}");
    assert!(
        limited.retry_after.is_some_and(|seconds| seconds >= 1),
        "{limited:?}"
    );
    let patient = Client::new(
        Config::new(&scene.url())
            .unwrap()
            .credential(token.clone(), None)
            .unwrap()
            .retry(Retry {
                backoff: [Duration::from_millis(5); 2],
                max_retry_after: Duration::from_secs(30),
            }),
    )
    .unwrap();
    patient
        .get_own_service_token()
        .await
        .expect("waits the Retry-After and then succeeds");

    // The token never appears in what the client prints for any of these errors.
    let text = format!("{error:?} | {error}");
    assert!(!text.contains(&token.expose()[4..]));
}

#[tokio::test]
async fn what_the_server_really_sends_is_read_by_the_typed_models() {
    let Some(scene) = scene().await else { return };
    let global = scene.env.global_person("api-global").await;
    let admin = scene.admin();
    let org = scene.org.as_str();
    // Something to read in the usual places.
    admin.create_site(org, &site("Read me")).await.unwrap();
    let page = PageQuery::default();
    let mut failed: Vec<String> = Vec::new();
    macro_rules! ok {
        ($call:expr) => {
            if let Err(error) = $call.await {
                failed.push(format!("{}: {error:?}", stringify!($call)));
            }
        };
    }
    ok!(admin.get_current_identity());
    ok!(admin.list_own_sessions(&page));
    ok!(admin.list_my_operator_grants(&page));
    ok!(admin.get_role_catalog());
    ok!(admin.get_changelog());
    ok!(admin.list_device_models(&Default::default()));
    ok!(admin.get_organization(org));
    ok!(admin.list_organization_memberships(org, &page));
    ok!(admin.get_organization_password_check(org));
    ok!(admin.summarize_organization_assets(org));
    ok!(admin.list_organization_assets(org, &Default::default()));
    ok!(admin.list_status_schedules(org, &page));
    ok!(admin.list_status_agents(org, &page));
    ok!(admin.list_agent_enrollment_grants(org, &Default::default()));
    ok!(admin.list_operator_grants(org, &Default::default()));
    ok!(admin.list_operator_grant_limits(org));
    ok!(admin.list_sites(org, &Default::default()));
    ok!(admin.list_credentials(org, &Default::default()));
    ok!(admin.list_agents(org, &page));
    ok!(admin.list_problem_reports(org, &page));
    ok!(admin.list_organization_audit_events(org, &Default::default()));
    ok!(admin.get_organization_transport_policy(org));
    ok!(admin.get_retention_policy(org));
    ok!(admin.get_retention_estimate(org));
    ok!(admin.get_credential_delivery_policy(org));
    ok!(admin.list_collections(org, &Default::default()));
    ok!(admin.list_git_destinations(org));
    ok!(admin.list_schedules(org, &Default::default()));
    ok!(admin.list_server_runs(org, &Default::default()));
    ok!(admin.list_change_windows(org, &Default::default()));
    ok!(admin.get_schedule_policy(org));
    ok!(admin.list_policies(org, &Default::default()));
    ok!(admin.get_compliance_summary(org, &Default::default()));
    ok!(admin.list_compliance_changes(org, &Default::default()));
    ok!(admin.list_alerts(org, &Default::default()));
    ok!(admin.get_alert_settings(org));
    ok!(admin.list_notification_channels(org));
    ok!(admin.list_notification_rules(org));
    ok!(admin.list_notification_deliveries(org, &Default::default()));
    ok!(admin.list_notifications(org, &Default::default()));
    ok!(admin.get_unread_notification_count(org));
    ok!(admin.list_changes(org, &Default::default()));
    ok!(admin.list_change_cycle_blocks(org, &Default::default()));
    ok!(admin.get_change_settings(org));
    ok!(admin.get_write_policy(org));
    ok!(admin.list_write_authorizations(org, &Default::default()));
    ok!(admin.list_service_accounts(org, &Default::default()));
    // The installation's own reads and a global administrator's.
    let global = scene.client(&global);
    ok!(global.get_instance_settings());
    ok!(global.get_password_check_settings());
    ok!(global.get_recovery_material_state());
    ok!(global.list_users(&page));
    ok!(global.list_organizations(&page));
    ok!(global.list_audit_events(&Default::default()));
    ok!(global.search_global(&SearchGlobalQuery {
        q: "api".into(),
        organization_id: None,
        r#type: None,
        cursor: None,
        limit: None
    }));
    ok!(global.list_notification_destinations());
    // A write that returns what it created.
    let newcomer = scene.env.person("api-newcomer", None).await;
    ok!(global.create_organization_membership(
        org,
        &CreateOrganizationMembershipRequest {
            username: newcomer.username.clone(),
            role: LocalRole::Reader
        }
    ));
    assert!(
        failed.is_empty(),
        "{} reads/writes failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
}
