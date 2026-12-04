//! A2 (DEC-019): the restore of a configuration version is a MANUAL change derived by the SERVER from the difference
//! between the current and the target version, limited to what the model of the asset writes (`set_vlan`). Against the
//! real database and the real API: the steps are the right ones and the rest is listed, never sent; every role needs the
//! grant of `change.apply` over the asset; a version of another asset or organization is `404`; the change that comes out
//! is of the type `restore`, so the ceiling of THAT type is the validity of its authorization.

mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::sync::Arc;

use axum::http::StatusCode;
use changes_support::{World, always};
use collection_support::serve_asset;
use evaluation_support::now;
use org_fixture::key;
use serde_json::{Value, json};
use tarantula_device_model::{Published, parse_source};
use tarantula_server::{
    credential_delivery::PackageSigner, dispatch::DispatchConfig, write_authorizations::WriteSigner,
};

/// The model with `set_vlan(id, name)`: the shape of the catalog (`cisco.ios`) for the action the restore derives.
async fn publish_vlan_model(w: &World) -> [u8; 32] {
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("rst-{}", common::random_hex()),
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [{"kind": "ssh"}],
        "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
            {"op": "send", "text": "show running-config"},
            {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}
        ]}},
        "actions": {"set_vlan": {
            "transport": "ssh",
            "params": {
                "id": {"type": "integer", "min": 2, "max": 4094},
                "name": {"type": "string", "pattern": "[a-z]{1,8}", "max_len": 8}
            },
            "commands": ["vlan {{id}}", "name {{name}}"]
        }},
        "capabilities": ["config.collect"]
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    let bytes = Published::from_model(model).expect("valid").canonical;
    let mut tx = w.lab.env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&bytes)
        .execute(&mut *tx)
        .await
        .expect("publish the model");
    tx.commit().await.expect("commit");
    evaluation_support::sha(&bytes)
}

fn signer() -> Arc<WriteSigner> {
    Arc::new(WriteSigner::new(
        PackageSigner::from_seed(&[7; 32]).expect("seed"),
    ))
}

/// A world whose model has `set_vlan(id, name)`, whose app reads artifacts and signs write authorizations.
async fn world() -> Option<World> {
    let mut w = World::with(DispatchConfig::default(), |state| state).await?;
    w.lab.model = publish_vlan_model(&w).await;
    let (runtime, backend) = (w.lab.env.db.runtime.clone(), w.lab.backend.clone());
    w.app = common::app_with_state(runtime, move |state| {
        state
            .with_change_writable(always)
            .with_artifact_backend(backend)
            .with_write_signer(signer())
    });
    Some(w)
}

/// An asset served by the AGENT with one collected version per text, oldest first (the last is the current one).
async fn asset_with(w: &World, texts: &[&str]) -> (String, Vec<String>) {
    let asset = w.lab.env.asset_with_ip(w.org()).await;
    serve_asset(&w.lab.env, w.org(), &w.lab.agent, &asset, &w.grantor.id).await;
    for (index, text) in texts.iter().enumerate() {
        let observed = now() - 600 + 60 * index as i64;
        w.lab.collect(&asset, text, &[], observed).await;
    }
    let ids = sqlx::query_scalar::<_, String>(
        "SELECT encode(id,'hex') FROM tarantula.config_versions WHERE asset_id=$1 ORDER BY observed_at",
    )
    .bind(&asset)
    .fetch_all(&mut *w.lab.env.owner().await)
    .await
    .expect("versions");
    assert_eq!(ids.len(), texts.len(), "one version per different text");
    (asset, ids)
}

async fn restore(
    w: &World,
    who: &org_fixture::Person,
    asset: &str,
    version: &str,
) -> (StatusCode, Value) {
    let (status, _, body) = w
        .http(
            who,
            "POST",
            &format!("/assets/{asset}/versions/{version}/restore"),
            &[],
            json!({}),
        )
        .await;
    (status, body)
}

/// Creates the change out of the preview of a restore (the existing flow: `POST changes`).
async fn request(w: &World, who: &org_fixture::Person, preview: &Value) -> String {
    let (status, _, created) = w
        .http(
            who,
            "POST",
            "/changes",
            &[("Idempotency-Key", &key())],
            json!({"preview_id": preview["preview"]["id"], "digest": preview["preview"]["digest"], "reason": "restore suite"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["id"].as_str().expect("id").to_owned()
}

const TARGET: &str = "hostname sw\nvlan 10\n name voz\nvlan 20\n name dados\nntp server 1.1.1.1\n";
const CURRENT: &str = "hostname sw\nvlan 10\n name velho\nvlan 30\n name extra\n";

#[tokio::test]
async fn a_restore_derives_the_steps_the_model_writes_and_lists_the_rest() {
    let Some(w) = world().await else { return };
    let (asset, versions) = asset_with(&w, &[TARGET, CURRENT]).await;
    let operator = &w.lab.operator;

    let (status, body) = restore(&w, operator, &asset, &versions[0]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["blocked"], json!([]));
    let steps: Vec<(&str, &str, &Value)> = body["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .map(|s| {
            (
                s["params"]["id"].as_str().unwrap(),
                s["params"]["name"].as_str().unwrap(),
                &s["commands"],
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("10", "voz", &json!(["vlan 10", "name voz"])),
            ("20", "dados", &json!(["vlan 20", "name dados"]))
        ],
        "the commands are the ones the model renders"
    );
    assert_eq!(
        body["restore"]["predicted"],
        json!([{"vlan": "10", "from": "velho", "to": "voz"}, {"vlan": "20", "from": null, "to": "dados"}])
    );
    // What no action writes is listed and has no step: the removal of VLAN 30 and the NTP line.
    assert_eq!(
        body["restore"]["not_restorable"],
        json!([
            {"kind": "vlan_removal", "vlan": "30"},
            {"kind": "other_lines", "added": 1, "removed": 0, "changed": 0}
        ])
    );

    assert_eq!(body["restore"]["not_restorable_total"], 2);

    // The preview goes on through the flow of changes and is born of the type `restore`, requested by the person.
    let change = request(&w, operator, &body).await;
    let row: (String, String, String) =
        sqlx::query_as("SELECT origin,action_type,state FROM tarantula.changes WHERE id=$1")
            .bind(&change)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .expect("change");
    assert_eq!(row, ("manual".into(), "restore".into(), "requested".into()));
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='config.restore_requested'",
            &[w.org()],
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_restore_with_nothing_to_write_is_blocked_and_saves_no_preview() {
    let Some(w) = world().await else { return };
    // The difference is only a line no action writes; and the current version restored onto itself.
    let (asset, versions) = asset_with(
        &w,
        &[
            "vlan 10\n name voz\nntp server 1.1.1.1\n",
            "vlan 10\n name voz\n",
        ],
    )
    .await;
    let operator = &w.lab.operator;
    let (status, body) = restore(&w, operator, &asset, &versions[0]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["blocked"], json!(["nothing_restorable"]));
    assert!(body["preview"].is_null() && body["steps"] == json!([]));
    let (_, body) = restore(&w, operator, &asset, &versions[1]).await;
    assert_eq!(body["blocked"], json!(["already_current"]));
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.change_previews WHERE organization_id=$1",
            &[w.org()]
        )
        .await,
        0,
        "a blocked restore saves nothing"
    );
}

#[tokio::test]
async fn every_role_needs_the_grant_and_a_version_of_another_asset_or_organization_is_404() {
    let Some(w) = world().await else { return };
    let (asset, versions) = asset_with(&w, &[TARGET, CURRENT]).await;
    let (other, other_versions) = asset_with(&w, &[TARGET]).await;

    // Control: the operator, with the grant, gets a confirmable preview.
    let (status, body) = restore(&w, &w.lab.operator, &asset, &versions[0]).await;
    assert_eq!(
        (status, body["preview"]["digest"].is_string()),
        (StatusCode::OK, true),
        "{body}"
    );
    // No grant, no restore: the reader and the administrator alike (DEC-126 #4); another organization does not see the asset.
    for who in [&w.lab.reader, &w.lab.admin] {
        let (status, _) = restore(&w, who, &asset, &versions[0]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", who.username);
    }
    let (status, _) = restore(&w, &w.lab.other_admin, &asset, &versions[0]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A version of ANOTHER asset of the same organization is not the target of this one.
    let (status, _) = restore(&w, &w.lab.operator, &asset, &other_versions[0]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The grant of the operator is the one that covers the asset: the other asset is theirs as well (control).
    let (status, _) = restore(&w, &w.lab.operator, &other, &other_versions[0]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the only version is the current one: blocked, not refused"
    );
    let (status, _, _) = w
        .http(
            &w.lab.operator,
            "POST",
            &format!("/assets/{asset}/versions/{}/restore", "0".repeat(32)),
            &[],
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A restore takes the ceiling of ITS type (DEC-035): offline, the validity of the authorization is the `restore` one
/// (900 s here), and a manual change in the same organization keeps the `manual` one (1800 s).
#[tokio::test]
async fn the_authorization_of_a_restore_is_valid_for_the_ceiling_of_its_type() {
    let Some(w) = world().await else { return };
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled,manual_ceiling_seconds,restore_ceiling_seconds) VALUES ($1,true,1800,900)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .expect("policy");
    tx.commit().await.expect("commit");
    let (restored, versions) = asset_with(&w, &[TARGET, CURRENT]).await;
    let (manual, _) = asset_with(&w, &[CURRENT]).await;
    let operator = &w.lab.operator;

    let preview = restore(&w, operator, &restored, &versions[0]).await.1;
    let restore_change = request(&w, operator, &preview).await;
    let (manual_change, manual_digest) = w
        .request(
            operator,
            &manual,
            json!([{"action": "set_vlan", "params": {"id": "10", "name": "voz"}}]),
        )
        .await;

    let preview_digest = preview["preview"]["digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    for (change, digest) in [
        (&restore_change, preview_digest),
        (&manual_change, manual_digest),
    ] {
        let revision = w.row_version(change).await;
        let (status, _, body) = w
            .http(
                operator,
                "POST",
                &format!("/changes/{change}/confirm"),
                &[
                    ("Idempotency-Key", &key()),
                    ("If-Match", &format!("\"{revision}\"")),
                ],
                json!({"digest": digest, "reason": "suite confirm", "allow_offline": true}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(
        window(&w, &restore_change).await,
        900,
        "the ceiling of `restore`"
    );
    assert_eq!(
        window(&w, &manual_change).await,
        1800,
        "control: `manual` keeps its own"
    );
}

/// The validity the AGENT would see: `valid_until - issued_at` of the signed body.
async fn window(w: &World, change: &str) -> i64 {
    let bytes: Vec<u8> =
        sqlx::query_scalar("SELECT write_authorization FROM tarantula.changes WHERE id=$1")
            .bind(change)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .expect("envelope");
    let (_, body) =
        tarantula_contracts::write_authorization_codec::open(&bytes).expect("an envelope");
    body.valid_until - body.issued_at
}

/// A difference longer than the list is cut with its total beside it (L3), and a blocked restore saves no preview.
#[tokio::test]
async fn a_long_difference_is_cut_in_the_list_and_counted_in_the_total() {
    let Some(w) = world().await else { return };
    let many: String = (2..=102)
        .map(|id| {
            format!(
                "vlan {id}
 name v{id}
"
            )
        })
        .collect();
    let (asset, versions) = asset_with(
        &w,
        &[
            "hostname sw
",
            &many,
        ],
    )
    .await;
    let (status, body) = restore(&w, &w.lab.operator, &asset, &versions[0]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["blocked"], json!(["nothing_restorable"]));
    assert_eq!(
        body["restore"]["not_restorable"].as_array().map(Vec::len),
        Some(100)
    );
    assert_eq!(body["restore"]["not_restorable_total"], 102);
}
