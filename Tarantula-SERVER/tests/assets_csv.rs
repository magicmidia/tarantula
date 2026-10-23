//! CSV import and export of assets (01R-T8): formula injection, limits, BOM and line endings,
//! quoting, dry-run without effect, all-or-nothing commit, idempotent receipt, no escalation
//! through an import (an operator cannot reclassify), deleted assets never reactivated, and the
//! isolation between organizations.

mod common;
mod org_fixture;

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
};
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};
use tarantula_server::http::{AppState, router};
use tower::ServiceExt;

const HEADER: &str = "hostname,display_name,management_ip,vendor,platform,model,serial_number,os_version,site,rack,tenant,asset_role,environment,criticality,status,tags";
const COLUMNS: [&str; 16] = [
    "hostname",
    "display_name",
    "management_ip",
    "vendor",
    "platform",
    "model",
    "serial_number",
    "os_version",
    "site",
    "rack",
    "tenant",
    "asset_role",
    "environment",
    "criticality",
    "status",
    "tags",
];

/// One CSV row with every column present: the named cells, the rest empty. The values are written
/// verbatim, so a test that needs quoting passes the quotes itself.
fn line(cells: &[(&str, &str)]) -> String {
    COLUMNS
        .iter()
        .map(|column| {
            cells
                .iter()
                .find(|(name, _)| name == column)
                .map_or("", |(_, value)| *value)
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn host(hostname: &str) -> String {
    line(&[("hostname", hostname)])
}

fn file(rows: &[String]) -> String {
    let mut text = format!("{HEADER}\n");
    for row in rows {
        text.push_str(row);
        text.push('\n');
    }
    text
}

struct Scene {
    env: Env,
    org: String,
    other: String,
    admin: Person,
    operator: Person,
    reader: Person,
    other_admin: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("csv").await;
    let other = env.org("csv-other").await;
    let admin = env
        .person("csv-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("csv-operator", Some((&org, "operator"))).await;
    let reader = env.person("csv-reader", Some((&org, "reader"))).await;
    let other_admin = env
        .person(
            "csv-other-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    Some(Scene {
        env,
        org,
        other,
        admin,
        operator,
        reader,
        other_admin,
    })
}

type Raw = (StatusCode, HeaderMap, Vec<u8>);

async fn send(
    env: &Env,
    method: &str,
    uri: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Raw {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = env
        .app
        .clone()
        .oneshot(builder.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 64 << 20)
        .await
        .expect("body");
    (status, headers, bytes.to_vec())
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

impl Scene {
    fn export_uri(&self, query: &str) -> String {
        format!("/api/v1/organizations/{}/assets/export{query}", self.org)
    }

    fn import_uri(&self, mode: &str) -> String {
        format!(
            "/api/v1/organizations/{}/assets/import?mode={mode}",
            self.org
        )
    }

    async fn export(&self, token: &str, query: &str) -> (StatusCode, HeaderMap, String) {
        let (status, headers, body) = send(
            &self.env,
            "GET",
            &self.export_uri(query),
            Some(token),
            &[],
            Vec::new(),
        )
        .await;
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    /// A dry run (no key needed beyond the format) or a commit with its own fresh key.
    async fn import(&self, token: &str, mode: &str, csv: &str) -> (StatusCode, Value) {
        self.import_keyed(token, mode, &key(), csv.as_bytes().to_vec())
            .await
    }

    async fn import_keyed(
        &self,
        token: &str,
        mode: &str,
        idempotency: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Value) {
        let (status, _, body) = send(
            &self.env,
            "POST",
            &self.import_uri(mode),
            Some(token),
            &[
                ("Content-Type", "text/csv; charset=utf-8"),
                ("Idempotency-Key", idempotency),
            ],
            body,
        )
        .await;
        (status, json_of(&body))
    }

    async fn scalar(&self, sql: &str, binds: &[&str]) -> i64 {
        let mut tx = self.env.owner().await;
        let mut query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.to_owned()));
        for bind in binds {
            query = query.bind(*bind);
        }
        let count = query.fetch_one(&mut *tx).await.expect("count");
        tx.commit().await.expect("commit read");
        count
    }

    async fn asset_count(&self) -> i64 {
        self.scalar(
            "SELECT count(*) FROM tarantula.assets WHERE organization_id=$1",
            &[&self.org],
        )
        .await
    }

    /// Rows of the organization that every state-changing path would touch.
    async fn effects(&self) -> (i64, i64, i64, i64) {
        (
            self.asset_count().await,
            self.scalar(
                "SELECT COALESCE(sum(revision),0)::bigint FROM tarantula.assets WHERE organization_id=$1",
                &[&self.org],
            )
            .await,
            self.scalar(
                "SELECT count(*) FROM tarantula.organization_idempotency WHERE scope_key=$1",
                &[&self.org],
            )
            .await,
            self.env.audit(&self.org).await.len() as i64,
        )
    }

    /// id, revision, display_name, status, site_id, tags, deleted of the LIVE asset with this
    /// hostname.
    async fn live(
        &self,
        hostname: &str,
    ) -> Option<(String, i64, String, String, Option<String>, Value)> {
        let mut tx = self.env.owner().await;
        let row = sqlx::query_as(
            "SELECT id,revision,display_name,status,site_id,tags FROM tarantula.assets WHERE organization_id=$1 AND hostname=$2 AND deleted_at IS NULL",
        )
        .bind(&self.org)
        .bind(hostname)
        .fetch_optional(&mut *tx)
        .await
        .expect("asset lookup");
        tx.commit().await.expect("commit read");
        row
    }

    async fn named_site(&self, name: &str) -> String {
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,$2) RETURNING id",
        )
        .bind(&self.org)
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .expect("site fixture");
        tx.commit().await.expect("commit site");
        id
    }

    async fn set_column(&self, hostname: &str, column: &str, value: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE tarantula.assets SET {column}=$3 WHERE organization_id=$1 AND hostname=$2"
        )))
        .bind(&self.org)
        .bind(hostname)
        .bind(value)
        .execute(&mut *tx)
        .await
        .expect("column fixture");
        tx.commit().await.expect("commit column");
    }
}

fn actions(report: &Value) -> Vec<(i64, String, String)> {
    report["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| {
            (
                row["line"].as_i64().unwrap(),
                row["hostname"].as_str().unwrap().to_owned(),
                row["action"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------- export

#[tokio::test]
async fn the_export_neutralizes_every_formula_prefix() {
    let Some(s) = scene().await else { return };
    // The API refuses control characters, so the tab and carriage-return cells are planted
    // directly: the export must be safe whatever the table holds.
    for (index, prefix) in ["=", "+", "-", "@", "\t", "\r"].iter().enumerate() {
        let hostname = format!("f{index}.example.net");
        s.env
            .asset_with(&s.org, "active", &[], None, Some(&hostname))
            .await;
        s.set_column(&hostname, "display_name", &format!("{prefix}CMD(1)"))
            .await;
    }
    let (status, headers, body) = s.export(&s.admin.token, "").await;
    assert_eq!(status, StatusCode::OK);
    for (index, prefix) in ["=", "+", "-", "@", "\t", "\r"].iter().enumerate() {
        let cell = if *prefix == "\r" {
            "\"'\rCMD(1)\"".to_owned()
        } else {
            format!("'{prefix}CMD(1)")
        };
        assert!(
            body.contains(&format!("f{index}.example.net,{cell},")),
            "prefix {prefix:?} not neutralized in:\n{body}"
        );
    }
    assert!(!body.contains(",=CMD") && !body.contains(",@CMD") && !body.contains(",+CMD"));
    assert_eq!(headers["content-type"], "text/csv; charset=utf-8");

    // Every column is neutralized, not only the display name: a vendor and a tag too.
    let hostname = "cols.example.net";
    s.env
        .asset_with(&s.org, "active", &[], None, Some(hostname))
        .await;
    s.set_column(hostname, "vendor", "=VENDOR()").await;
    s.set_column(hostname, "rack", "@RACK").await;
    let mut tx = s.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.assets SET tags='[\"+tag\"]' WHERE organization_id=$1 AND hostname=$2",
    )
    .bind(&s.org)
    .bind(hostname)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (_, _, body) = s.export(&s.admin.token, "?q=cols").await;
    assert!(body.contains(",'=VENDOR(),"), "{body}");
    assert!(body.contains(",'@RACK,"), "{body}");
    assert!(body.contains(",active,'+tag\r\n"), "{body}");
}

#[tokio::test]
async fn the_export_has_a_fixed_header_a_safe_filename_and_crlf_lines() {
    let Some(s) = scene().await else { return };
    s.env
        .asset_with(
            &s.org,
            "active",
            &["lab"],
            Some("Acme"),
            Some("a.example.net"),
        )
        .await;
    let (status, headers, body) = s.export(&s.reader.token, "").await;
    assert_eq!(status, StatusCode::OK, "a reader may export");
    assert!(
        body.starts_with(&format!("\u{feff}{HEADER}\r\n")),
        "BOM and header: {body}"
    );
    assert!(body.contains("a.example.net,a.example.net,,Acme,,,,,,,,,,,active,lab\r\n"));
    assert!(
        !body.replace("\r\n", "").contains('\n'),
        "only CRLF line ends"
    );
    assert_eq!(
        headers["content-disposition"],
        "attachment; filename=\"assets.csv\""
    );
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn the_export_follows_the_listing_filters_and_never_leaks() {
    let Some(s) = scene().await else { return };
    let site = s.named_site("Matriz").await;
    s.env
        .asset_with(
            &s.org,
            "active",
            &["edge"],
            Some("Acme"),
            Some("keep.example.net"),
        )
        .await;
    s.env
        .asset_with(
            &s.org,
            "planned",
            &["core"],
            Some("Other"),
            Some("skip.example.net"),
        )
        .await;
    s.env
        .asset_with(
            &s.other,
            "active",
            &["edge"],
            Some("Acme"),
            Some("foreign.example.net"),
        )
        .await;
    let deleted = s.env.deleted_asset(&s.org, &s.admin.id, 1).await;
    let mut tx = s.env.owner().await;
    let deleted_host: String =
        sqlx::query_scalar("SELECT hostname FROM tarantula.assets WHERE id=$1")
            .bind(&deleted)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    s.set_column("keep.example.net", "site_id", &site).await;

    let (_, _, all) = s.export(&s.admin.token, "").await;
    assert!(all.contains("keep.example.net") && all.contains("skip.example.net"));
    assert!(!all.contains("foreign.example.net"), "another organization");
    assert!(!all.contains(&deleted_host), "deleted");
    assert_eq!(
        all.matches("\r\n").count(),
        3,
        "header + two live assets: {all}"
    );

    for (query, wanted, unwanted) in [
        ("?status=active", "keep", "skip"),
        ("?tag=core", "skip", "keep"),
        ("?vendor=acme", "keep", "skip"),
        ("?q=SKIP", "skip", "keep"),
    ] {
        let (status, _, body) = s.export(&s.admin.token, query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        assert!(
            body.contains(&format!("{wanted}.example.net")),
            "{query}: {body}"
        );
        assert!(
            !body.contains(&format!("{unwanted}.example.net")),
            "{query}: {body}"
        );
    }
    let (_, _, by_site) = s.export(&s.admin.token, &format!("?site_id={site}")).await;
    assert!(by_site.contains("keep.example.net") && !by_site.contains("skip.example.net"));
    // The site is exported by its name.
    assert!(by_site.contains(",Matriz,"), "{by_site}");
    // Filters are validated like the listing's, and nothing else is accepted.
    for query in [
        "?status=bogus",
        "?deleted=only",
        "?sort=hostname",
        "?tag=a%00b",
    ] {
        let (status, _, _) = s.export(&s.admin.token, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
}

#[tokio::test]
async fn the_export_pages_internally_without_losing_or_repeating_an_asset() {
    let Some(s) = scene().await else { return };
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name) SELECT $1,'bulk'||lpad(i::text,5,'0')||'.example.net','bulk'||i FROM generate_series(1,1203) AS i")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .expect("bulk fixture");
    tx.commit().await.expect("commit bulk");
    let (status, _, body) = s.export(&s.reader.token, "").await;
    assert_eq!(status, StatusCode::OK);
    let hosts: Vec<&str> = body
        .lines()
        .skip(1)
        .map(|row| row.split(',').next().unwrap())
        .collect();
    assert_eq!(hosts.len(), 1203);
    let expected: Vec<String> = (1..=1203)
        .map(|i| format!("bulk{i:05}.example.net"))
        .collect();
    assert_eq!(
        hosts,
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn the_export_is_read_access_scoped_and_authenticated_first() {
    let Some(s) = scene().await else { return };
    s.env.asset(&s.other, "active", &[]).await;
    // 401 before any validation.
    let (status, ..) = send(
        &s.env,
        "GET",
        &s.export_uri("?status=bogus"),
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A member of another organization sees nothing of this one (404, like the listing).
    let (status, ..) = s.export(&s.other_admin.token, "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Suspended organization: members are refused.
    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(s.export(&s.admin.token, "").await.0, StatusCode::FORBIDDEN);
    s.env.set_org_status(&s.org, "active").await;
    // A global administrator without a vinculo may export, and it is audited without content.
    let global = s.env.global_person("csv-global").await;
    let (status, ..) = s.export(&global.token, "").await;
    assert_eq!(status, StatusCode::OK);
    let audit = s.env.audit(&s.org).await;
    let exported: Vec<_> = audit
        .iter()
        .filter(|(action, _)| action == "asset.exported")
        .collect();
    assert_eq!(exported.len(), 1, "{audit:?}");
    // A member's export is not audited (DEC-105).
    s.export(&s.admin.token, "").await;
    assert_eq!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .filter(|(a, _)| a == "asset.exported")
            .count(),
        1
    );
}

// ---------------------------------------------------------------- round trip

#[tokio::test]
async fn an_exported_file_imports_back_as_no_change() {
    let Some(s) = scene().await else { return };
    let site = s.named_site("Matriz, \"Centro\"").await;
    // The awkward values: comma, quote, formula-looking text, an apostrophe before a formula
    // character, tags with the separator and the escape character.
    for (hostname, display, vendor, tags) in [
        (
            "a.example.net",
            "Roteador, \"core\"",
            "-Acme",
            json!(["lab;1", "back\\slash"]),
        ),
        ("b.example.net", "'=quoted", "'-x", json!(["=tag", "@t"])),
        ("c.example.net", "plain", "", json!([])),
    ] {
        s.env
            .asset_with(&s.org, "active", &[], None, Some(hostname))
            .await;
        s.set_column(hostname, "display_name", display).await;
        if !vendor.is_empty() {
            s.set_column(hostname, "vendor", vendor).await;
        }
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.assets SET tags=$3,site_id=$4 WHERE organization_id=$1 AND hostname=$2")
            .bind(&s.org)
            .bind(hostname)
            .bind(tags)
            .bind(&site)
            .execute(&mut *tx)
            .await
            .expect("tags fixture");
        tx.commit().await.expect("commit tags");
    }
    let (_, _, exported) = s.export(&s.admin.token, "").await;
    let before = s.effects().await;
    let (status, report) = s.import(&s.admin.token, "dry-run", &exported).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        (
            report["create"].as_i64(),
            report["update"].as_i64(),
            report["reject"].as_i64(),
            report["unchanged"].as_i64()
        ),
        (Some(0), Some(0), Some(0), Some(3)),
        "{report}"
    );
    assert_eq!(s.effects().await, before);
}

// ---------------------------------------------------------------- dry run

#[tokio::test]
async fn a_dry_run_reports_every_row_and_changes_nothing() {
    let Some(s) = scene().await else { return };
    s.env
        .asset_with(&s.org, "active", &["lab"], None, Some("old.example.net"))
        .await;
    s.env
        .asset_with(&s.org, "active", &["lab"], None, Some("same.example.net"))
        .await;
    let csv = file(&[
        line(&[("hostname", "new.example.net"), ("status", "active")]),
        line(&[
            ("hostname", "old.example.net"),
            ("status", "maintenance"),
            ("tags", "lab"),
        ]),
        line(&[
            ("hostname", "same.example.net"),
            ("status", "active"),
            ("tags", "lab"),
        ]),
        line(&[("hostname", "not a host"), ("status", "bogus")]),
    ]);
    let before = s.effects().await;
    let (status, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        actions(&report),
        [
            (2, "new.example.net".into(), "create".into()),
            (3, "old.example.net".into(), "update".into()),
            (4, "same.example.net".into(), "unchanged".into()),
            (5, "not a host".into(), "reject".into()),
        ]
    );
    let rejected = &report["rows"][3]["errors"];
    assert_eq!(rejected["hostname"], "invalid_format");
    assert_eq!(rejected["status"], "invalid_value");
    assert_eq!(report["mode"], "dry-run");
    assert_eq!(
        (
            report["total"].as_i64(),
            report["create"].as_i64(),
            report["update"].as_i64(),
            report["reject"].as_i64()
        ),
        (Some(4), Some(1), Some(1), Some(1))
    );
    assert_eq!(
        s.effects().await,
        before,
        "no asset, revision, receipt or audit changed"
    );
    assert!(s.live("new.example.net").await.is_none());
}

#[tokio::test]
async fn bom_and_line_endings_do_not_change_the_plan() {
    let Some(s) = scene().await else { return };
    let rows = [
        line(&[("hostname", "one.example.net"), ("vendor", "\"Acme, Inc\"")]),
        line(&[
            ("hostname", "two.example.net"),
            ("display_name", "\"say \"\"hi\"\"\""),
        ]),
    ];
    let plain = file(&rows);
    let crlf_bom = format!("\u{feff}{}", plain.replace('\n', "\r\n"));
    let no_final_newline = plain.trim_end().to_owned();
    for text in [&plain, &crlf_bom, &no_final_newline] {
        let (status, report) = s.import(&s.admin.token, "dry-run", text).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(
            actions(&report),
            [
                (2, "one.example.net".into(), "create".into()),
                (3, "two.example.net".into(), "create".into()),
            ]
        );
    }
    // And a commit stores the quoted values as the people typed them.
    let (status, receipt) = s.import(&s.admin.token, "commit", &crlf_bom).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let mut tx = s.env.owner().await;
    let vendor: String = sqlx::query_scalar("SELECT vendor FROM tarantula.assets WHERE organization_id=$1 AND hostname='one.example.net'")
        .bind(&s.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let display: String = sqlx::query_scalar("SELECT display_name FROM tarantula.assets WHERE organization_id=$1 AND hostname='two.example.net'")
        .bind(&s.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        (vendor.as_str(), display.as_str()),
        ("Acme, Inc", "say \"hi\"")
    );
}

#[tokio::test]
async fn columns_may_come_in_any_order() {
    let Some(s) = scene().await else { return };
    let mut columns = COLUMNS;
    columns.reverse();
    let row: Vec<&str> = columns
        .iter()
        .map(|column| match *column {
            "hostname" => "swap.example.net",
            "vendor" => "Acme",
            "status" => "active",
            "tags" => "x",
            _ => "",
        })
        .collect();
    let csv = format!("{}\n{}\n", columns.join(","), row.join(","));
    let (status, receipt) = s.import(&s.admin.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let live = s.live("swap.example.net").await.unwrap();
    assert_eq!((live.3.as_str(), &live.5), ("active", &json!(["x"])));
    let mut tx = s.env.owner().await;
    let vendor: String = sqlx::query_scalar(
        "SELECT vendor FROM tarantula.assets WHERE organization_id=$1 AND hostname='swap.example.net'",
    )
    .bind(&s.org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(vendor, "Acme");
}

#[tokio::test]
async fn the_line_numbers_follow_the_physical_lines() {
    let Some(s) = scene().await else { return };
    // The first row's quoted cell spans two physical lines, so the next row starts at line 4.
    let csv = format!(
        "{HEADER}\n{}\n{}\n",
        line(&[("hostname", "multi.example.net"), ("rack", "\"a\nb\"")]),
        host("next.example.net")
    );
    let (status, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let lines = actions(&report);
    assert_eq!(lines[0], (2, "multi.example.net".into(), "reject".into()));
    assert_eq!(
        report["rows"][0]["errors"]["rack"], "invalid_format",
        "a newline is a control character"
    );
    assert_eq!(lines[1], (4, "next.example.net".into(), "create".into()));
}

#[tokio::test]
async fn a_hostname_repeated_in_the_file_rejects_every_line_that_has_it() {
    let Some(s) = scene().await else { return };
    let csv = file(&[
        host("dup.example.net"),
        host("unique.example.net"),
        host("DUP.example.net."),
    ]);
    let (status, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        actions(&report),
        [
            (2, "dup.example.net".into(), "reject".into()),
            (3, "unique.example.net".into(), "create".into()),
            (4, "dup.example.net".into(), "reject".into()),
        ]
    );
    assert_eq!(report["rows"][0]["errors"]["hostname"], "duplicate_in_file");
    assert_eq!(report["rows"][2]["errors"]["hostname"], "duplicate_in_file");
}

// ---------------------------------------------------------------- commit

#[tokio::test]
async fn a_commit_with_one_bad_row_writes_nothing() {
    let Some(s) = scene().await else { return };
    s.env
        .asset_with(&s.org, "active", &[], None, Some("exists.example.net"))
        .await;
    let mut rows: Vec<String> = (0..20)
        .map(|i| host(&format!("ok{i}.example.net")))
        .collect();
    rows.push(line(&[
        ("hostname", "exists.example.net"),
        ("status", "maintenance"),
    ]));
    rows.push(line(&[
        ("hostname", "last.example.net"),
        ("management_ip", "999.1.1.1"),
    ]));
    let before = s.effects().await;
    let (status, problem) = s.import(&s.admin.token, "commit", &file(&rows)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["code"], "import_rejected");
    assert_eq!(problem["reject"], 1);
    assert_eq!(problem["total"], 22);
    assert_eq!(
        actions(&problem),
        [(23, "last.example.net".into(), "reject".into())]
    );
    assert_eq!(problem["rows"][0]["errors"]["management_ip"], "invalid_ip");
    assert_eq!(problem["rows_truncated"], false);
    assert_eq!(
        s.effects().await,
        before,
        "nothing was written, not even the 20 good rows"
    );
    assert_eq!(s.live("exists.example.net").await.unwrap().3, "active");
}

#[tokio::test]
async fn the_rejection_report_is_limited_to_one_hundred_rows() {
    let Some(s) = scene().await else { return };
    let rows: Vec<String> = (0..150)
        .map(|i| {
            line(&[
                ("hostname", &format!("bad{i}.example.net")),
                ("status", "bogus"),
            ])
        })
        .collect();
    let (status, problem) = s.import(&s.admin.token, "commit", &file(&rows)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(problem["reject"], 150);
    assert_eq!(problem["rows"].as_array().unwrap().len(), 100);
    assert_eq!(problem["rows_truncated"], true);
    assert_eq!(s.asset_count().await, 0);
}

#[tokio::test]
async fn a_commit_creates_updates_and_audits_once_without_content() {
    let Some(s) = scene().await else { return };
    s.env
        .asset_with(&s.org, "planned", &["lab"], None, Some("upd.example.net"))
        .await;
    s.env
        .asset_with(&s.org, "active", &[], None, Some("same.example.net"))
        .await;
    let revision = s.live("upd.example.net").await.unwrap().1;
    let same_revision = s.live("same.example.net").await.unwrap().1;
    let csv = file(&[
        line(&[
            ("hostname", "new.example.net"),
            ("vendor", "Acme"),
            ("tags", "a;b"),
            ("status", "active"),
        ]),
        line(&[
            ("hostname", "upd.example.net"),
            ("display_name", "Renamed"),
            ("tags", "lab"),
            ("status", "active"),
        ]),
        line(&[
            ("hostname", "same.example.net"),
            ("display_name", "same.example.net"),
            ("status", "active"),
        ]),
    ]);
    let (status, receipt) = s.import(&s.admin.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(
        receipt,
        json!({"mode": "commit", "total": 3, "created": 1, "updated": 1, "unchanged": 1})
    );
    let created = s.live("new.example.net").await.unwrap();
    assert_eq!(
        (created.2.as_str(), created.3.as_str(), &created.5),
        ("new.example.net", "active", &json!(["a", "b"]))
    );
    let updated = s.live("upd.example.net").await.unwrap();
    assert_eq!(
        (updated.1, updated.2.as_str(), updated.3.as_str()),
        (revision + 1, "Renamed", "active")
    );
    assert_eq!(
        s.live("same.example.net").await.unwrap().1,
        same_revision,
        "unchanged rows keep their revision"
    );

    let audit = s.env.audit(&s.org).await;
    let imports: Vec<_> = audit
        .iter()
        .filter(|(a, _)| a == "asset.imported")
        .collect();
    assert_eq!(imports.len(), 1, "{audit:?}");
    assert_eq!(
        imports[0].1,
        json!({"total": 3, "created": 1, "updated": 1, "unchanged": 1})
    );
    assert!(
        !imports[0].1.to_string().contains("example.net"),
        "no row content in the audit"
    );
    // M2: one event per created / updated asset (id and revision, nothing else); none for the
    // unchanged one.
    let created_id = created.0.clone();
    let updated_id = updated.0.clone();
    let per_asset: Vec<_> = audit
        .iter()
        .filter(|(a, d)| (a == "asset.created" || a == "asset.updated") && d["source"] == "import")
        .collect();
    assert_eq!(per_asset.len(), 2, "{audit:?}");
    assert!(per_asset.iter().any(|(a, d)| a == "asset.created"
        && *d == json!({"asset_id": created_id, "revision": 1, "source": "import"})));
    assert!(per_asset.iter().any(|(a, d)| a == "asset.updated"
        && *d == json!({"asset_id": updated_id, "revision": revision + 1, "source": "import"})));
}

#[tokio::test]
async fn a_commit_is_idempotent_by_key_and_the_key_is_mandatory() {
    let Some(s) = scene().await else { return };
    let csv = file(&[host("idem.example.net")]);
    let idem = key();
    let (status, first) = s
        .import_keyed(&s.admin.token, "commit", &idem, csv.clone().into_bytes())
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let after_first = s.effects().await;
    // Same key, same body: the same receipt, nothing applied again (the file would now be
    // "unchanged" if it were evaluated again, which is what a naive retry would report).
    let (status, replay) = s
        .import_keyed(&s.admin.token, "commit", &idem, csv.clone().into_bytes())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, first);
    assert_eq!(s.effects().await, after_first);
    // Same key, other body: conflict.
    let other = file(&[host("idem2.example.net")]);
    let (status, conflict) = s
        .import_keyed(&s.admin.token, "commit", &idem, other.into_bytes())
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert!(s.live("idem2.example.net").await.is_none());
    // No key: refused, nothing applied.
    let (status, ..) = send(
        &s.env,
        "POST",
        &s.import_uri("commit"),
        Some(&s.admin.token),
        &[("Content-Type", "text/csv")],
        file(&[host("nokey.example.net")]).into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(s.live("nokey.example.net").await.is_none());
}

#[tokio::test]
async fn two_simultaneous_commits_with_one_key_apply_once() {
    let Some(s) = scene().await else { return };
    let csv = file(&[host("race.example.net"), host("race2.example.net")]).into_bytes();
    let idem = key();
    let (a, b) = tokio::join!(
        s.import_keyed(&s.admin.token, "commit", &idem, csv.clone()),
        s.import_keyed(&s.admin.token, "commit", &idem, csv.clone()),
    );
    assert_eq!(a.0, StatusCode::OK, "{}", a.1);
    assert_eq!(b.0, StatusCode::OK, "{}", b.1);
    assert_eq!(a.1, b.1);
    assert_eq!(s.asset_count().await, 2);
    let audit = s.env.audit(&s.org).await;
    assert_eq!(
        audit.iter().filter(|(a, _)| a == "asset.imported").count(),
        1
    );
}

#[tokio::test]
async fn a_deleted_asset_is_not_reactivated_and_its_hostname_is_created_anew() {
    let Some(s) = scene().await else { return };
    let gone = s.env.deleted_asset(&s.org, &s.admin.id, 1).await;
    let mut tx = s.env.owner().await;
    let (hostname, revision): (String, i64) =
        sqlx::query_as("SELECT hostname,revision FROM tarantula.assets WHERE id=$1")
            .bind(&gone)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    let (status, report) = s
        .import(
            &s.admin.token,
            "commit",
            &file(&[line(&[
                ("hostname", &hostname),
                ("display_name", "Reborn"),
                ("status", "active"),
            ])]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        (report["created"].as_i64(), report["updated"].as_i64()),
        (Some(1), Some(0))
    );
    let live = s.live(&hostname).await.unwrap();
    assert_ne!(live.0, gone, "a new asset, not the deleted one");
    let mut tx = s.env.owner().await;
    let (still_deleted, current): (bool, i64) =
        sqlx::query_as("SELECT deleted_at IS NOT NULL,revision FROM tarantula.assets WHERE id=$1")
            .bind(&gone)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert!(
        still_deleted && current == revision,
        "the deleted asset is untouched"
    );
}

#[tokio::test]
async fn an_import_never_touches_another_organization() {
    let Some(s) = scene().await else { return };
    s.env
        .asset_with(
            &s.other,
            "active",
            &[],
            Some("Theirs"),
            Some("shared.example.net"),
        )
        .await;
    // The same hostname exists in the other organization: here it is simply a new asset.
    let (status, report) = s
        .import(
            &s.admin.token,
            "commit",
            &file(&[line(&[
                ("hostname", "shared.example.net"),
                ("vendor", "Mine"),
            ])]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["created"], 1);
    let mut tx = s.env.owner().await;
    let theirs: String = sqlx::query_scalar("SELECT vendor FROM tarantula.assets WHERE organization_id=$1 AND hostname='shared.example.net'")
        .bind(&s.other)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(theirs, "Theirs");
    drop(tx);
    // An administrator of the other organization cannot import here at all.
    for mode in ["dry-run", "commit"] {
        let (status, _) = s
            .import(&s.other_admin.token, mode, &file(&[host("x.example.net")]))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{mode}");
    }
}

/// A global administrator's row-level security admits every organization, so only the statements
/// themselves keep an import and an export inside the organization named in the URL.
#[tokio::test]
async fn a_global_administrator_stays_inside_the_organization_of_the_url() {
    let Some(s) = scene().await else { return };
    let global = s.env.global_person("csv-global-scope").await;
    s.env
        .asset_with(
            &s.other,
            "active",
            &[],
            Some("Theirs"),
            Some("shared.example.net"),
        )
        .await;
    s.env
        .asset_with(
            &s.other,
            "active",
            &[],
            None,
            Some("only-theirs.example.net"),
        )
        .await;
    let (status, report) = s
        .import(
            &global.token,
            "commit",
            &file(&[line(&[
                ("hostname", "shared.example.net"),
                ("vendor", "Mine"),
            ])]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        (report["created"].as_i64(), report["updated"].as_i64()),
        (Some(1), Some(0))
    );
    let mut tx = s.env.owner().await;
    let theirs: String = sqlx::query_scalar(
        "SELECT vendor FROM tarantula.assets WHERE organization_id=$1 AND hostname='shared.example.net'",
    )
    .bind(&s.other)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(theirs, "Theirs");
    drop(tx);
    let (status, _, body) = s.export(&global.token, "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("shared.example.net") && !body.contains("only-theirs"),
        "{body}"
    );
    assert!(
        body.contains(",Mine,") && !body.contains("Theirs"),
        "{body}"
    );

    // A dry run by a global administrator without a vinculo is an access to the inventory: audited
    // (DEC-105), counts only. A member's dry run leaves nothing.
    let (status, _) = s
        .import(&global.token, "dry-run", &file(&[host("p.example.net")]))
        .await;
    assert_eq!(status, StatusCode::OK);
    let audit = s.env.audit(&s.org).await;
    let previews: Vec<_> = audit
        .iter()
        .filter(|(a, _)| a == "asset.import_previewed")
        .collect();
    assert_eq!(previews.len(), 1, "{audit:?}");
    assert_eq!(previews[0].1, json!({"total": 1}));
    s.import(&s.admin.token, "dry-run", &file(&[host("p.example.net")]))
        .await;
    assert_eq!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .filter(|(a, _)| a == "asset.import_previewed")
            .count(),
        1
    );
}

/// The password-change gate (DEC-108) closes both routes, like every route that is not on its
/// short list of exceptions.
#[tokio::test]
async fn a_session_gated_by_the_password_change_is_refused_on_both_routes() {
    let Some(s) = scene().await else { return };
    let org = s.env.org("csv-gate").await;
    let person = s
        .env
        .person("csv-gated", Some((&org, "organization_administrator")))
        .await;
    let global = s.env.global_person("csv-gate-global").await;
    let (status, _, body) = s
        .env
        .call(
            "PATCH",
            &format!("/api/v1/organizations/{org}/password-check"),
            Some(&global.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({"enabled": true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.sessions SET password_change_required=true WHERE user_id=$1")
        .bind(&person.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for (method, uri, body) in [
        (
            "GET",
            format!("/api/v1/organizations/{org}/assets/export"),
            Vec::new(),
        ),
        (
            "POST",
            format!("/api/v1/organizations/{org}/assets/import?mode=dry-run"),
            file(&[host("g.example.net")]).into_bytes(),
        ),
    ] {
        let (status, _, body) = send(
            &s.env,
            method,
            &uri,
            Some(&person.token),
            &[("Content-Type", "text/csv"), ("Idempotency-Key", &key())],
            body,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
        assert_eq!(
            json_of(&body)["code"],
            "password_change_required",
            "{method}"
        );
    }
}

// ---------------------------------------------------------------- authorization

#[tokio::test]
async fn a_reader_cannot_import_and_nobody_unauthenticated_can() {
    let Some(s) = scene().await else { return };
    for mode in ["dry-run", "commit"] {
        let (status, _) = s
            .import(&s.reader.token, mode, &file(&[host("r.example.net")]))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{mode}");
    }
    assert!(s.live("r.example.net").await.is_none());
    // 401 comes before the validation of mode, key and content type.
    let (status, ..) = send(
        &s.env,
        "POST",
        &format!("/api/v1/organizations/{}/assets/import", s.org),
        None,
        &[],
        b"x".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A suspended organization refuses its members.
    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(
        s.import(&s.admin.token, "dry-run", &file(&[host("r.example.net")]))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_operator_imports_but_cannot_reclassify_existing_assets() {
    let Some(s) = scene().await else { return };
    let site = s.named_site("Matriz").await;
    let other_site = s.named_site("Filial").await;
    s.env
        .asset_with(
            &s.org,
            "active",
            &["edge", "lab"],
            None,
            Some("guarded.example.net"),
        )
        .await;
    s.set_column("guarded.example.net", "site_id", &site).await;
    let before = s.effects().await;
    let guarded = |extra: &[(&str, &str)]| {
        let mut cells = vec![("hostname", "guarded.example.net"), ("status", "active")];
        cells.extend_from_slice(extra);
        file(&[line(&cells)])
    };

    // Changing the tags, or the site, or clearing the site: rejected on the line, in both modes.
    for (name, csv, field) in [
        (
            "tags",
            guarded(&[("tags", "edge;lab;extra"), ("site", "Matriz")]),
            "tags",
        ),
        (
            "fewer tags",
            guarded(&[("tags", "edge"), ("site", "Matriz")]),
            "tags",
        ),
        (
            "site",
            guarded(&[("tags", "edge;lab"), ("site", "Filial")]),
            "site",
        ),
        ("clear site", guarded(&[("tags", "edge;lab")]), "site"),
    ] {
        let (status, report) = s.import(&s.operator.token, "dry-run", &csv).await;
        assert_eq!(status, StatusCode::OK, "{name}: {report}");
        assert_eq!(report["rows"][0]["action"], "reject", "{name}: {report}");
        assert_eq!(
            report["rows"][0]["errors"][field], "reclassify_forbidden",
            "{name}: {report}"
        );
        let (status, problem) = s.import(&s.operator.token, "commit", &csv).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name}: {problem}"
        );
    }
    assert_eq!(
        s.effects().await,
        before,
        "nothing applied by any of the attempts"
    );
    let _ = other_site;

    // The same classification (tags in another order, same site) is no change: the operator may
    // still edit the other fields.
    let csv = guarded(&[
        ("tags", "lab;edge"),
        ("site", "matriz"),
        ("display_name", "Edited"),
        ("vendor", "Acme"),
    ]);
    let (status, receipt) = s.import(&s.operator.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["updated"], 1);
    let live = s.live("guarded.example.net").await.unwrap();
    assert_eq!(live.2, "Edited");
    assert_eq!(live.4.as_deref(), Some(site.as_str()));

    // On creation an operator may set both, as the create endpoint allows.
    let (status, receipt) = s
        .import(
            &s.operator.token,
            "commit",
            &file(&[line(&[
                ("hostname", "fresh.example.net"),
                ("tags", "x;y"),
                ("site", "Filial"),
            ])]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(
        s.live("fresh.example.net").await.unwrap().4.as_deref(),
        Some(other_site.as_str())
    );
}

#[tokio::test]
async fn an_administrator_may_reclassify_through_an_import() {
    let Some(s) = scene().await else { return };
    let site = s.named_site("Matriz").await;
    s.env
        .asset_with(&s.org, "active", &["edge"], None, Some("moved.example.net"))
        .await;
    let csv = file(&[line(&[
        ("hostname", "moved.example.net"),
        ("status", "active"),
        ("tags", "core"),
        ("site", "Matriz"),
    ])]);
    let (status, receipt) = s.import(&s.admin.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let live = s.live("moved.example.net").await.unwrap();
    assert_eq!(
        (live.4.as_deref(), &live.5),
        (Some(site.as_str()), &json!(["core"]))
    );
    // So may the global administrator.
    let global = s.env.global_person("csv-global").await;
    let csv = file(&[line(&[
        ("hostname", "moved.example.net"),
        ("status", "active"),
        ("tags", "edge"),
    ])]);
    let (status, receipt) = s.import(&global.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(
        s.live("moved.example.net").await.unwrap().5,
        json!(["edge"])
    );
}

#[tokio::test]
async fn sites_resolve_by_name_and_are_never_created_by_an_import() {
    let Some(s) = scene().await else { return };
    let site = s.named_site("Matriz").await;
    s.env.site(&s.other).await;
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,'Only-Theirs')")
        .bind(&s.other)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let sites_before = s
        .scalar(
            "SELECT count(*) FROM tarantula.sites WHERE organization_id=$1",
            &[&s.org],
        )
        .await;
    let csv = file(&[
        line(&[("hostname", "a.example.net"), ("site", "MATRIZ")]),
        line(&[("hostname", "b.example.net"), ("site", "Nowhere")]),
        line(&[("hostname", "c.example.net"), ("site", "Only-Theirs")]),
    ]);
    let (status, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["rows"][0]["action"], "create");
    assert_eq!(report["rows"][1]["errors"]["site"], "unknown_site");
    assert_eq!(
        report["rows"][2]["errors"]["site"], "unknown_site",
        "another organization's site is unknown"
    );
    let (status, _) = s.import(&s.admin.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        s.scalar(
            "SELECT count(*) FROM tarantula.sites WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        sites_before
    );
    let (status, _) = s
        .import(
            &s.admin.token,
            "commit",
            &file(&[csv.lines().nth(1).unwrap().to_owned()]),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        s.live("a.example.net").await.unwrap().4.as_deref(),
        Some(site.as_str())
    );
}

// ---------------------------------------------------------------- limits and malformed input

#[tokio::test]
async fn limits_and_malformed_files_are_refused_before_any_row_is_considered() {
    let Some(s) = scene().await else { return };
    let before = s.effects().await;
    let refuse = |body: Vec<u8>, code_field: &'static str, code: &'static str| {
        let s = &s;
        async move {
            let (status, problem) = s.import_keyed(&s.admin.token, "commit", &key(), body).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{code_field}/{code}: {problem}"
            );
            assert_eq!(problem["errors"][code_field], code, "{problem}");
        }
    };
    // Rows: 5,001 is one too many; 5,000 passes (dry run).
    let rows: Vec<String> = (0..5001)
        .map(|i| host(&format!("n{i}.example.net")))
        .collect();
    refuse(file(&rows).into_bytes(), "file", "too_many_rows").await;
    let (status, report) = s
        .import(&s.admin.token, "dry-run", &file(&rows[..5000]))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["create"], 5000);
    // Encoding and control bytes.
    refuse(b"hostname\n\xff\xfe".to_vec(), "file", "invalid_encoding").await;
    refuse(
        format!("{HEADER}\nbad\0.example.net\n").into_bytes(),
        "file",
        "contains_nul",
    )
    .await;
    // Structure: unknown, duplicate and missing columns; quoting errors; empty file.
    refuse(
        HEADER.replace(",tags", ",extra").into_bytes(),
        "header",
        "unknown_column",
    )
    .await;
    refuse(
        HEADER.replace(",tags", ",hostname").into_bytes(),
        "header",
        "duplicate_column",
    )
    .await;
    // More cells than columns anywhere (header or row) refuses the file at once (B3).
    refuse(
        format!("{HEADER},extra\n").into_bytes(),
        "file",
        "too_many_columns",
    )
    .await;
    refuse(
        format!("{HEADER}\n{},x\n", host("wide.example.net")).into_bytes(),
        "file",
        "too_many_columns",
    )
    .await;
    refuse(
        format!("{HEADER}\n{}\n", ",".repeat(1_900_000)).into_bytes(),
        "file",
        "too_many_columns",
    )
    .await;
    refuse(
        HEADER.replace(",tags", "").into_bytes(),
        "header",
        "missing_column",
    )
    .await;
    refuse(
        format!("{HEADER}\n\"unterminated\n").into_bytes(),
        "file",
        "malformed_csv",
    )
    .await;
    refuse(
        format!("{HEADER}\nab\"cd,,,,,,,,,,,,,,,\n").into_bytes(),
        "file",
        "malformed_csv",
    )
    .await;
    refuse(
        format!("{HEADER}\n\"ab\"cd,,,,,,,,,,,,,,,\n").into_bytes(),
        "file",
        "malformed_csv",
    )
    .await;
    refuse(Vec::new(), "file", "empty").await;
    refuse(format!("{HEADER}\n").into_bytes(), "file", "no_rows").await;
    // Bytes: one over 2 MiB is a 413 whatever it contains.
    let (status, ..) = send(
        &s.env,
        "POST",
        &s.import_uri("dry-run"),
        Some(&s.admin.token),
        &[("Content-Type", "text/csv"), ("Idempotency-Key", &key())],
        vec![b'a'; 2 * 1024 * 1024 + 1],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(s.effects().await, before);
}

#[tokio::test]
async fn control_characters_in_a_field_reject_that_row_only() {
    let Some(s) = scene().await else { return };
    let csv = file(&[
        line(&[("hostname", "bell.example.net"), ("vendor", "a\u{7}b")]),
        host("fine.example.net"),
    ]);
    let (status, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["rows"][0]["errors"]["vendor"], "invalid_format");
    assert_eq!(report["rows"][1]["action"], "create");
    // A row with the wrong number of cells is rejected on its own line too.
    let csv = format!(
        "{HEADER}\n{}\nshort.example.net,x\n",
        host("fine.example.net")
    );
    let (_, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(report["rows"][1]["action"], "reject");
    assert_eq!(report["rows"][1]["errors"]["row"], "wrong_column_count");

    // The label of such a row is the hostname CELL (wherever the header puts it), not the first.
    let mut columns = COLUMNS.to_vec();
    columns.swap(0, 3); // vendor first, hostname fourth
    let csv = format!("{}\nfirst,b,c,lbl.example.net,e\n", columns.join(","));
    let (_, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(report["rows"][0]["hostname"], "lbl.example.net", "{report}");
    assert_eq!(report["rows"][0]["errors"]["row"], "wrong_column_count");
}

#[tokio::test]
async fn the_mode_and_the_content_type_are_validated() {
    let Some(s) = scene().await else { return };
    let body = file(&[host("m.example.net")]).into_bytes();
    let base = format!("/api/v1/organizations/{}/assets/import", s.org);
    for uri in [
        base.clone(),
        format!("{base}?mode=apply"),
        format!("{base}?mode=commit&x=1"),
    ] {
        let (status, ..) = send(
            &s.env,
            "POST",
            &uri,
            Some(&s.admin.token),
            &[("Content-Type", "text/csv"), ("Idempotency-Key", &key())],
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
    }
    for content_type in ["application/json", "text/plain", "text/csv; charset=latin1"] {
        let (status, ..) = send(
            &s.env,
            "POST",
            &s.import_uri("dry-run"),
            Some(&s.admin.token),
            &[("Content-Type", content_type), ("Idempotency-Key", &key())],
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{content_type}");
    }
    assert!(s.live("m.example.net").await.is_none());
}

// ---------------------------------------------------------------- Revisão Sênior fixes

async fn bulk_assets(s: &Scene, count: i64) {
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name) SELECT $1,'bulk'||lpad(i::text,5,'0')||'.example.net','bulk'||i FROM generate_series(1,$2) AS i")
        .bind(&s.org)
        .bind(count)
        .execute(&mut *tx)
        .await
        .expect("bulk fixture");
    tx.commit().await.expect("commit bulk");
}

type Fut = std::pin::Pin<Box<dyn std::future::Future<Output = axum::response::Response>>>;

/// B1: only the configured number of exports stream at once (each holds a database connection),
/// the refused one is a 503 with Retry-After, and the slot comes back when the export finishes
/// and when the client goes away.
#[tokio::test]
async fn at_most_the_configured_exports_stream_at_once_and_the_slot_comes_back() {
    let Some(s) = scene().await else { return };
    bulk_assets(&s, 1203).await;
    // One slot: the test pool has two connections and one is held by the streaming export.
    let app = router(
        AppState::with_totp_key(s.env.db.runtime.clone(), common::TOTP_KEY).with_export_limit(1),
    );
    let uri = s.export_uri("");
    let open = |token: &str| -> Fut {
        let request = Request::builder()
            .method("GET")
            .uri(uri.clone())
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        Box::pin(async move { app.oneshot(request).await.unwrap() })
    };
    let until_open = |token: String| {
        let open = &open;
        async move {
            for _ in 0..100 {
                let response = open(&token).await;
                if response.status() == StatusCode::OK {
                    return response;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            panic!("the slot never came back");
        }
    };

    let first = open(&s.reader.token).await;
    assert_eq!(first.status(), StatusCode::OK);
    let refused = open(&s.admin.token).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.headers().get("retry-after").is_some());
    let body = to_bytes(refused.into_body(), 1 << 20).await.unwrap();
    assert_eq!(json_of(&body)["code"], "export_busy");

    // Finishing frees the slot.
    let all = to_bytes(first.into_body(), 64 << 20).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&all).matches("\r\n").count(), 1204);
    let second = until_open(s.reader.token.clone()).await;
    // Abandoning frees it too (the client went away before reading).
    assert_eq!(
        open(&s.admin.token).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(second);
    let third = until_open(s.admin.token.clone()).await;
    to_bytes(third.into_body(), 64 << 20).await.unwrap();
}

/// B2: a spreadsheet in a locale that separates by `;` turns `a;=cmd` into two cells, so every
/// segment between semicolons is neutralized, in text columns and in the tags cell, and the
/// import undoes it.
#[tokio::test]
async fn formula_characters_after_a_semicolon_are_neutralized_and_restored() {
    let Some(s) = scene().await else { return };
    let hostname = "semi.example.net";
    s.env
        .asset_with(&s.org, "active", &[], None, Some(hostname))
        .await;
    s.set_column(hostname, "display_name", "a;=cmd").await;
    s.set_column(hostname, "vendor", "x;@y;+z;-w").await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET tags='[\"=t1\",\"@t2\",\"a;=b\"]' WHERE organization_id=$1 AND hostname=$2")
        .bind(&s.org)
        .bind(hostname)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (_, _, body) = s.export(&s.admin.token, "?q=semi").await;
    assert!(body.contains(",a;'=cmd,"), "{body}");
    assert!(body.contains(",x;'@y;'+z;'-w,"), "{body}");
    assert!(body.contains(",active,'=t1;'@t2;a\\;'=b\r\n"), "{body}");
    // Nothing is left that starts a cell after a separator.
    for dangerous in [";=", ";@", ";+", ";-"] {
        assert!(!body.contains(dangerous), "{dangerous}: {body}");
    }
    let (status, report) = s.import(&s.admin.token, "dry-run", &body).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["unchanged"], 1, "{report}");
}

/// M1: the default display name is the hostname (up to 253) but the column holds 120.
#[tokio::test]
async fn a_hostname_too_long_to_be_the_default_display_name_is_refused() {
    let Some(s) = scene().await else { return };
    let long = format!(
        "{}.{}.{}.example.net",
        "a".repeat(50),
        "b".repeat(50),
        "c".repeat(50)
    );
    assert!(long.len() > 120 && long.len() <= 253);
    let csv = file(&[
        host(&long),
        line(&[
            ("hostname", &format!("x.{long}")),
            ("display_name", "short"),
        ]),
    ]);
    let (status, report) = s.import(&s.admin.token, "dry-run", &csv).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["rows"][0]["action"], "reject");
    assert_eq!(report["rows"][0]["errors"]["display_name"], "too_long");
    assert_eq!(report["rows"][1]["action"], "create", "{report}");
    let (status, problem) = s.import(&s.admin.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["rows"][0]["errors"]["display_name"], "too_long");
    assert_eq!(s.asset_count().await, 0);
    // Only the row with its own display name is accepted.
    let ok = file(&[line(&[("hostname", &long), ("display_name", "short")])]);
    let (status, receipt) = s.import(&s.admin.token, "commit", &ok).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    // The same default is refused by POST /assets as a 400 with the field, not a 503.
    let (status, _, problem) = s
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{}/assets", s.org),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"hostname": format!("y.{long}")}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["display_name"], "too_long");
}

/// An operator holding every grant is still no administrator: tags and site stay out of reach of
/// an import (grants never reclassify).
#[tokio::test]
async fn an_operator_with_grants_still_cannot_reclassify_through_an_import() {
    let Some(s) = scene().await else { return };
    s.env
        .asset_with(
            &s.org,
            "active",
            &["edge"],
            None,
            Some("granted.example.net"),
        )
        .await;
    for capability in [
        "asset.delete",
        "collection.run",
        "discovery.run",
        "terminal.open",
        "change.apply",
    ] {
        let (status, _, grant) = s
            .env
            .call(
                "POST",
                &format!("/api/v1/organizations/{}/operator-grants", s.org),
                Some(&s.admin.token),
                &[("Idempotency-Key", &key())],
                json!({"user_id": s.operator.id, "capability": capability, "scope": {"kind": "organization"},
                       "valid_until_unix_seconds": common::now() as i64 + 3600, "reason": "teste"}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{grant}");
    }
    let csv = file(&[line(&[
        ("hostname", "granted.example.net"),
        ("status", "active"),
        ("tags", "core"),
    ])]);
    let (status, problem) = s.import(&s.operator.token, "commit", &csv).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["rows"][0]["errors"]["tags"], "reclassify_forbidden");
    assert_eq!(
        s.live("granted.example.net").await.unwrap().5,
        json!(["edge"])
    );
}

/// The export takes `observed_status` like the listing (one validation for both).
#[tokio::test]
async fn the_export_filters_by_observed_status_like_the_listing() {
    let Some(s) = scene().await else { return };
    s.env
        .asset_with(&s.org, "active", &[], None, Some("obs.example.net"))
        .await;
    let (status, _, body) = s.export(&s.admin.token, "?observed_status=unknown").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("obs.example.net"));
    let (_, _, body) = s.export(&s.admin.token, "?observed_status=reachable").await;
    assert!(!body.contains("obs.example.net"));
    assert_eq!(
        s.export(&s.admin.token, "?observed_status=bogus").await.0,
        StatusCode::BAD_REQUEST
    );
}
