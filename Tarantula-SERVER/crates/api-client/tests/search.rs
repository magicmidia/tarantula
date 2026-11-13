//! 07-T15: `Client::search_global` on the wire, against the fake server in loopback (`support`).

mod support;

use support::{Answer, Fake, Plan, TOKEN, client};
use tarantula_api_client::models::{SearchGlobalQuery, SearchResultKind};

#[tokio::test]
async fn the_search_sends_the_text_encoded_and_reads_a_kind_it_does_not_know_without_failing() {
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::json(
            200,
            r#"{"data":[
                {"type":"asset","id":"a1","title":"core-1","subtitle":"10.0.0.1","status":"active","organization_id":"o1","organization_name":"Org"},
                {"type":"user","id":"u1","title":"Ana","subtitle":"ana","status":"active","organization_id":null,"organization_name":null},
                {"type":"vlan","id":"x","title":"future","subtitle":null,"status":"ok","organization_id":null,"organization_name":null}
            ],"next_cursor":"c9"}"#,
        ))
    })
    .await;
    let client = client(&fake.url(), Some(TOKEN));
    let page = client
        .search_global(&SearchGlobalQuery {
            q: "50% core_é".into(),
            organization_id: Some("o1".into()),
            r#type: Some("asset".into()),
            cursor: None,
            limit: Some(3),
        })
        .await
        .expect("page");
    assert_eq!(page.next_cursor.as_deref(), Some("c9"));
    assert_eq!(page.data.len(), 3);
    assert_eq!(page.data[0].r#type, SearchResultKind::Asset);
    assert_eq!(page.data[1].organization_id, None);
    assert!(matches!(page.data[2].r#type, SearchResultKind::Other(_)));
    let seen = fake.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");
    assert!(
        seen[0].target.starts_with("/api/v1/search?"),
        "{}",
        seen[0].target
    );
    // The text travels percent-encoded: `%` and the space cannot be read as something else by the SERVER.
    assert_eq!(seen[0].query("q").as_deref(), Some("50%25%20core_%C3%A9"));
    assert_eq!(seen[0].query("organization_id").as_deref(), Some("o1"));
    assert_eq!(seen[0].query("type").as_deref(), Some("asset"));
    assert_eq!(
        seen[0].header("idempotency-key"),
        None,
        "a read carries no key"
    );
}
