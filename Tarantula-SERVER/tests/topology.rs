//! 05-T5: a topologia no SERVER. O que se prova contra o banco real: a proveniencia e obrigatoria (o banco recusa o
//! enlace sem fonte ou observacao); a identidade do ativo sobrevive a renomeacao e troca de IP; o vinculo vizinho ->
//! ativo e a confianca `high` so existem com o enlace reverso confirmado pela coleta do proprio ativo (M6); a
//! reconciliacao e deterministica (a ordem de chegada nao muda o grafo); conflito, substituicao, rejeicao e enlace
//! manual; o isolamento entre organizacoes (RLS, IDOR, relatorio de outro ativo); os tetos que recusam em vez de
//! cortar; a obsolescencia pelo relogio injetado; o `refresh` (grant por ativo, minor negociado); o Leitor sem
//! endereco nem chassi; a entrada hostil. Tudo em loopback, com a coleta alimentada pelo caminho real do SERVER
//! (despacho, `start`, `finish`), sem equipamento.

mod collection_support;
mod common;
mod org_fixture;

use collection_support::{GrantScope, grant_collection, hex, serve_asset, sha};
use org_fixture::{Env, Person, TestClock, key};
use serde_json::{Value, json};
use tarantula_contracts::neighbors::{self, Neighbor, Report};
use tarantula_device_model::{Published, parse_source};
use tarantula_server::dispatch::{
    self, AgentSession, Assignment, DispatchConfig, Finish, Outcome, Reply,
};

type Mutation = Box<dyn Fn(&mut Neighbor)>;

struct World {
    env: Env,
    org: String,
    admin: Person,
    operator: Person,
    reader: Person,
    agent: Vec<u8>,
    model: [u8; 32],
    config: DispatchConfig,
}

/// Um modelo publicado cujo unico fluxo coleta vizinhos por SNMP (a v1: LLDP-MIB).
fn neighbors_model() -> Vec<u8> {
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("t5-nb-{}", common::random_hex()),
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [{"kind": "snmp", "snmp_versions": ["v2c"]}],
        "flows": {"nb": {"transport": "snmp", "capability": "neighbors.collect", "steps": [
            {"op": "snmp_walk", "oid": "1.0.8802.1.1.2.1.4.1.1", "capture": "lldprem", "max_rows": 20000}
        ]}},
        "capabilities": ["neighbors.collect"]
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    Published::from_model(model)
        .expect("the model is valid")
        .canonical
}

async fn publish(env: &Env, document: &[u8]) -> [u8; 32] {
    let mut tx = env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(document)
        .execute(&mut *tx)
        .await
        .expect("publish a model");
    tx.commit().await.expect("commit the model");
    sha(document)
}

async fn world() -> Option<World> {
    let env = Env::new().await?;
    let org = env.org("topology").await;
    let admin = env
        .person("top-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("top-operator", Some((&org, "operator"))).await;
    let reader = env.person("top-reader", Some((&org, "reader"))).await;
    let agent = env.agent(&org).await;
    let model = publish(&env, &neighbors_model()).await;
    Some(World {
        env,
        org,
        admin,
        operator,
        reader,
        agent,
        model,
        config: DispatchConfig::default(),
    })
}

fn nb(local: &str, name: &str, remote_port: &str) -> Neighbor {
    Neighbor {
        local_port: local.into(),
        protocol: "lldp".into(),
        remote_chassis_id: None,
        remote_chassis_subtype: None,
        remote_port_id: remote_port.into(),
        remote_port_desc: None,
        remote_sysname: Some(name.into()),
        remote_mgmt_address: None,
        capabilities: vec![],
    }
}

fn with_chassis(mut neighbor: Neighbor, mac: &str) -> Neighbor {
    neighbor.remote_chassis_id = Some(mac.into());
    neighbor.remote_chassis_subtype = Some("mac_address".into());
    neighbor
}

fn with_address(mut neighbor: Neighbor, address: &str) -> Neighbor {
    neighbor.remote_mgmt_address = Some(address.into());
    neighbor
}

impl World {
    fn session(&self) -> AgentSession<'_> {
        AgentSession {
            agent_id: &self.agent,
            epoch: 1,
        }
    }

    fn url(&self, tail: &str) -> String {
        format!("/api/v1/organizations/{}/{tail}", self.org)
    }

    /// Um ativo ativo com endereco de gestao, servido pelo AGENT.
    async fn asset(&self, hostname: &str, address: &str) -> String {
        let id = self
            .env
            .asset_with(&self.org, "active", &[], None, Some(hostname))
            .await;
        let mut tx = self.env.owner().await;
        sqlx::query(
            "UPDATE tarantula.assets SET management_ip=$3 WHERE organization_id=$1 AND id=$2",
        )
        .bind(&self.org)
        .bind(&id)
        .bind(address)
        .execute(&mut *tx)
        .await
        .expect("address");
        tx.commit().await.expect("commit address");
        serve_asset(&self.env, &self.org, &self.agent, &id, &self.admin.id).await;
        id
    }

    /// O fato `chassis_id` do ativo: a coleta de fatos de producao ainda nao o traz (05-D1, L10), entao a regra por
    /// chassi so e exercida aqui, com este fixture.
    async fn chassis_fact(&self, asset: &str, chassis: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.asset_facts(organization_id,asset_id,name,value,observed_at,collection_id) VALUES ($1,$2,'chassis_id',to_jsonb($3::text),clock_timestamp(),$4)")
            .bind(&self.org)
            .bind(asset)
            .bind(chassis)
            .bind(org_fixture::random_bytes(16))
            .execute(&mut *tx)
            .await
            .expect("chassis fact");
        tx.commit().await.expect("commit fact");
    }

    /// Um job `neighbors.collect` aceito para o ativo (como o `refresh` o faz, mas sem a autorizacao).
    async fn accept(&self, asset: &str) -> String {
        let mut tx = self.env.runtime_tx(&self.operator, false, &self.org).await;
        let collection: String = sqlx::query_scalar(
            "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'nb',1) RETURNING id",
        )
        .bind(&self.org)
        .bind(&self.operator.id)
        .bind(self.model.as_slice())
        .fetch_one(&mut *tx)
        .await
        .expect("collection request");
        let payload = json!({"kind": "neighbors.collect", "model_sha256": hex(&self.model), "flow": "nb", "transport": "snmp", "asset_id": asset});
        let job: String = sqlx::query_scalar(
            "INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until) VALUES ($1,'neighbors.collect',$2,$3,$4,$5,to_timestamp($6::double precision)) RETURNING id",
        )
        .bind(&self.org)
        .bind(&payload)
        .bind(&self.operator.id)
        .bind(asset)
        .bind(&collection)
        .bind(common::now() as f64 + 3600.0)
        .fetch_one(&mut *tx)
        .await
        .expect("job");
        tx.commit().await.expect("commit job");
        job
    }

    /// Entrega o job ao AGENT (minor 5), inicia e devolve (job, atribuicao).
    async fn start(&self, asset: &str) -> (String, Assignment) {
        let job = self.accept(asset).await;
        let offers = dispatch::poll_negotiated(
            &self.env.db.runtime,
            &self.config,
            &self.session(),
            &self.org,
            8,
            5,
        )
        .await
        .expect("poll");
        let offer = offers
            .into_iter()
            .find(|offer| offer.job_id == job)
            .expect("the neighbors job is handed out to an AGENT of minor 5");
        assert!(matches!(
            dispatch::start(
                &self.env.db.runtime,
                &self.config,
                &self.session(),
                &self.org,
                &job,
                offer.fencing_token
            )
            .await,
            Reply::Ok { .. }
        ));
        (job, offer)
    }

    async fn finish(&self, job: &str, offer: &Assignment, payload: Option<&[u8]>) -> Reply {
        dispatch::finish(
            &self.env.db.runtime,
            &self.config,
            &self.session(),
            &self.org,
            job,
            offer.fencing_token,
            &Finish {
                outcome: Outcome::Completed,
                code: "collected",
                report: payload,
            },
        )
        .await
    }

    /// O relatorio do ativo, pelo caminho real. `age`: ha quantos segundos o AGENT diz ter coletado.
    async fn report(
        &self,
        asset: &str,
        neighbors: Vec<Neighbor>,
        complete: bool,
        age: i64,
    ) -> Reply {
        let (job, offer) = self.start(asset).await;
        let payload = Report {
            asset_id: asset.into(),
            report_id: format!("{job}:{}", offer.attempt),
            job_id: job.clone(),
            observed_at_unix_seconds: common::now() as i64 - age,
            source: "snmp_lldp_mib".into(),
            complete,
            neighbors,
        }
        .encode();
        self.finish(&job, &offer, Some(&payload)).await
    }

    async fn ok(&self, asset: &str, neighbors: Vec<Neighbor>, age: i64) {
        assert!(
            matches!(
                self.report(asset, neighbors, true, age).await,
                Reply::Ok { .. }
            ),
            "the report must be accepted"
        );
    }

    async fn get(&self, token: &str, tail: &str) -> (axum::http::StatusCode, Value) {
        let (status, _, body) = self
            .env
            .call("GET", &self.url(tail), Some(token), &[], Value::Null)
            .await;
        (status, body)
    }

    async fn links(&self) -> Vec<Value> {
        let (status, body) = self
            .get(
                &self.admin.token,
                "topology/links?include_stale=true&limit=100",
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["data"].as_array().expect("data").clone()
    }

    async fn nodes(&self, token: &str) -> Vec<Value> {
        let (status, body) = self.get(token, "topology/nodes?limit=100").await;
        assert_eq!(status, 200, "{body}");
        body["data"].as_array().expect("data").clone()
    }

    async fn audit_actions(&self) -> Vec<(String, Value)> {
        self.env.audit(&self.org).await
    }

    async fn count(&self, sql: &'static str) -> i64 {
        let mut tx = self.env.owner().await;
        let count = sqlx::query_scalar::<_, i64>(sql)
            .bind(&self.org)
            .fetch_one(&mut *tx)
            .await
            .expect("count");
        tx.commit().await.expect("commit");
        count
    }
}

fn ends(link: &Value) -> [(String, String); 2] {
    ["a", "b"].map(|side| {
        (
            link[side]["name"].as_str().unwrap_or("").to_owned(),
            link[side]["port"].as_str().unwrap_or("").to_owned(),
        )
    })
}

/// Os enlaces entre dois nomes (em qualquer ordem).
fn between<'a>(links: &'a [Value], x: &str, y: &str) -> Vec<&'a Value> {
    links
        .iter()
        .filter(|link| {
            let [a, b] = ends(link);
            (a.0 == x && b.0 == y) || (a.0 == y && b.0 == x)
        })
        .collect()
}

fn live(links: &[Value]) -> Vec<&Value> {
    links
        .iter()
        .filter(|link| matches!(link["state"].as_str(), Some("active" | "conflict")))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// 1. Proveniencia (S5-1): o banco recusa
// ---------------------------------------------------------------------------------------------

async fn make_nodes(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    org: &str,
    a: &str,
    b: &str,
) -> Vec<String> {
    let mut ids = Vec::new();
    for asset in [a, b] {
        ids.push(
            sqlx::query_scalar::<_, String>("INSERT INTO tarantula.topology_nodes(organization_id,kind,asset_id) VALUES ($1,'asset',$2) RETURNING id")
                .bind(org)
                .bind(asset)
                .fetch_one(&mut **tx)
                .await
                .expect("node"),
        );
    }
    ids.sort();
    ids
}

#[tokio::test]
async fn the_database_refuses_a_link_without_provenance_and_accepts_the_one_that_has_it() {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("prov-a", "10.5.0.1").await,
        w.asset("prov-b", "10.5.0.2").await,
    );
    let insert = "INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,confidence,observed_by_a,first_observed_at,last_observed_at) VALUES ($1,$2,'p',$3,'q','lldp','medium',clock_timestamp(),clock_timestamp(),clock_timestamp())";
    // Sem observacao: o gatilho adiado recusa ao fim da transacao (como DONO do schema).
    let mut tx = w.env.owner().await;
    let ids = make_nodes(&mut tx, &w.org, &a, &b).await;
    sqlx::query(insert)
        .bind(&w.org)
        .bind(&ids[0])
        .bind(&ids[1])
        .execute(&mut *tx)
        .await
        .expect("the row itself is allowed");
    let refused = tx
        .commit()
        .await
        .expect_err("an observed link with no observation must be refused at commit");
    assert!(
        refused.to_string().contains("needs an observation"),
        "{refused}"
    );
    // Controle positivo: com a observacao na MESMA transacao, passa.
    let mut tx = w.env.owner().await;
    let ids = make_nodes(&mut tx, &w.org, &a, &b).await;
    let link: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("{insert} RETURNING id")))
        .bind(&w.org)
        .bind(&ids[0])
        .bind(&ids[1])
        .fetch_one(&mut *tx)
        .await
        .expect("link");
    sqlx::query("INSERT INTO tarantula.topology_observations(organization_id,link_id,reporter_asset_id,job_id,source,complete,local_port,remote_port_id,observed_at) VALUES ($1,$2,$3,'j','snmp_lldp_mib',true,'p','q',clock_timestamp())")
        .bind(&w.org)
        .bind(&link)
        .bind(&a)
        .execute(&mut *tx)
        .await
        .expect("observation");
    tx.commit().await.expect("with the observation it commits");
}

#[tokio::test]
async fn provenance_columns_are_not_null_and_a_manual_link_needs_an_author() {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("man-a", "10.5.1.1").await,
        w.asset("man-b", "10.5.1.2").await,
    );
    let mut tx = w.env.owner_as(&w.admin.id).await;
    let mut ids = Vec::new();
    for asset in [&a, &b] {
        ids.push(sqlx::query_scalar::<_, String>("INSERT INTO tarantula.topology_nodes(organization_id,kind,asset_id) VALUES ($1,'asset',$2) RETURNING id").bind(&w.org).bind(asset).fetch_one(&mut *tx).await.expect("node"));
    }
    ids.sort();
    // Sem fonte.
    let no_source = sqlx::query("INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,confidence,observed_by_a,first_observed_at,last_observed_at) VALUES ($1,$2,'p',$3,'q',NULL,'medium',clock_timestamp(),clock_timestamp(),clock_timestamp())")
        .bind(&w.org).bind(&ids[0]).bind(&ids[1]).execute(&mut *tx).await;
    assert!(no_source.is_err(), "a link without a source is refused");
    drop(tx);
    // Manual sem autor, e controle positivo com autor (a sessao e de pessoa).
    let mut tx = w.env.owner_as(&w.admin.id).await;
    let mut ids = Vec::new();
    for asset in [&a, &b] {
        ids.push(sqlx::query_scalar::<_, String>("INSERT INTO tarantula.topology_nodes(organization_id,kind,asset_id) VALUES ($1,'asset',$2) RETURNING id").bind(&w.org).bind(asset).fetch_one(&mut *tx).await.expect("node"));
    }
    ids.sort();
    let no_author = sqlx::query("INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,confidence) VALUES ($1,$2,'p',$3,'q','manual','asserted')")
        .bind(&w.org).bind(&ids[0]).bind(&ids[1]).execute(&mut *tx).await;
    assert!(
        no_author.is_err(),
        "a manual link without an author is refused"
    );
    drop(tx);
    let mut tx = w.env.owner_as(&w.admin.id).await;
    let mut ids = Vec::new();
    for asset in [&a, &b] {
        ids.push(sqlx::query_scalar::<_, String>("INSERT INTO tarantula.topology_nodes(organization_id,kind,asset_id) VALUES ($1,'asset',$2) RETURNING id").bind(&w.org).bind(asset).fetch_one(&mut *tx).await.expect("node"));
    }
    ids.sort();
    sqlx::query("INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,confidence,created_by) VALUES ($1,$2,'p',$3,'q','manual','asserted',$4)")
        .bind(&w.org).bind(&ids[0]).bind(&ids[1]).bind(&w.admin.id).execute(&mut *tx).await.expect("a manual link with an author is accepted");
    tx.commit().await.expect("commit");
}

// ---------------------------------------------------------------------------------------------
// 2. Identidade (S5-4) e vinculo (M6, S5-5)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn renaming_an_asset_and_changing_its_address_keeps_its_node_and_its_links() {
    let Some(w) = world().await else { return };
    let a = w.asset("ident-a", "10.6.0.1").await;
    w.ok(
        &a,
        vec![with_chassis(nb("p1", "ident-n", "q1"), "aa:00:00:00:00:01")],
        5,
    )
    .await;
    let before = w.links().await;
    assert_eq!(before.len(), 1);
    let node_a = before
        .iter()
        .map(|l| l["a"]["asset_id"].clone())
        .chain(before.iter().map(|l| l["b"]["asset_id"].clone()))
        .find(|v| v == &json!(a))
        .expect("the asset is an end");
    assert_eq!(node_a, json!(a));
    let node_id = |link: &Value| {
        ["a", "b"]
            .iter()
            .find(|side| link[**side]["asset_id"] == json!(a))
            .map(|side| link[*side]["node_id"].clone())
            .expect("end")
    };
    let id_before = node_id(&before[0]);
    // Renomeia e troca o IP: nada disto e identidade.
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET hostname='ident-renamed', display_name='ident-renamed', management_ip='10.6.9.9' WHERE organization_id=$1 AND id=$2")
        .bind(&w.org).bind(&a).execute(&mut *tx).await.expect("rename");
    tx.commit().await.expect("commit");
    let after = w.links().await;
    assert_eq!(after.len(), 1, "the link survives");
    assert_eq!(
        node_id(&after[0]),
        id_before,
        "the node of the asset is the same"
    );
    let named: Vec<String> = ["a", "b"]
        .iter()
        .map(|s| after[0][*s]["name"].as_str().unwrap_or("").to_owned())
        .collect();
    assert!(
        named.contains(&"ident-renamed".to_owned()),
        "{named:?}: the name follows the asset"
    );
    assert_eq!(w.count("SELECT count(*) FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='asset'").await, 1);
}

#[tokio::test]
async fn a_neighbor_with_a_chassis_that_changes_its_name_is_the_same_node_and_one_without_is_another()
 {
    let Some(w) = world().await else { return };
    let a = w.asset("rename-a", "10.6.1.1").await;
    w.ok(
        &a,
        vec![
            with_chassis(nb("p1", "old-name", "q1"), "aa:00:00:00:01:01"),
            nb("p2", "no-chassis-old", "q2"),
        ],
        20,
    )
    .await;
    w.ok(
        &a,
        vec![
            with_chassis(nb("p1", "new-name", "q1"), "aa:00:00:00:01:01"),
            nb("p2", "no-chassis-new", "q2"),
        ],
        10,
    )
    .await;
    let nodes = w.nodes(&w.admin.token).await;
    let neighbors: Vec<&Value> = nodes.iter().filter(|n| n["kind"] == "neighbor").collect();
    let names: Vec<&str> = neighbors
        .iter()
        .filter_map(|n| n["name"].as_str())
        .collect();
    assert!(
        names.contains(&"new-name") && !names.contains(&"old-name"),
        "the chassis keeps the identity, the name is an attribute: {names:?}"
    );
    assert!(
        names.contains(&"no-chassis-old") && names.contains(&"no-chassis-new"),
        "without a chassis a renamed neighbor is ANOTHER node (nothing is inferred): {names:?}"
    );
    assert_eq!(neighbors.len(), 3);
}

#[tokio::test]
async fn a_unilateral_announcement_is_a_suggestion_and_only_the_reverse_confirmed_by_the_asset_binds_it()
 {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("m6-a", "10.7.0.1").await,
        w.asset("m6-b", "10.7.0.2").await,
    );
    // A diz ver "m6-b" no endereco de B (endereco e nome: evidencia forte), mas B ainda nao relatou nada.
    w.ok(
        &a,
        vec![with_address(nb("a1", "m6-b", "b1"), "10.7.0.2")],
        30,
    )
    .await;
    let nodes = w.nodes(&w.admin.token).await;
    let neighbor = nodes
        .iter()
        .find(|n| n["kind"] == "neighbor")
        .expect("the neighbor");
    assert_eq!(
        neighbor["bound_asset_id"],
        Value::Null,
        "nothing is bound by a unilateral announcement"
    );
    assert_eq!(
        neighbor["suggested_asset_id"],
        json!(b),
        "it is only a suggestion"
    );
    let links = w.links().await;
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["confidence"], "medium");
    // Controle positivo: B relata A (a coleta do PROPRIO ativo confirma o enlace reverso).
    w.ok(
        &b,
        vec![with_address(nb("b1", "m6-a", "a1"), "10.7.0.1")],
        10,
    )
    .await;
    let links = w.links().await;
    let between_ab = between(&links, "m6-a", "m6-b");
    let alive = live(&links);
    assert_eq!(
        alive.len(),
        1,
        "the two announcements are ONE link now: {links:?}"
    );
    assert_eq!(between_ab.len(), 1, "{links:?}");
    assert_eq!(alive[0]["confidence"], "high");
    let nodes = w.nodes(&w.admin.token).await;
    assert_eq!(
        nodes.iter().filter(|n| n["bound_by"] == "evidence").count(),
        2,
        "both neighbor nodes were bound by evidence"
    );
    assert!(
        w.audit_actions().await.iter().any(
            |(action, details)| action == "topology.node_bound" && details["via"] == "evidence"
        )
    );
}

#[tokio::test]
async fn the_chassis_fact_is_evidence_too_but_never_without_the_reverse_on_the_same_port() {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("fx-a", "10.7.1.1").await,
        w.asset("fx-b", "10.7.1.2").await,
    );
    // L10: o fato `chassis_id` nao existe na coleta de producao (05-D1); o fixture o grava e esta prova o declara.
    w.chassis_fact(&b, "bb:00:00:00:00:02").await;
    // A diz ver o chassi de B na porta b1 de B (e a porta b1 de B fica de frente para a a1 de A).
    w.ok(
        &a,
        vec![with_chassis(nb("a1", "who", "b1"), "bb:00:00:00:00:02")],
        40,
    )
    .await;
    let nodes = w.nodes(&w.admin.token).await;
    let node = nodes
        .iter()
        .find(|n| n["kind"] == "neighbor")
        .expect("the neighbor");
    assert_eq!(
        node["bound_asset_id"],
        Value::Null,
        "chassis evidence alone binds nothing"
    );
    assert_eq!(node["suggested_asset_id"], json!(b));
    assert!(w.links().await.iter().all(|l| l["confidence"] == "medium"));
    // B relata A na mesma porta, mas so PELO NOME: o nome sozinho e anuncio unilateral forjavel e nao confirma.
    w.ok(&b, vec![nb("b1", "fx-a", "a1")], 15).await;
    assert!(
        w.nodes(&w.admin.token)
            .await
            .iter()
            .all(|n| n["bound_asset_id"] != json!(b)),
        "a reverse by name alone binds nothing"
    );
    // B relata A NA MESMA porta (b1 -> a1, A pelo endereco e pelo nome): o reverso confere e liga (controle positivo).
    w.ok(
        &b,
        vec![with_address(nb("b1", "fx-a", "a1"), "10.7.1.1")],
        10,
    )
    .await;
    let nodes = w.nodes(&w.admin.token).await;
    let bound = nodes
        .iter()
        .find(|n| n["bound_asset_id"] == json!(b))
        .expect("bound to B");
    assert_eq!(bound["bound_by"], "evidence");
}

/// Dois ativos reais A e B (de frente por a1 <-> b1, os dois se relatam) e um terceiro que forja o chassi de B.
async fn real_pair_and_a_forger(w: &World) -> (String, String, String) {
    let (a, b, f) = (
        w.asset("fg-a", "10.7.2.1").await,
        w.asset("fg-b", "10.7.2.2").await,
        w.asset("fg-f", "10.7.2.3").await,
    );
    w.chassis_fact(&b, "bb:00:00:00:00:03").await;
    (a, b, f)
}

#[tokio::test]
async fn a_forger_adjacent_to_the_real_asset_on_another_port_binds_nothing_and_its_false_link_is_not_the_asset()
 {
    let Some(w) = world().await else { return };
    let (_a, b, f) = real_pair_and_a_forger(&w).await;
    // B relata F na porta b5 (F e vizinho real de B, de frente por b5 <-> f1), pelo endereco e pelo nome.
    w.ok(
        &b,
        vec![with_address(nb("b5", "fg-f", "f1"), "10.7.2.3")],
        30,
    )
    .await;
    // F anuncia o chassi de B dizendo que ele esta na porta b1 (a de B, que nao e a que esta de frente para F).
    w.ok(
        &f,
        vec![with_chassis(nb("f1", "who", "b1"), "bb:00:00:00:00:03")],
        20,
    )
    .await;
    let nodes = w.nodes(&w.admin.token).await;
    assert!(
        nodes.iter().all(|n| n["bound_asset_id"].is_null()),
        "the observation of B names F on b5, not on b1: nothing is bound: {nodes:?}"
    );
    let links = w.links().await;
    assert!(
        links
            .iter()
            .all(|l| !(l["a"]["kind"] == "asset" && l["b"]["kind"] == "asset")),
        "no link joins two assets: the false one is NOT B: {links:?}"
    );
    assert!(links.iter().all(|l| l["confidence"] != "high"), "{links:?}");
    // Controle positivo: F diz a MESMA porta que B de fato ve (b5): agora o enlace e verdadeiro e liga.
    w.ok(
        &f,
        vec![with_chassis(nb("f1", "who", "b5"), "bb:00:00:00:00:03")],
        5,
    )
    .await;
    let nodes = w.nodes(&w.admin.token).await;
    assert!(
        nodes.iter().any(|n| n["bound_asset_id"] == json!(b)),
        "with the port B really reports, the node of F's claim is B: {nodes:?}"
    );
}

#[tokio::test]
async fn with_two_reporters_of_the_same_chassis_the_unconfirmed_one_blocks_the_binding_and_its_link_never_goes_to_the_asset()
 {
    let Some(w) = world().await else { return };
    let (a, b, c) = real_pair_and_a_forger(&w).await;
    // A cita o chassi de B na porta certa; C (forjador) cita o mesmo chassi dizendo que esta na porta x2.
    w.ok(
        &a,
        vec![with_chassis(nb("a1", "who", "b1"), "bb:00:00:00:00:03")],
        40,
    )
    .await;
    w.ok(
        &c,
        vec![with_chassis(nb("c1", "forged", "x2"), "bb:00:00:00:00:03")],
        30,
    )
    .await;
    // B confirma A (b1 -> a1, pelo endereco e pelo nome) e nao diz nada de C.
    w.ok(
        &b,
        vec![with_address(nb("b1", "fg-a", "a1"), "10.7.2.1")],
        10,
    )
    .await;
    let nodes = w.nodes(&w.admin.token).await;
    assert!(
        nodes.iter().all(|n| n["bound_asset_id"] != json!(b)),
        "TODO relator vivo precisa do reverso: o de C nao o tem, entao nada liga a B: {nodes:?}"
    );
    let links = w.links().await;
    assert!(
        between(&links, "fg-f", "fg-b").is_empty(),
        "the link of C does not go to B: {links:?}"
    );
    assert!(
        live(&links).iter().all(|l| l["confidence"] != "high"),
        "{links:?}"
    );
    // O no continua sendo so sugestao para B.
    let node = nodes
        .iter()
        .find(|n| n["chassis_id"] == "bb:00:00:00:00:03")
        .expect("the node of the chassis");
    assert_eq!(node["suggested_asset_id"], json!(b));
}

// ---------------------------------------------------------------------------------------------
// 3. Reconciliacao (S5-6, S5-7)
// ---------------------------------------------------------------------------------------------

/// O grafo final de uma organizacao, sem ids (para comparar duas ordens de chegada).
async fn shape(w: &World) -> Vec<String> {
    let mut shape: Vec<String> = w
        .links()
        .await
        .iter()
        .map(|link| {
            let [a, b] = ends(link);
            let mut pair = [format!("{}:{}", a.0, a.1), format!("{}:{}", b.0, b.1)];
            pair.sort();
            format!(
                "{}|{}|{}|{}",
                pair[0], pair[1], link["confidence"], link["state"]
            )
        })
        .collect();
    shape.sort();
    shape
}

#[tokio::test]
async fn the_order_in_which_two_reports_arrive_does_not_change_the_graph() {
    let Some(first) = world().await else { return };
    let Some(second) = world().await else { return };
    for (w, a_first) in [(&first, true), (&second, false)] {
        let (a, b) = (
            w.asset("perm-a", "10.8.0.1").await,
            w.asset("perm-b", "10.8.0.2").await,
        );
        let from_a = vec![with_address(nb("a1", "perm-b", "b1"), "10.8.0.2")];
        let from_b = vec![with_address(nb("b1", "perm-a", "a1"), "10.8.0.1")];
        if a_first {
            w.ok(&a, from_a, 20).await;
            w.ok(&b, from_b, 10).await;
        } else {
            w.ok(&b, from_b, 10).await;
            w.ok(&a, from_a, 20).await;
        }
    }
    let (one, other) = (shape(&first).await, shape(&second).await);
    assert_eq!(one, other, "the same graph whatever the order");
    assert_eq!(one.len(), 1, "{one:?}");
    assert!(
        one[0].contains("\"high\"") && one[0].contains("\"active\""),
        "{one:?}"
    );
}

#[tokio::test]
async fn a_port_that_now_sees_another_neighbor_replaces_the_old_link_only_if_the_report_is_newer_and_complete()
 {
    let Some(first) = world().await else { return };
    let Some(second) = world().await else { return };
    let Some(third) = world().await else { return };
    // Em ordem: N1 em t1, N2 em t2 (completo): o enlace de N1 vira `replaced`.
    let a = first.asset("rep-a", "10.9.0.1").await;
    first.ok(&a, vec![nb("p", "old-n", "x")], 200).await;
    first.ok(&a, vec![nb("p", "new-n", "y")], 10).await;
    // Fora de ordem: o relatorio mais novo chega primeiro, o velho chega tarde: o mesmo resultado. (O relatorio velho
    // diz 200 s, bem abaixo da tolerancia de 300 s: uma maquina lenta entre os dois nao inverte a ordem dos instantes.)
    let a2 = second.asset("rep-a", "10.9.0.1").await;
    second.ok(&a2, vec![nb("p", "new-n", "y")], 10).await;
    second.ok(&a2, vec![nb("p", "old-n", "x")], 200).await;
    for w in [&first, &second] {
        let links = w.links().await;
        assert_eq!(
            between(&links, "rep-a", "old-n")[0]["state"],
            "replaced",
            "{links:?}"
        );
        assert_eq!(
            between(&links, "rep-a", "new-n")[0]["state"],
            "active",
            "{links:?}"
        );
    }
    // Um relatorio INCOMPLETO mais novo so acrescenta: nao substitui (a tabela foi cortada).
    let a3 = third.asset("rep-a", "10.9.0.1").await;
    third.ok(&a3, vec![nb("p", "old-n", "x")], 30).await;
    assert!(matches!(
        third
            .report(&a3, vec![nb("p", "new-n", "y")], false, 10)
            .await,
        Reply::Ok { .. }
    ));
    let links = third.links().await;
    assert_eq!(
        between(&links, "rep-a", "old-n")[0]["state"],
        "active",
        "an incomplete report never replaces: {links:?}"
    );
    assert_eq!(between(&links, "rep-a", "new-n")[0]["state"], "active");
}

#[tokio::test]
async fn a_claim_about_a_port_that_its_own_asset_reports_elsewhere_is_a_conflict_that_ends_with_a_coherent_report()
 {
    let Some(w) = world().await else { return };
    let (a, x) = (
        w.asset("cf-a", "10.9.1.1").await,
        w.asset("cf-x", "10.9.1.2").await,
    );
    // (Endereco e nome de X: o reverso que X der depois confirma A por dois atributos, nao so pelo nome.)
    w.ok(
        &a,
        vec![with_address(nb("p1", "cf-x", "xq"), "10.9.1.2")],
        60,
    )
    .await;
    // O administrador liga o vizinho que A cita ao ativo X (so ele o faz aqui: nao ha o reverso).
    let node = w
        .nodes(&w.admin.token)
        .await
        .into_iter()
        .find(|n| n["kind"] == "neighbor")
        .expect("neighbor")["id"]
        .clone();
    let (status, _, body) = w
        .env
        .call(
            "POST",
            &w.url(&format!("topology/nodes/{}/bind", node.as_str().unwrap())),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"asset_id": x}),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    // X relata que a SUA porta xq ve outro equipamento: o que A diz de xq contradiz o que X diz de si.
    w.ok(&x, vec![nb("xq", "cf-c", "r")], 40).await;
    let links = w.links().await;
    assert_eq!(
        between(&links, "cf-a", "cf-x")[0]["state"],
        "conflict",
        "{links:?}"
    );
    assert_eq!(
        between(&links, "cf-x", "cf-c")[0]["state"],
        "conflict",
        "both ends of the disagreement are explicit: {links:?}"
    );
    // X passa a relatar A na xq (mais novo): o enlace com C e substituido e o de A volta a `active`.
    w.ok(
        &x,
        vec![with_address(nb("xq", "cf-a", "p1"), "10.9.1.1")],
        10,
    )
    .await;
    let links = w.links().await;
    assert_eq!(
        between(&links, "cf-x", "cf-c")[0]["state"],
        "replaced",
        "{links:?}"
    );
    let ax = between(&links, "cf-a", "cf-x");
    assert!(
        ax.iter()
            .any(|l| l["state"] == "active" && l["confidence"] == "high"),
        "{links:?}"
    );
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|(action, _)| action == "topology.conflict_opened")
    );
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|(action, _)| action == "topology.conflict_resolved")
    );
}

#[tokio::test]
async fn a_manual_link_is_never_overwritten_by_an_observation_and_a_divergence_is_an_explicit_conflict()
 {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("mn-a", "10.9.2.1").await,
        w.asset("mn-b", "10.9.2.2").await,
    );
    let (status, _, link) = w.env.call("POST", &w.url("topology/links"), Some(&w.admin.token), &[("Idempotency-Key", &key())],
        json!({"a": {"asset_id": a, "port": "p1"}, "b": {"asset_id": b, "port": "q1"}, "note": "patch panel 3"})).await;
    assert_eq!(status, 201, "{link}");
    assert_eq!(link["source"], "manual");
    assert_eq!(link["confidence"], "asserted");
    // A diz que a sua p1 ve OUTRO equipamento: diverge do manual.
    w.ok(&a, vec![nb("p1", "mn-other", "z")], 10).await;
    let links = w.links().await;
    let manual = links
        .iter()
        .find(|l| l["source"] == "manual")
        .expect("manual");
    assert_eq!(manual["state"], "conflict");
    assert_eq!(
        manual["note"], "patch panel 3",
        "the manual link is intact: only its state is explicit"
    );
    assert_eq!(manual["confidence"], "asserted");
    assert_eq!(manual["source"], "manual");
    let observed = links
        .iter()
        .find(|l| l["source"] != "manual")
        .expect("observed");
    assert_eq!(observed["state"], "conflict");
    // A observacao que CONCORDA com o manual so o corrobora: a mesma ponta, nada reescrito.
    let (status, _, _) = w
        .env
        .call(
            "GET",
            &w.url("topology/links?source=manual"),
            Some(&w.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn a_rejected_link_is_not_reopened_by_an_observation_and_the_last_observation_never_recedes()
{
    let Some(w) = world().await else { return };
    let a = w.asset("rj-a", "10.9.3.1").await;
    w.ok(&a, vec![nb("p1", "rj-n", "q")], 10).await;
    let link = w.links().await.remove(0);
    let id = link["id"].as_str().unwrap().to_owned();
    let (status, _, rejected) = w
        .env
        .call(
            "POST",
            &w.url(&format!("topology/links/{id}/resolve")),
            Some(&w.admin.token),
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{}\"", link["revision"])),
            ],
            json!({"decision": "reject", "note": "not real"}),
        )
        .await;
    assert_eq!(status, 200, "{rejected}");
    assert_eq!(rejected["state"], "rejected");
    let last_before = rejected["last_observed_at_unix_seconds"].as_i64().unwrap();
    // Uma observacao nova do mesmo enlace: registrada, mas o enlace continua rejeitado.
    w.ok(&a, vec![nb("p1", "rj-n", "q")], 0).await;
    let again = w.links().await.remove(0);
    assert_eq!(
        again["state"], "rejected",
        "an observation never reopens a rejected link"
    );
    assert!(again["last_observed_at_unix_seconds"].as_i64().unwrap() >= last_before);
    // Uma observacao MAIS VELHA chegando tarde nao faz o instante recuar.
    let newest = again["last_observed_at_unix_seconds"].as_i64().unwrap();
    w.ok(&a, vec![nb("p1", "rj-n", "q")], 100).await;
    let late = w.links().await.remove(0);
    assert_eq!(
        late["last_observed_at_unix_seconds"].as_i64().unwrap(),
        newest,
        "never recedes"
    );
    // O banco tambem: nem por SQL direto, nem como dono.
    let mut tx = w.env.owner().await;
    let refused = sqlx::query("UPDATE tarantula.topology_links SET last_observed_at=last_observed_at-interval '1 day' WHERE organization_id=$1 AND id=$2")
        .bind(&w.org).bind(&id).execute(&mut *tx).await;
    assert!(refused.is_err(), "the guard refuses a receding observation");
    drop(tx);
    // E reabrir um rejeitado e ato de pessoa: o dono sem sessao de usuario nao pode.
    let mut tx = w.env.owner().await;
    let reopened = sqlx::query(
        "UPDATE tarantula.topology_links SET state='active' WHERE organization_id=$1 AND id=$2",
    )
    .bind(&w.org)
    .bind(&id)
    .execute(&mut *tx)
    .await;
    assert!(reopened.is_err(), "only a person reopens a rejected link");
}

// ---------------------------------------------------------------------------------------------
// 4. Isolamento (S5-2, S5-3)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_same_chassis_in_two_organizations_is_two_nodes_and_nothing_crosses() {
    let Some(first) = world().await else { return };
    let Some(second) = world().await else { return };
    let (a1, a2) = (
        first.asset("iso-a", "10.10.0.1").await,
        second.asset("iso-a", "10.10.0.1").await,
    );
    first
        .ok(
            &a1,
            vec![with_chassis(nb("p1", "shared-n", "q"), "cc:00:00:00:00:01")],
            10,
        )
        .await;
    second
        .ok(
            &a2,
            vec![with_chassis(nb("p1", "shared-n", "q"), "cc:00:00:00:00:01")],
            10,
        )
        .await;
    for w in [&first, &second] {
        assert_eq!(
            w.nodes(&w.admin.token)
                .await
                .iter()
                .filter(|n| n["kind"] == "neighbor")
                .count(),
            1
        );
        assert_eq!(w.links().await.len(), 1);
    }
    // IDOR: o enlace de uma organizacao pedido pelo caminho da outra e `404`, em todas as rotas de enlace.
    let link = first.links().await.remove(0);
    let id = link["id"].as_str().unwrap();
    for (method, tail, body) in [
        ("GET", format!("topology/links/{id}"), Value::Null),
        (
            "PATCH",
            format!("topology/links/{id}"),
            json!({"note": "x"}),
        ),
        ("DELETE", format!("topology/links/{id}"), Value::Null),
        (
            "POST",
            format!("topology/links/{id}/resolve"),
            json!({"decision": "reject"}),
        ),
    ] {
        let (status, _, _) = second
            .env
            .call(
                method,
                &second.url(&tail),
                Some(&second.admin.token),
                &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
                body,
            )
            .await;
        assert_eq!(status, 404, "{method} {tail}");
    }
    // Controle positivo: no caminho da dona, a mesma leitura passa.
    assert_eq!(
        first
            .get(&first.admin.token, &format!("topology/links/{id}"))
            .await
            .0,
        200
    );
    // Um no de uma organizacao nao e ponta de enlace da outra.
    let foreign_node = first.nodes(&first.admin.token).await[0]["id"].clone();
    let (status, _, _) = second.env.call("POST", &second.url("topology/links"), Some(&second.admin.token), &[("Idempotency-Key", &key())],
        json!({"a": {"node_id": foreign_node, "port": "p"}, "b": {"asset_id": a2, "port": "q"}})).await;
    assert_eq!(status, 404, "a node of another organization is not an end");
}

#[tokio::test]
async fn row_level_security_hides_the_rows_of_another_organization_from_the_runtime_and_from_the_owner()
 {
    let Some(first) = world().await else { return };
    let Some(second) = world().await else { return };
    let a = first.asset("rls-a", "10.10.1.1").await;
    first.ok(&a, vec![nb("p1", "rls-n", "q")], 10).await;
    for table in [
        "topology_nodes",
        "topology_links",
        "topology_observations",
        "topology_settings",
    ] {
        // Como o RUNTIME, no contexto da outra organizacao.
        let mut tx = second
            .env
            .runtime_tx(&second.admin, false, &second.org)
            .await;
        let seen: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM tarantula.{table} WHERE organization_id=$1"
        )))
        .bind(&first.org)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
        assert_eq!(
            seen, 0,
            "{table}: the runtime of another organization sees nothing"
        );
        // Como o DONO do schema (FORCE RLS), no contexto da outra organizacao e sem o contexto global.
        let mut tx = second.env.db.migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&second.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        let seen: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM tarantula.{table} WHERE organization_id=$1"
        )))
        .bind(&first.org)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
        assert_eq!(seen, 0, "{table}: the owner is bound by the policy too");
        // Controle positivo: no contexto da dona, as linhas aparecem.
        let mut tx = first.env.runtime_tx(&first.admin, false, &first.org).await;
        let own: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM tarantula.{table} WHERE organization_id=$1"
        )))
        .bind(&first.org)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
        assert!(own > 0, "{table}: the owner organization sees its rows");
    }
    // Escrever na outra organizacao e recusado pela politica (WITH CHECK).
    let mut tx = second
        .env
        .runtime_tx(&second.admin, false, &second.org)
        .await;
    let forged = sqlx::query("INSERT INTO tarantula.topology_nodes(organization_id,kind,chassis_id,chassis_subtype,name,name_key) VALUES ($1,'neighbor','dd:00:00:00:00:01','mac_address','x','x')")
        .bind(&first.org).execute(&mut *tx).await;
    assert!(forged.is_err());
    // O runtime nao apaga nem reescreve historico.
    let mut tx = first.env.runtime_tx(&first.admin, false, &first.org).await;
    assert!(
        sqlx::query("DELETE FROM tarantula.topology_observations WHERE organization_id=$1")
            .bind(&first.org)
            .execute(&mut *tx)
            .await
            .is_err()
    );
    let mut tx = first.env.runtime_tx(&first.admin, false, &first.org).await;
    assert!(sqlx::query("UPDATE tarantula.topology_observations SET complete=NOT complete WHERE organization_id=$1").bind(&first.org).execute(&mut *tx).await.is_err());
    // Nem o dono (gatilho) nem TRUNCATE.
    let mut tx = first.env.owner().await;
    assert!(
        sqlx::query("DELETE FROM tarantula.topology_observations WHERE organization_id=$1")
            .bind(&first.org)
            .execute(&mut *tx)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("TRUNCATE tarantula.topology_observations")
            .execute(&first.env.db.migration)
            .await
            .is_err(),
        "TRUNCATE of the history is refused"
    );
    assert!(
        sqlx::query("TRUNCATE tarantula.topology_links CASCADE")
            .execute(&first.env.db.migration)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_report_is_only_the_report_of_its_own_job_asset_and_attempt() {
    let Some(w) = world().await else { return };
    let (mine, other) = (
        w.asset("own-a", "10.10.2.1").await,
        w.asset("own-b", "10.10.2.2").await,
    );
    // O relatorio do job de `mine` que diz ser de `other` (ou de uma tentativa que nao e a do job) e recusado.
    for (asset, report_id_suffix) in [(other.clone(), "1"), (mine.clone(), "7")] {
        let (job, offer) = w.start(&mine).await;
        let payload = Report {
            asset_id: asset,
            report_id: format!("{job}:{report_id_suffix}"),
            job_id: job.clone(),
            observed_at_unix_seconds: common::now() as i64,
            source: "snmp_lldp_mib".into(),
            complete: true,
            neighbors: vec![nb("p1", "forged", "q")],
        }
        .encode();
        assert_eq!(
            w.finish(&job, &offer, Some(&payload)).await,
            Reply::Rejected
        );
    }
    assert_eq!(
        w.count("SELECT count(*) FROM tarantula.topology_links WHERE organization_id=$1")
            .await,
        0,
        "nothing was written"
    );
    // O relatorio de OUTRA organizacao no job desta: o ativo nem existe aqui.
    let Some(stranger) = world().await else {
        return;
    };
    let foreign_asset = stranger.asset("own-c", "10.10.2.3").await;
    let (job, offer) = w.start(&mine).await;
    let payload = Report {
        asset_id: foreign_asset,
        report_id: format!("{job}:1"),
        job_id: job.clone(),
        observed_at_unix_seconds: common::now() as i64,
        source: "snmp_lldp_mib".into(),
        complete: true,
        neighbors: vec![nb("p1", "forged", "q")],
    }
    .encode();
    assert_eq!(
        w.finish(&job, &offer, Some(&payload)).await,
        Reply::Rejected
    );
    assert_eq!(
        stranger
            .count("SELECT count(*) FROM tarantula.topology_nodes WHERE organization_id=$1")
            .await,
        0
    );
    // Controle positivo: o relatorio certo, do job, do ativo e da tentativa, e aceito.
    w.ok(&mine, vec![nb("p1", "real", "q")], 5).await;
    assert_eq!(w.links().await.len(), 1);
    // A recusa deixa rastro (so o codigo e o ativo do JOB, nunca o que o vizinho disse).
    let audit = w.audit_actions().await;
    let refused: Vec<&Value> = audit
        .iter()
        .filter(|(action, _)| action == "topology.ingest_failed")
        .map(|(_, d)| d)
        .collect();
    assert!(
        refused.len() >= 3 && refused.iter().all(|d| d["asset_id"] == json!(mine)),
        "{refused:?}"
    );
    // O codigo e o da causa (o relatorio nao e do job), nao o de uma regra do banco.
    assert!(
        refused
            .iter()
            .all(|d| d["refusal_code"] == "report_not_the_jobs"),
        "{refused:?}"
    );
    assert!(
        !audit.iter().any(|(_, d)| d.to_string().contains("forged")),
        "no neighbor content in the audit"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. Limites: recusam, nao cortam (S5-9, S5-15)
// ---------------------------------------------------------------------------------------------

fn chassis_n(n: usize) -> String {
    format!("ee:{:02x}:{:02x}:00:00:01", n / 256, n % 256)
}

#[tokio::test]
async fn the_ninth_unbound_neighbor_on_one_port_is_refused_visibly_and_the_rest_of_the_report_is_kept()
 {
    let Some(w) = world().await else { return };
    let a = w.asset("cap-a", "10.11.0.1").await;
    // 8 vizinhos na mesma porta (o teto) mais 1 na porta ao lado, e o 9o na primeira porta.
    let mut neighbors: Vec<Neighbor> = (0..8)
        .map(|n| with_chassis(nb("p1", &format!("ok-{n}"), "q"), &chassis_n(n)))
        .collect();
    neighbors.push(with_chassis(nb("p2", "other-port", "q"), &chassis_n(100)));
    neighbors.push(with_chassis(nb("p1", "ninth", "q"), &chassis_n(8)));
    w.ok(&a, neighbors, 5).await;
    let nodes = w.nodes(&w.admin.token).await;
    let names: Vec<&str> = nodes.iter().filter_map(|n| n["name"].as_str()).collect();
    assert!(
        names.contains(&"ok-7") && names.contains(&"other-port"),
        "the 8th and the next port are kept"
    );
    assert!(
        !names.contains(&"ninth"),
        "the 9th on the same port is refused, not stored"
    );
    let audit = w.audit_actions().await;
    let failure = audit
        .iter()
        .find(|(action, _)| action == "topology.ingest_failed")
        .expect("the refusal is visible");
    assert_eq!(failure.1["refusal_code"], "neighbor_node_limit");
    assert_eq!(failure.1["count"], 1);
    // O que ja e conhecido NAO e recusado de novo (a associacao existe): relatar o 1o outra vez passa.
    w.ok(
        &a,
        vec![with_chassis(nb("p1", "ok-0", "q"), &chassis_n(0))],
        3,
    )
    .await;
    assert_eq!(
        w.nodes(&w.admin.token)
            .await
            .iter()
            .filter(|n| n["kind"] == "neighbor")
            .count(),
        9
    );
}

#[tokio::test]
async fn the_two_hundred_fifty_seventh_unbound_neighbor_of_one_asset_is_refused() {
    let Some(w) = world().await else { return };
    let a = w.asset("cap-b", "10.11.1.1").await;
    // 32 portas x 8 vizinhos = 256 (o teto por ativo); a 33a porta ja nao cabe.
    let mut neighbors = Vec::new();
    for n in 0..256 {
        neighbors.push(with_chassis(
            nb(&format!("p{}", n / 8), &format!("n{n}"), "q"),
            &chassis_n(n),
        ));
    }
    w.ok(&a, neighbors, 5).await;
    assert_eq!(
        w.count("SELECT count(*) FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='neighbor'").await,
        256
    );
    w.ok(
        &a,
        vec![with_chassis(nb("p99", "n256", "q"), &chassis_n(256))],
        3,
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='neighbor'").await,
        256,
        "the 257th is refused"
    );
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|(action, d)| action == "topology.ingest_failed"
                && d["refusal_code"] == "neighbor_node_limit")
    );
}

#[tokio::test]
async fn a_report_over_the_ceilings_fails_visibly_and_writes_nothing() {
    let Some(w) = world().await else { return };
    let a = w.asset("big-a", "10.11.2.1").await;
    // 513 vizinhos: recusado inteiro (nunca cortado em 512).
    let many: Vec<Neighbor> = (0..513)
        .map(|n| with_chassis(nb(&format!("p{n}"), "x", "q"), &chassis_n(n)))
        .collect();
    assert_eq!(w.report(&a, many, true, 5).await, Reply::Rejected);
    assert_eq!(w.count("SELECT count(*) FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='neighbor'").await, 0);
    // 128 KiB: o payload acima do teto e recusado antes do JSON.
    let (job, offer) = w.start(&a).await;
    let mut payload = neighbors::REPORT_PREFIX.to_vec();
    payload.resize(neighbors::MAX_REPORT_BYTES + 1, b' ');
    assert_eq!(
        w.finish(&job, &offer, Some(&payload)).await,
        Reply::Rejected
    );
    let audit = w.audit_actions().await;
    let codes: Vec<&str> = audit
        .iter()
        .filter(|(action, _)| action == "topology.ingest_failed")
        .filter_map(|(_, d)| d["refusal_code"].as_str())
        .collect();
    assert!(
        codes.contains(&"neighbors_over_limit") && codes.contains(&"report_too_large"),
        "{codes:?}"
    );
    // Controle positivo: 512 passa.
    let at: Vec<Neighbor> = (0..512)
        .map(|n| with_chassis(nb(&format!("p{}", n / 8), "x", "q"), &chassis_n(n)))
        .collect();
    assert!(
        matches!(w.report(&a, at, true, 5).await, Reply::Ok { .. }),
        "512 neighbors are accepted (the unbound-node ceilings count apart)"
    );
}

#[tokio::test]
async fn hostile_neighbor_content_is_data_controls_are_removed_and_the_vocabulary_is_closed() {
    let Some(w) = world().await else { return };
    let a = w.asset("host-a", "10.11.3.1").await;
    // `<script>` e controle: aceito como TEXTO (o controle sai).
    let mut hostile = nb("p1", "<script>alert(1)</script>\u{1b}[31m", "q");
    hostile.remote_port_desc = Some("a\nb".into());
    w.ok(&a, vec![hostile], 5).await;
    let nodes = w.nodes(&w.admin.token).await;
    let name = nodes.iter().find(|n| n["kind"] == "neighbor").unwrap()["name"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        name, "<script>alert(1)</script>[31m",
        "the control is gone and the rest is only text"
    );
    // 10 KiB, MAC malformado, subtipo desconhecido, campo extra: cada um recusa o relatorio inteiro.
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "10 KiB name",
            Box::new(|n| n.remote_sysname = Some("n".repeat(10 * 1024))),
        ),
        (
            "malformed MAC",
            Box::new(|n| {
                n.remote_chassis_id = Some("AA-BB".into());
                n.remote_chassis_subtype = Some("mac_address".into());
            }),
        ),
        (
            "unknown subtype",
            Box::new(|n| {
                n.remote_chassis_id = Some("x".into());
                n.remote_chassis_subtype = Some("telepathy".into());
            }),
        ),
        (
            "unknown capability",
            Box::new(|n| n.capabilities = vec!["toaster".into()]),
        ),
    ];
    for (label, mutate) in cases {
        let mut neighbor = nb("p1", "fine", "q");
        mutate(&mut neighbor);
        assert_eq!(
            w.report(&a, vec![neighbor], true, 5).await,
            Reply::Rejected,
            "{label}"
        );
    }
    let (job, offer) = w.start(&a).await;
    let mut value = serde_json::to_value(Report {
        asset_id: a.clone(),
        report_id: format!("{job}:{}", offer.attempt),
        job_id: job.clone(),
        observed_at_unix_seconds: common::now() as i64,
        source: "snmp_lldp_mib".into(),
        complete: true,
        neighbors: vec![nb("p1", "fine", "q")],
    })
    .unwrap();
    value["neighbors"][0]["command"] = "reload".into();
    let mut payload = neighbors::REPORT_PREFIX.to_vec();
    payload.extend_from_slice(value.to_string().as_bytes());
    assert_eq!(
        w.finish(&job, &offer, Some(&payload)).await,
        Reply::Rejected,
        "an unknown field refuses the report"
    );
}

#[tokio::test]
async fn a_neighbor_node_unseen_past_the_retention_and_without_a_live_link_is_purged_and_the_others_stay()
 {
    let Some(w) = world().await else { return };
    let a = w.asset("purge-a", "10.11.4.1").await;
    w.ok(
        &a,
        vec![
            with_chassis(nb("p1", "gone", "q"), &chassis_n(1)),
            with_chassis(nb("p2", "kept-live", "q"), &chassis_n(2)),
            with_chassis(nb("p3", "kept-recent", "q"), &chassis_n(3)),
        ],
        20,
    )
    .await;
    // `gone` e `kept-live` nao sao vistos ha 100 dias; so `gone` perdeu o enlace vivo (substituido por outro vizinho).
    w.ok(
        &a,
        vec![with_chassis(nb("p1", "newcomer", "q"), &chassis_n(4))],
        5,
    )
    .await;
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.topology_nodes SET last_seen_at=clock_timestamp()-interval '100 days' WHERE organization_id=$1 AND name IN ('gone','kept-live')")
        .bind(&w.org).execute(&mut *tx).await.expect("age");
    tx.commit().await.expect("commit");
    // O proximo relatorio purga (cada no no seu ponto de salvamento).
    w.ok(
        &a,
        vec![with_chassis(nb("p3", "kept-recent", "q"), &chassis_n(3))],
        1,
    )
    .await;
    let names: Vec<String> = w
        .nodes(&w.admin.token)
        .await
        .iter()
        .filter_map(|n| n["name"].as_str().map(str::to_owned))
        .collect();
    assert!(!names.contains(&"gone".to_owned()), "purged: {names:?}");
    assert!(
        names.contains(&"kept-live".to_owned()),
        "a live link keeps its node"
    );
    assert!(names.contains(&"kept-recent".to_owned()) && names.contains(&"newcomer".to_owned()));
    assert_eq!(w.count("SELECT count(*) FROM tarantula.topology_links l WHERE l.organization_id=$1 AND NOT EXISTS (SELECT 1 FROM tarantula.topology_nodes n WHERE n.organization_id=l.organization_id AND n.id=l.node_a)").await, 0);
}

// ---------------------------------------------------------------------------------------------
// 6. Grafo limitado e paginacao (S5-9); obsolescencia e tempo (S5-8)
// ---------------------------------------------------------------------------------------------

/// `count` nos vizinhos e `count - 1` enlaces manuais em cadeia, inseridos de uma vez (so para medir o limite).
async fn bulk_nodes(w: &World, count: i32) {
    let mut tx = w.env.owner_as(&w.admin.id).await;
    sqlx::query("INSERT INTO tarantula.topology_nodes(id,organization_id,kind,chassis_id,chassis_subtype,name,name_key) SELECT $1||'-bulk-'||lpad(i::text,5,'0'),$1,'neighbor','bulk'||i,'local','bulk'||i,'bulk'||i FROM generate_series(1,$2) AS i")
        .bind(&w.org).bind(count).execute(&mut *tx).await.expect("nodes");
    sqlx::query("INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,confidence,created_by) SELECT $1,$1||'-bulk-'||lpad(i::text,5,'0'),'',$1||'-bulk-'||lpad((i+1)::text,5,'0'),'','manual','asserted',$3 FROM generate_series(1,$2-1) AS i")
        .bind(&w.org).bind(count).bind(&w.admin.id).execute(&mut *tx).await.expect("links");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn the_graph_returns_at_most_five_hundred_nodes_groups_above_three_hundred_and_never_cuts_in_silence()
 {
    let Some(w) = world().await else { return };
    bulk_nodes(&w, 300).await;
    let (status, small) = w.get(&w.admin.token, "topology/graph").await;
    assert_eq!(status, 200);
    assert_eq!(small["grouped"], false, "300 nodes are drawn");
    assert_eq!(small["nodes"].as_array().unwrap().len(), 300);
    assert_eq!(small["truncated"], false);
    // 301: so os agrupamentos por site (contagens), e `expand` traz o site.
    bulk_extra(&w, 301).await;
    let (_, grouped) = w.get(&w.admin.token, "topology/graph").await;
    assert_eq!(grouped["grouped"], true);
    assert_eq!(grouped["nodes"].as_array().unwrap().len(), 0);
    assert_eq!(grouped["clusters"][0]["unmanaged_nodes"], 301);
    let (_, expanded) = w
        .get(&w.admin.token, "topology/graph?expand=unassigned")
        .await;
    assert_eq!(expanded["nodes"].as_array().unwrap().len(), 301);
    assert_eq!(expanded["truncated"], false);
    // 500 cabem; 501 nao: 500 nos, `truncated`, e os enlaces que sairam sao contados.
    for n in 302..=500 {
        bulk_extra(&w, n).await;
    }
    let (_, five_hundred) = w
        .get(&w.admin.token, "topology/graph?expand=unassigned")
        .await;
    assert_eq!(five_hundred["nodes"].as_array().unwrap().len(), 500);
    assert_eq!(five_hundred["truncated"], false);
    bulk_extra(&w, 501).await;
    let (_, over) = w
        .get(&w.admin.token, "topology/graph?expand=unassigned")
        .await;
    assert_eq!(over["nodes"].as_array().unwrap().len(), 500);
    assert_eq!(over["truncated"], true);
    assert_eq!(over["omitted_nodes"], 1);
    assert!(
        over["omitted_links"].as_i64().unwrap() >= 1,
        "the links that went with it are counted: {}",
        over["omitted_links"]
    );
    assert!(
        over.get("utilization").is_none() && over["links"][0].get("utilization").is_none(),
        "P-52: no utilization anywhere"
    );
}

/// Mais um no (o `n`-esimo) ligado ao anterior.
async fn bulk_extra(w: &World, n: i32) {
    let mut tx = w.env.owner_as(&w.admin.id).await;
    let id = format!("{}-bulk-{n:05}", w.org);
    if n > 300 {
        sqlx::query("INSERT INTO tarantula.topology_nodes(id,organization_id,kind,chassis_id,chassis_subtype,name,name_key) VALUES ($2,$1,'neighbor',$3,'local',$3,$3) ON CONFLICT DO NOTHING")
            .bind(&w.org).bind(&id).bind(format!("bulk{n}")).execute(&mut *tx).await.expect("node");
        sqlx::query("INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,confidence,created_by) VALUES ($1,$2,'',$3,'','manual','asserted',$4) ON CONFLICT DO NOTHING")
            .bind(&w.org).bind(format!("{}-bulk-{:05}", w.org, n - 1)).bind(&id).bind(&w.admin.id).execute(&mut *tx).await.expect("link");
    }
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn the_links_are_paginated_by_cursor_and_the_graph_answers_not_modified_for_its_own_etag() {
    let Some(w) = world().await else { return };
    bulk_nodes(&w, 12).await;
    let (status, page) = w.get(&w.admin.token, "topology/links?limit=5").await;
    assert_eq!(status, 200);
    assert_eq!(page["data"].as_array().unwrap().len(), 5);
    let cursor = page["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let (_, second) = w
        .get(
            &w.admin.token,
            &format!("topology/links?limit=5&cursor={cursor}"),
        )
        .await;
    let first_ids: Vec<&Value> = page["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| &l["id"])
        .collect();
    assert!(
        second["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|l| !first_ids.contains(&&l["id"])),
        "no repeated row"
    );
    let (_, third) = w
        .get(
            &w.admin.token,
            &format!(
                "topology/links?limit=5&cursor={}",
                second["next_cursor"].as_str().unwrap()
            ),
        )
        .await;
    assert_eq!(
        third["data"].as_array().unwrap().len(),
        1,
        "11 links in 5 + 5 + 1"
    );
    assert_eq!(third["next_cursor"], Value::Null);
    let (_, headers, _) = w
        .env
        .call(
            "GET",
            &w.url("topology/graph"),
            Some(&w.admin.token),
            &[],
            Value::Null,
        )
        .await;
    let etag = headers
        .get("ETag")
        .and_then(|v| v.to_str().ok())
        .expect("etag")
        .to_owned();
    let (status, _, _) = w
        .env
        .call(
            "GET",
            &w.url("topology/graph"),
            Some(&w.admin.token),
            &[("If-None-Match", &etag)],
            Value::Null,
        )
        .await;
    assert_eq!(status, 304);
    // Muda o grafo: o ETag deixa de valer.
    let a = w.asset("etag-a", "10.12.0.1").await;
    w.ok(&a, vec![nb("p1", "etag-n", "q")], 5).await;
    let (status, _, _) = w
        .env
        .call(
            "GET",
            &w.url("topology/graph"),
            Some(&w.admin.token),
            &[("If-None-Match", &etag)],
            Value::Null,
        )
        .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn an_observed_link_turns_obsolete_by_the_injected_clock_a_manual_one_never_does_and_the_agent_clock_does_not_rejuvenate()
 {
    let Some(w) = world().await else { return };
    let a = w.asset("age-a", "10.12.1.1").await;
    let (b, c) = (
        w.asset("age-b", "10.12.1.2").await,
        w.asset("age-c", "10.12.1.3").await,
    );
    w.ok(&a, vec![nb("p1", "age-n", "q")], 5).await;
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"a": {"asset_id": b, "port": "x"}, "b": {"asset_id": c, "port": "y"}}),
        )
        .await;
    assert_eq!(status, 201);
    // O AGENT diz ter coletado daqui a um dia (relogio adiantado): o instante central o limita a chegada.
    w.ok(&b, vec![nb("z", "future-n", "q")], -86_400).await;
    let mut tx = w.env.owner().await;
    let future: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.topology_observations WHERE organization_id=$1 AND observed_at>clock_timestamp()")
        .bind(&w.org).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(future, 0, "no observation is in the future (DEC-036)");
    drop(tx);
    // Relogio injetado: +73 h (acima das 72 h padrao).
    let clock = TestClock::at(common::now() as i64);
    let app = w.env.app_with_clock(&clock);
    let fetch = |app: axum::Router, tail: String, token: String| async move {
        let request = common::request("GET", &tail, Some(&token), &[], Value::Null);
        common::send(&app, request).await
    };
    let graph = |app: axum::Router, query: &str| {
        fetch(
            app,
            w.url(&format!("topology/graph{query}")),
            w.admin.token.clone(),
        )
    };
    let (_, fresh, body) = graph(app.clone(), "").await;
    let _ = fresh;
    assert_eq!(
        body["links"].as_array().unwrap().len(),
        3,
        "nothing is obsolete yet: {body}"
    );
    clock.set(common::now() as i64 + 73 * 3600);
    let (_, _, body) = graph(app.clone(), "").await;
    let names: Vec<&str> = body["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["source"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["manual"],
        "only the manual link is still drawn: {body}"
    );
    let (_, _, with_stale) = graph(app.clone(), "?include_stale=true").await;
    assert_eq!(with_stale["links"].as_array().unwrap().len(), 3);
    assert!(
        with_stale["links"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["stale"] == true)
            .count()
            == 2
    );
    // 100 dias depois o manual continua sem envelhecer.
    clock.set(common::now() as i64 + 100 * 86_400);
    let (_, _, later) = graph(app.clone(), "?include_stale=true").await;
    assert!(
        later["links"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["source"] == "manual")
            .all(|l| l["stale"] == false)
    );
    // A janela e configuravel por organizacao: 30 dias valem, 31 nao.
    let (_, headers, settings) = w
        .env
        .call(
            "GET",
            &w.url("topology-settings"),
            Some(&w.admin.token),
            &[],
            Value::Null,
        )
        .await;
    let etag = headers
        .get("ETag")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert_eq!(settings["stale_after_seconds"], 259_200);
    let (status, _, _) = w
        .env
        .call(
            "PUT",
            &w.url("topology-settings"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key()), ("If-Match", &etag)],
            json!({"stale_after_seconds": 2_592_001}),
        )
        .await;
    assert_eq!(status, 400);
    let (status, _, saved) = w
        .env
        .call(
            "PUT",
            &w.url("topology-settings"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key()), ("If-Match", &etag)],
            json!({"stale_after_seconds": 2_592_000}),
        )
        .await;
    assert_eq!(status, 200, "{saved}");
}

// ---------------------------------------------------------------------------------------------
// 7. Leitor (S5-14) e papeis
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_reader_sees_an_unmanaged_neighbor_without_address_and_chassis_and_an_administrator_sees_it_whole()
 {
    let Some(w) = world().await else { return };
    let a = w.asset("rd-a", "10.13.0.1").await;
    w.ok(
        &a,
        vec![with_address(
            with_chassis(nb("p1", "rd-n", "q"), "ff:00:00:00:00:01"),
            "10.13.9.9",
        )],
        5,
    )
    .await;
    for (token, sees) in [
        (&w.admin.token, true),
        (&w.operator.token, true),
        (&w.reader.token, false),
    ] {
        let nodes = w.nodes(token).await;
        let node = nodes
            .iter()
            .find(|n| n["kind"] == "neighbor")
            .expect("neighbor");
        assert_eq!(node["name"], "rd-n", "the name is visible to every member");
        assert_eq!(node["mgmt_address"] == json!("10.13.9.9"), sees);
        assert_eq!(node["chassis_id"] == json!("ff:00:00:00:00:01"), sees);
        let (_, graph) = w.get(token, "topology/graph").await;
        let in_graph = graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["kind"] == "neighbor")
            .unwrap();
        assert_eq!(
            in_graph["mgmt_address"].is_null(),
            !sees,
            "the graph hides it from a reader as well"
        );
        let link_id = w.links().await[0]["id"].as_str().unwrap().to_owned();
        let (_, detail) = w.get(token, &format!("topology/links/{link_id}")).await;
        assert_eq!(
            detail["observations"][0]["remote_mgmt_address"].is_null(),
            !sees,
            "and so do the observations"
        );
    }
    // O Leitor le (a capacidade `topology.read` e de todos) mas nao gerencia.
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.reader.token),
            &[("Idempotency-Key", &key())],
            json!({"a": {"asset_id": a}, "b": {"asset_id": a, "port": "z"}}),
        )
        .await;
    assert_eq!(status, 403);
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.operator.token),
            &[("Idempotency-Key", &key())],
            json!({"a": {"asset_id": a}, "b": {"asset_id": a, "port": "z"}}),
        )
        .await;
    assert_eq!(status, 403, "a manual link is the administrator's");
}

// ---------------------------------------------------------------------------------------------
// 8. refresh (S5-10, S5-16)
// ---------------------------------------------------------------------------------------------

async fn refresh(w: &World, token: &str, body: Value) -> (axum::http::StatusCode, Value) {
    let (status, _, body) = w
        .env
        .call(
            "POST",
            &w.url("topology/refresh"),
            Some(token),
            &[("Idempotency-Key", &key())],
            body,
        )
        .await;
    (status, body)
}

fn reasons(body: &Value) -> Vec<(String, String)> {
    body["refused"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|r| {
                    (
                        r["asset_id"].as_str().unwrap().to_owned(),
                        r["reason"].as_str().unwrap().to_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn refresh_decides_per_asset_by_grant_by_the_negotiated_minor_and_by_what_is_running() {
    let Some(w) = world().await else { return };
    let (one, two) = (
        w.asset("rf-1", "10.14.0.1").await,
        w.asset("rf-2", "10.14.0.2").await,
    );
    let model = hex(&w.model);
    let both = json!({"model_sha256": model, "asset_ids": [one, two]});
    // O AGENT negociou so o minor 4: nenhum job nasce (o minor e lido do que ele negociou ao pedir trabalho).
    dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 4)
        .await
        .expect("poll of an outdated AGENT");
    grant_collection(
        &w.env,
        &w.org,
        &w.operator.id,
        &w.admin.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    let (status, body) = refresh(&w, &w.operator.token, both.clone()).await;
    assert_eq!(status, 409, "{body}");
    assert!(
        reasons(&body)
            .iter()
            .all(|(_, reason)| reason == "agent_outdated"),
        "{body}"
    );
    assert_eq!(w.count("SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND kind='neighbors.collect'").await, 0);
    // Com o minor 5 (controle positivo): aceito, um job por ativo.
    dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 5)
        .await
        .expect("poll of a 1.5 AGENT");
    let (status, accepted) = refresh(&w, &w.operator.token, both.clone()).await;
    assert_eq!(status, 202, "{accepted}");
    assert_eq!(accepted["accepted"].as_array().unwrap().len(), 2);
    assert_eq!(w.count("SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND kind='neighbors.collect'").await, 2);
    // Segundo pedido: ja ha coleta aberta, nada some em silencio.
    let (status, again) = refresh(&w, &w.operator.token, both.clone()).await;
    assert_eq!(status, 409);
    assert!(
        reasons(&again)
            .iter()
            .all(|(_, reason)| reason == "already_running"),
        "{again}"
    );
    // O job de vizinhos entregue ao AGENT e o job que o pedido criou, com o tipo e o fluxo do modelo.
    let offers =
        dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 5)
            .await
            .unwrap();
    assert_eq!(offers.len(), 2);
    assert!(
        offers
            .iter()
            .all(|o| o.kind == "neighbors.collect" && o.flow == "nb")
    );
}

#[tokio::test]
async fn refresh_needs_a_grant_that_covers_each_asset_for_every_role_and_answers_partially() {
    let Some(w) = world().await else { return };
    let (covered, other) = (
        w.asset("gr-1", "10.14.1.1").await,
        w.asset("gr-2", "10.14.1.2").await,
    );
    dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 5)
        .await
        .expect("poll");
    let model = hex(&w.model);
    let both = json!({"model_sha256": model, "asset_ids": [covered, other]});
    // Administrador da organizacao SEM grant de nenhum escopo (DEC-126 #4): o portao da organizacao o recusa.
    let (status, body) = refresh(&w, &w.admin.token, both.clone()).await;
    assert_eq!(status, 403, "{body}");
    // Leitor: o portao da organizacao.
    assert_eq!(refresh(&w, &w.reader.token, both.clone()).await.0, 403);
    // Operador com o grant de UM ativo: aceito e recusado coerentes.
    grant_collection(
        &w.env,
        &w.org,
        &w.operator.id,
        &w.admin.id,
        GrantScope::Asset(covered.clone()),
        3600,
    )
    .await;
    // Um grant de OUTRO ativo passa o portao e nao cobre este: nada entra, `409` com o motivo por ativo.
    let (status, body) = refresh(
        &w,
        &w.operator.token,
        json!({"model_sha256": hex(&w.model), "asset_ids": [other]}),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(
        reasons(&body),
        vec![(other.clone(), "not_authorized".to_owned())]
    );
    let (status, partial) = refresh(&w, &w.operator.token, both.clone()).await;
    assert_eq!(status, 202, "{partial}");
    assert_eq!(partial["accepted"].as_array().unwrap().len(), 1);
    assert_eq!(partial["accepted"][0]["asset_id"], json!(covered));
    assert_eq!(
        reasons(&partial),
        vec![(other.clone(), "not_authorized".to_owned())]
    );
    // O id de outra organizacao nao e distinguido de um sem grant (sem oraculo).
    let Some(stranger) = world().await else {
        return;
    };
    let foreign = stranger.asset("gr-x", "10.14.1.9").await;
    let (_, body) = refresh(
        &w,
        &w.operator.token,
        json!({"model_sha256": hex(&w.model), "asset_ids": [foreign]}),
    )
    .await;
    assert_eq!(reasons(&body), vec![(foreign, "not_authorized".to_owned())]);
    // A validade do grant e o prazo do job: nunca depois dele.
    let until: f64 = w.count("SELECT floor(extract(epoch from authorized_until) - extract(epoch from accepted_at))::bigint FROM tarantula.jobs WHERE organization_id=$1 AND kind='neighbors.collect' LIMIT 1").await as f64;
    assert!(until > 3000.0 && until <= 3600.0, "{until}");
}

#[tokio::test]
async fn refresh_refuses_an_asset_nobody_serves_and_a_model_without_the_neighbors_flow() {
    let Some(w) = world().await else { return };
    let served = w.asset("sv-1", "10.14.2.1").await;
    let unserved = w.env.asset_with_ip(&w.org).await;
    dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 5)
        .await
        .expect("poll");
    grant_collection(
        &w.env,
        &w.org,
        &w.operator.id,
        &w.admin.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    let (status, body) = refresh(
        &w,
        &w.operator.token,
        json!({"model_sha256": hex(&w.model), "asset_ids": [served, unserved]}),
    )
    .await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(
        reasons(&body),
        vec![(unserved.clone(), "not_served".to_owned())]
    );
    // Um modelo publicado sem fluxo de vizinhos: nenhum ativo e coletado, `model_without_neighbors`.
    let other = w.asset("sv-2", "10.14.2.2").await;
    let plain = publish(&w.env, &collection_support::model_document("ssh")).await;
    let (status, body) = refresh(
        &w,
        &w.operator.token,
        json!({"model_sha256": hex(&plain), "asset_ids": [other]}),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(
        reasons(&body),
        vec![(other, "model_without_neighbors".to_owned())]
    );
    // O modelo que nao existe e `422`, o corpo invalido `400`, e sem sessao `401` antes de tudo.
    assert_eq!(
        refresh(
            &w,
            &w.operator.token,
            json!({"model_sha256": "ab".repeat(32), "asset_ids": [served]})
        )
        .await
        .0,
        422
    );
    assert_eq!(
        refresh(
            &w,
            &w.operator.token,
            json!({"model_sha256": "x", "asset_ids": []})
        )
        .await
        .0,
        400
    );
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/refresh"),
            None,
            &[("Idempotency-Key", &key())],
            json!({"model_sha256": hex(&w.model), "asset_ids": [served]}),
        )
        .await;
    assert_eq!(status, 401);
}

/// A token de servico do operador (como a rotina da conta o emitiria: so o hash e guardado), com o escopo `collection.run`.
async fn service_token(w: &World, owner: &Person) -> String {
    service_token_with(w, owner, "operator", &["collection.run"]).await
}

async fn service_token_with(w: &World, owner: &Person, role: &str, scopes: &[&str]) -> String {
    let raw = org_fixture::random_bytes(32);
    let value = format!("tsa_{}", hex(&raw));
    let mut tx = w.env.owner_as(&w.admin.id).await;
    let account: String = sqlx::query_scalar("INSERT INTO tarantula.service_accounts(organization_id,name,role,scopes,owner_user_id,created_by) VALUES ($1,$2,$3,$4::text[],$5,$6) RETURNING id")
        .bind(&w.org)
        .bind(format!("acct-{}", common::random_hex()))
        .bind(role)
        .bind(scopes)
        .bind(&owner.id)
        .bind(&w.admin.id)
        .fetch_one(&mut *tx)
        .await
        .expect("account");
    sqlx::query("INSERT INTO tarantula.service_account_tokens(organization_id,service_account_id,token_hash,hint,created_by,expires_at) VALUES ($1,$2,$3,'0000',$4,clock_timestamp()+interval '2 hours')")
        .bind(&w.org)
        .bind(&account)
        .bind(sha(&raw).as_slice())
        .bind(&w.admin.id)
        .execute(&mut *tx)
        .await
        .expect("token");
    tx.commit().await.expect("commit token");
    value
}

#[tokio::test]
async fn a_token_of_topology_read_reads_the_topology_by_the_role_of_its_account_and_cannot_manage_it()
 {
    let Some(w) = world().await else { return };
    let a = w.asset("tr-a", "10.18.0.1").await;
    w.ok(
        &a,
        vec![with_address(
            with_chassis(nb("p1", "tr-n", "q"), &chassis_n(5)),
            "10.18.9.9",
        )],
        5,
    )
    .await;
    // As contas tem o dono administrador (o token age como ele, restrito pelo papel da CONTA e pelo escopo).
    let reader = service_token_with(&w, &w.admin, "reader", &["topology.read"]).await;
    let operator = service_token_with(&w, &w.admin, "operator", &["topology.read"]).await;
    for (token, sees) in [(&operator, true), (&reader, false)] {
        let nodes = w.nodes(token).await;
        let node = nodes
            .iter()
            .find(|n| n["kind"] == "neighbor")
            .expect("neighbor");
        assert_eq!(node["name"], "tr-n");
        assert_eq!(
            node["mgmt_address"] == json!("10.18.9.9"),
            sees,
            "the role of the ACCOUNT decides what is seen"
        );
        assert_eq!(w.get(token, "topology/graph").await.0, 200);
        assert_eq!(w.get(token, &format!("assets/{a}/neighbors")).await.0, 200);
    }
    // Sem o escopo o token nao le; com o escopo nao gerencia (o escopo `topology_link.manage` nem existe para token).
    let without = service_token_with(&w, &w.admin, "reader", &["asset.read"]).await;
    assert_eq!(w.get(&without, "topology/graph").await.0, 403);
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&operator),
            &[("Idempotency-Key", &key())],
            json!({"a": {"asset_id": a, "port": "x"}, "b": {"asset_id": a, "port": "y"}}),
        )
        .await;
    assert_eq!(status, 403, "managing the topology stays human");
    let (status, _, _) = w
        .env
        .call(
            "GET",
            &w.url("topology-settings"),
            Some(&operator),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn a_service_token_refreshes_only_what_the_grant_of_its_owner_covers_and_a_token_without_that_grant_gets_nothing()
 {
    let Some(w) = world().await else { return };
    let (covered, other) = (
        w.asset("tk-1", "10.14.3.1").await,
        w.asset("tk-2", "10.14.3.2").await,
    );
    let (human_covered, human_other) = (
        w.asset("tk-3", "10.14.3.3").await,
        w.asset("tk-4", "10.14.3.4").await,
    );
    dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 5)
        .await
        .expect("poll");
    let owner = w
        .env
        .person(
            "tk-owner-granted",
            Some((&w.org, "organization_administrator")),
        )
        .await;
    grant_collection(
        &w.env,
        &w.org,
        &owner.id,
        &w.admin.id,
        GrantScope::Asset(covered.clone()),
        3600,
    )
    .await;
    grant_collection(
        &w.env,
        &w.org,
        &owner.id,
        &w.admin.id,
        GrantScope::Asset(human_covered.clone()),
        3600,
    )
    .await;
    let token = service_token(&w, &owner).await;
    // O token age como o dono: o ativo coberto entra, o que o grant do dono nao cobre e `not_authorized`.
    let (status, body) = refresh(
        &w,
        &token,
        json!({"model_sha256": hex(&w.model), "asset_ids": [covered, other]}),
    )
    .await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["accepted"].as_array().unwrap().len(), 1);
    assert_eq!(
        reasons(&body),
        vec![(other.clone(), "not_authorized".to_owned())]
    );
    // Controle positivo: a sessao humana do mesmo operador decide o mesmo.
    let (status, human) = refresh(
        &w,
        &owner.token,
        json!({"model_sha256": hex(&w.model), "asset_ids": [human_covered, human_other]}),
    )
    .await;
    assert_eq!(status, 202, "{human}");
    assert_eq!(human["accepted"].as_array().unwrap().len(), 1);
    assert_eq!(reasons(&human).len(), 1);
    // Um token cujo dono NAO tem grant nenhum (o escopo do token nao da poder que o dono nao tem): o portao o recusa.
    let ungranted_owner = w
        .env
        .person(
            "tk-owner-bare",
            Some((&w.org, "organization_administrator")),
        )
        .await;
    let weak = service_token(&w, &ungranted_owner).await;
    let (status, body) = refresh(
        &w,
        &weak,
        json!({"model_sha256": hex(&w.model), "asset_ids": [other]}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
}

#[tokio::test]
async fn the_queue_of_neighbors_jobs_of_an_outdated_agent_does_not_hide_the_established_job_behind_it()
 {
    let Some(w) = world().await else { return };
    // 17 jobs de vizinhos (mais que as 16 linhas de um poll) mais velhos que um job de coleta de configuracao.
    let mut neighbors_jobs = Vec::new();
    for n in 0..17 {
        let asset = w.asset(&format!("hide-{n}"), "10.15.0.1").await;
        neighbors_jobs.push(w.accept(&asset).await);
    }
    let config_asset = w.asset("hide-config", "10.15.0.2").await;
    let config_job = {
        let mut tx = w.env.runtime_tx(&w.operator, false, &w.org).await;
        let collection: String = sqlx::query_scalar("INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id")
            .bind(&w.org).bind(&w.operator.id).bind(w.model.as_slice()).fetch_one(&mut *tx).await.unwrap();
        let payload = json!({"model_sha256": hex(&w.model), "flow": "nb", "transport": "snmp", "asset_id": config_asset});
        let id: String = sqlx::query_scalar("INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until) VALUES ($1,'config.collect',$2,$3,$4,$5,to_timestamp($6::double precision)) RETURNING id")
            .bind(&w.org).bind(&payload).bind(&w.operator.id).bind(&config_asset).bind(&collection).bind(common::now() as f64 + 3600.0).fetch_one(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        id
    };
    let offers =
        dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 4)
            .await
            .unwrap();
    assert_eq!(offers.len(), 1, "{offers:?}");
    assert_eq!(
        offers[0].job_id, config_job,
        "the established job is handed out"
    );
    assert!(neighbors_jobs.iter().all(|job| *job != offers[0].job_id));
    // O AGENT de minor 5 recebe os de vizinhos (controle positivo), ate a capacidade do poll.
    let offers =
        dispatch::poll_negotiated(&w.env.db.runtime, &w.config, &w.session(), &w.org, 8, 5)
            .await
            .unwrap();
    assert_eq!(offers.len(), 8);
    assert!(offers.iter().all(|o| o.kind == "neighbors.collect"));
}

// ---------------------------------------------------------------------------------------------
// 9. Enlace manual, vinculo manual e auditoria
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn manual_links_are_audited_idempotent_conflict_free_by_key_and_only_the_manual_one_is_removed()
 {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("ml-a", "10.16.0.1").await,
        w.asset("ml-b", "10.16.0.2").await,
    );
    let body = json!({"a": {"asset_id": a, "port": "p1"}, "b": {"asset_id": b, "port": "q1"}, "note": "x"});
    let idem = key();
    let (status, _, created) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &idem)],
            body.clone(),
        )
        .await;
    assert_eq!(status, 201, "{created}");
    // A mesma chave e o mesmo corpo devolvem o mesmo recibo; o par B-A e o mesmo registro (ordem canonica).
    let (status, _, replayed) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &idem)],
            body.clone(),
        )
        .await;
    assert_eq!(status, 201);
    assert_eq!(replayed["id"], created["id"]);
    let swapped = json!({"a": {"asset_id": b, "port": "q1"}, "b": {"asset_id": a, "port": "p1"}});
    let (status, _, dup) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key())],
            swapped,
        )
        .await;
    assert_eq!(status, 409, "B-A is the same link as A-B: {dup}");
    // Nota (If-Match) e remocao; um observado nao se apaga.
    let id = created["id"].as_str().unwrap();
    let revision = format!("\"{}\"", created["revision"]);
    let (status, _, patched) = w
        .env
        .call(
            "PATCH",
            &w.url(&format!("topology/links/{id}")),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key()), ("If-Match", &revision)],
            json!({"note": "new note"}),
        )
        .await;
    assert_eq!(status, 200, "{patched}");
    let (status, _, _) = w
        .env
        .call(
            "PATCH",
            &w.url(&format!("topology/links/{id}")),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key()), ("If-Match", &revision)],
            json!({"note": "stale"}),
        )
        .await;
    assert_eq!(status, 412, "the old revision is refused");
    let current = format!("\"{}\"", patched["revision"]);
    let (status, _, removed) = w
        .env
        .call(
            "DELETE",
            &w.url(&format!("topology/links/{id}")),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key()), ("If-Match", &current)],
            Value::Null,
        )
        .await;
    assert_eq!(status, 200, "{removed}");
    assert_eq!(removed["state"], "removed");
    w.ok(&a, vec![nb("z", "ml-obs", "y")], 5).await;
    let observed = w
        .links()
        .await
        .into_iter()
        .find(|l| l["source"] != "manual")
        .unwrap();
    let (status, _, _) = w
        .env
        .call(
            "DELETE",
            &w.url(&format!(
                "topology/links/{}",
                observed["id"].as_str().unwrap()
            )),
            Some(&w.admin.token),
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{}\"", observed["revision"])),
            ],
            Value::Null,
        )
        .await;
    assert_eq!(status, 409, "only a manual link is removed");
    let audit = w.audit_actions().await;
    let actions: Vec<&str> = audit.iter().map(|(action, _)| action.as_str()).collect();
    for wanted in [
        "topology.link_created",
        "topology.link_updated",
        "topology.link_removed",
    ] {
        assert!(actions.contains(&wanted), "{wanted} in {actions:?}");
    }
}

#[tokio::test]
async fn the_audit_of_topology_carries_ids_and_counts_never_a_neighbor_name_or_port() {
    let Some(w) = world().await else { return };
    let a = w.asset("au-a", "10.16.1.1").await;
    w.ok(
        &a,
        vec![with_chassis(
            nb("secret-port-7", "secret-name-xyz", "secret-remote"),
            &chassis_n(7),
        )],
        5,
    )
    .await;
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"a": {"asset_id": a, "port": "m1"}, "b": {"asset_id": a, "port": "m2"}}),
        )
        .await;
    assert_eq!(status, 201);
    // O endpoint de leitura da auditoria so mostra as chaves permitidas (DETAIL_KEYS); o corpo bruto nao tem o conteudo.
    let raw = w.audit_actions().await;
    assert!(
        raw.iter()
            .any(|(action, _)| action.starts_with("topology."))
    );
    assert!(!raw.iter().any(|(_, details)| {
        let text = details.to_string();
        text.contains("secret-name-xyz")
            || text.contains("secret-port-7")
            || text.contains("secret-remote")
    }));
    let (status, shown) = w.get(&w.admin.token, "audit-events?limit=100").await;
    assert_eq!(status, 200, "{shown}");
    assert!(!shown.to_string().contains("secret-name-xyz"));
    assert!(shown.to_string().contains("topology.link_created"));
}

#[tokio::test]
async fn the_neighbors_of_an_asset_and_its_last_refresh_and_no_other_organization_reads_them() {
    let Some(w) = world().await else { return };
    let a = w.asset("nbr-a", "10.17.0.1").await;
    let (status, empty) = w
        .get(&w.reader.token, &format!("assets/{a}/neighbors"))
        .await;
    assert_eq!(status, 200);
    assert_eq!(empty["last_refresh_at_unix_seconds"], Value::Null);
    w.ok(
        &a,
        vec![with_chassis(nb("p1", "nbr-n", "q"), &chassis_n(9))],
        5,
    )
    .await;
    let (_, listed) = w
        .get(&w.reader.token, &format!("assets/{a}/neighbors"))
        .await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
    assert_eq!(listed["data"][0]["port"], "p1");
    assert_eq!(listed["data"][0]["peer"]["name"], "nbr-n");
    assert!(listed["last_refresh_at_unix_seconds"].as_i64().is_some());
    let Some(stranger) = world().await else {
        return;
    };
    let (status, _) = stranger
        .get(&stranger.admin.token, &format!("assets/{a}/neighbors"))
        .await;
    assert_eq!(
        status, 404,
        "an asset of another organization does not exist here"
    );
}

#[tokio::test]
async fn the_answers_follow_the_order_401_404_403_400_on_every_read_and_every_mutation() {
    let Some(w) = world().await else { return };
    let stranger_organization = "no-such-organization";
    let reads = [
        "topology/graph",
        "topology/links",
        "topology/nodes",
        "topology-settings",
    ];
    for tail in reads {
        // 401 antes de tudo; organizacao inexistente 404 (nao 403, nao 400); controle positivo na propria.
        let (status, _, _) = w
            .env
            .call("GET", &w.url(tail), None, &[], Value::Null)
            .await;
        assert_eq!(status, 401, "{tail}");
        let foreign = format!("/api/v1/organizations/{stranger_organization}/{tail}");
        let (status, _, _) = w
            .env
            .call("GET", &foreign, Some(&w.admin.token), &[], Value::Null)
            .await;
        assert_eq!(status, 404, "{tail}");
    }
    // O que o Leitor nao pode e `403` ANTES de o corpo ser lido: um corpo invalido nao muda a resposta.
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.reader.token),
            &[("Idempotency-Key", &key())],
            json!({"a": 1}),
        )
        .await;
    assert_eq!(status, 403);
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"a": 1}),
        )
        .await;
    assert_eq!(status, 400, "an administrator with an invalid body: 400");
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &w.url("topology/links"),
            None,
            &[("Idempotency-Key", &key())],
            json!({"a": 1}),
        )
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn the_routines_refuse_a_caller_outside_the_organization_of_the_context_and_the_public_cannot_run_them()
 {
    let Some(w) = world().await else { return };
    let Some(other) = world().await else { return };
    let calls: [(&str, &str); 7] = [
        (
            "SELECT tarantula.record_agent_protocol_minor($1,1::bigint,$2,5)",
            "agent",
        ),
        (
            "SELECT count(*) FROM tarantula.neighbors_dispatch_candidates($1,1::bigint,$2,8,5,5)",
            "agent",
        ),
        (
            "SELECT count(*) FROM tarantula.neighbors_refresh_targets($2,ARRAY[]::text[])",
            "none",
        ),
        ("SELECT tarantula.topology_purge_node($2,'x',90)", "none"),
        (
            "SELECT count(*) FROM tarantula.topology_evidence($2,'x')",
            "none",
        ),
        (
            "SELECT count(*) FROM tarantula.topology_nodes_like_asset($2,'x')",
            "none",
        ),
        (
            "SELECT tarantula.topology_reverse_confirmed($2,'x','y',100)",
            "none",
        ),
    ];
    for (sql, _) in calls {
        // O contexto e o da OUTRA organizacao; o pedido nomeia a desta.
        let mut tx = other.env.runtime_tx(&other.admin, false, &other.org).await;
        let refused = sqlx::query(sql)
            .bind(&w.agent)
            .bind(&w.org)
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert_eq!(
            refused
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref(),
            Some("PTA20"),
            "{sql}"
        );
    }
    // Ninguem alem do runtime executa: `REVOKE ... FROM PUBLIC`.
    let public: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace, LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE n.nspname='tarantula' AND p.proname = ANY($1) AND a.grantee = 0")
        .bind(vec!["record_agent_protocol_minor", "neighbors_dispatch_candidates", "neighbors_refresh_targets", "topology_purge_node", "topology_evidence", "topology_nodes_like_asset", "topology_reverse_confirmed"])
        .fetch_one(&w.env.db.migration)
        .await
        .unwrap();
    assert_eq!(
        public, 0,
        "no routine of the topology is executable by PUBLIC"
    );
    // O minor negociado e dado do SERVER: o runtime nao le nem escreve a tabela, so a rotina.
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    assert!(
        sqlx::query("SELECT * FROM tarantula.agent_protocol_minor")
            .fetch_all(&mut *tx)
            .await
            .is_err()
    );
    drop(tx);
    // A rotina de outro AGENT (sessao que nao e a do AGENT da organizacao) tambem e recusada: PTA01.
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let stranger_agent = org_fixture::random_bytes(16);
    let refused = sqlx::query("SELECT tarantula.record_agent_protocol_minor($1,1::bigint,$2,5)")
        .bind(&stranger_agent)
        .bind(&w.org)
        .execute(&mut *tx)
        .await
        .expect_err("an agent that is not bound to the organization");
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("PTA01")
    );
    drop(tx);
    // Controle positivo: o AGENT da organizacao, na propria organizacao, grava.
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    sqlx::query("SELECT tarantula.record_agent_protocol_minor($1,1::bigint,$2,5)")
        .bind(&w.agent)
        .bind(&w.org)
        .execute(&mut *tx)
        .await
        .expect("the bound agent records its minor");
}

// ---------------------------------------------------------------------------------------------
// Revisao do Senior (migracao 0421): A2 recusa persistente, A3 teto por citacao, A4 agrupamento, A5 chave do nome,
// A6 ETag, A7 codigo da recusa
// ---------------------------------------------------------------------------------------------

async fn node_action(w: &World, node: &str, verb: &str, body: Value) -> axum::http::StatusCode {
    let (status, _, answer) = w
        .env
        .call(
            "POST",
            &w.url(&format!("topology/nodes/{node}/{verb}")),
            Some(&w.admin.token),
            &[("Idempotency-Key", &key())],
            body,
        )
        .await;
    assert!(status.is_success(), "{verb}: {status} {answer}");
    status
}

/// Algum enlace vivo que sai da porta `port` do ativo `asset` e chega a um no vizinho (nao gerenciado).
fn faces_a_neighbor(links: &[Value], asset: &str, port: &str) -> bool {
    live(links).iter().any(|link| {
        [("a", "b"), ("b", "a")].iter().any(|(mine, other)| {
            link[mine]["asset_id"] == json!(asset)
                && link[mine]["port"] == port
                && link[other]["kind"] == "neighbor"
        })
    })
}

#[tokio::test]
async fn a_binding_a_person_undid_is_not_made_again_by_evidence_and_its_links_go_back_to_the_neighbor()
 {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("ub-a", "10.7.3.1").await,
        w.asset("ub-b", "10.7.3.2").await,
    );
    let from_a = || vec![with_address(nb("a1", "ub-b", "b1"), "10.7.3.2")];
    let from_b = || vec![with_address(nb("b1", "ub-a", "a1"), "10.7.3.1")];
    w.ok(&a, from_a(), 30).await;
    w.ok(&b, from_b(), 20).await;
    let nodes = w.nodes(&w.admin.token).await;
    let node = nodes
        .iter()
        .find(|n| n["bound_asset_id"] == json!(b))
        .expect("the evidence bound the neighbor to B")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        live(&w.links().await)
            .iter()
            .any(|l| l["confidence"] == "high"),
        "the pair is high before the person undoes the binding"
    );
    // A pessoa desfaz: o no volta a ser vizinho, o enlace de A volta a ele e nada continua `high`.
    node_action(&w, &node, "unbind", Value::Null).await;
    let nodes = w.nodes(&w.admin.token).await;
    let freed = nodes.iter().find(|n| n["id"] == json!(node)).unwrap();
    assert_eq!(freed["bound_asset_id"], Value::Null);
    assert_eq!(freed["suggested_asset_id"], Value::Null);
    let links = w.links().await;
    assert!(
        faces_a_neighbor(&links, &a, "a1"),
        "the claim of A about a1 is back on the neighbor node, not on B: {links:?}"
    );
    assert!(links.iter().all(|l| l["confidence"] != "high"), "{links:?}");
    // A coleta seguinte dos dois traz a MESMA evidencia (endereco, nome e o reverso): o vinculo nao volta.
    w.ok(&a, from_a(), 10).await;
    w.ok(&b, from_b(), 5).await;
    let nodes = w.nodes(&w.admin.token).await;
    let freed = nodes.iter().find(|n| n["id"] == json!(node)).unwrap();
    assert_eq!(
        freed["bound_asset_id"],
        Value::Null,
        "the refusal of the person is persistent: {nodes:?}"
    );
    assert_eq!(
        freed["suggested_asset_id"],
        Value::Null,
        "not even a suggestion"
    );
    let links = w.links().await;
    assert!(faces_a_neighbor(&links, &a, "a1"), "{links:?}");
    assert!(links.iter().all(|l| l["confidence"] != "high"), "{links:?}");
    // Controle positivo: a mesma pessoa pode vincular de novo (a recusa vale contra a evidencia, nao contra a pessoa).
    node_action(&w, &node, "bind", json!({"asset_id": b})).await;
    let nodes = w.nodes(&w.admin.token).await;
    let again = nodes.iter().find(|n| n["id"] == json!(node)).unwrap();
    assert_eq!(again["bound_asset_id"], json!(b));
    assert_eq!(again["bound_by"], "manual");
}

#[tokio::test]
async fn a_neighbor_that_rotates_its_name_on_one_port_hits_the_ceiling_by_what_the_reporter_cited_not_by_live_links()
 {
    let Some(w) = world().await else { return };
    let a = w.asset("rot-a", "10.11.5.1").await;
    // Cada relatorio completo troca o vizinho da porta p1: so UM enlace fica vivo, mas oito nos ja foram citados.
    for n in 0..8 {
        w.ok(
            &a,
            vec![nb("p1", &format!("rot-{n}"), "q")],
            100 - i64::from(n),
        )
        .await;
    }
    assert_eq!(
        w.nodes(&w.admin.token)
            .await
            .iter()
            .filter(|n| n["kind"] == "neighbor")
            .count(),
        8
    );
    w.ok(&a, vec![nb("p1", "rot-8", "q")], 1).await;
    let nodes = w.nodes(&w.admin.token).await;
    assert!(
        nodes.iter().all(|n| n["name"] != "rot-8"),
        "the ninth name on the same port is refused although only one link is alive: {nodes:?}"
    );
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|(action, d)| action == "topology.ingest_failed"
                && d["refusal_code"] == "neighbor_node_limit")
    );
    // Controle: outra porta do mesmo ativo ainda cabe (o teto e por porta).
    w.ok(&a, vec![nb("p2", "rot-other", "q")], 1).await;
    assert!(
        w.nodes(&w.admin.token)
            .await
            .iter()
            .any(|n| n["name"] == "rot-other")
    );
}

#[tokio::test]
async fn the_purge_goes_on_in_batches_until_nothing_due_is_left() {
    let Some(w) = world().await else { return };
    let a = w.asset("purge-b", "10.11.6.1").await;
    w.ok(&a, vec![nb("p1", "live", "q")], 5).await;
    // 450 nos vizinhos sem enlace, nao vistos ha 100 dias (mais que dois lotes).
    let mut tx = w.env.owner().await;
    sqlx::query("INSERT INTO tarantula.topology_nodes(organization_id,kind,chassis_id,chassis_subtype,name,name_key,last_seen_at) SELECT $1,'neighbor','old'||i,'local','old'||i,'old'||i,clock_timestamp()-interval '100 days' FROM generate_series(1,450) AS i")
        .bind(&w.org).execute(&mut *tx).await.expect("old nodes");
    tx.commit().await.expect("commit");
    w.ok(&a, vec![nb("p1", "live", "q")], 1).await;
    assert_eq!(
        w.count("SELECT count(*) FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='neighbor' AND name LIKE 'old%'")
            .await,
        0,
        "one report purges everything that is due, not one batch of it"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='neighbor' AND name='live'")
            .await,
        1,
        "the live neighbor stays"
    );
}

#[tokio::test]
async fn the_clusters_of_a_graph_of_thousands_of_nodes_count_every_node_by_kind() {
    let Some(w) = world().await else { return };
    bulk_nodes(&w, 3000).await;
    let a = w.asset("big-g", "10.12.2.1").await;
    w.ok(&a, vec![nb("p1", "big-n", "q")], 5).await;
    let (status, graph) = w.get(&w.admin.token, "topology/graph").await;
    assert_eq!(status, 200, "{graph}");
    assert_eq!(graph["grouped"], true);
    let clusters = graph["clusters"].as_array().unwrap();
    let managed: i64 = clusters
        .iter()
        .map(|c| c["managed_nodes"].as_i64().unwrap())
        .sum();
    let unmanaged: i64 = clusters
        .iter()
        .map(|c| c["unmanaged_nodes"].as_i64().unwrap())
        .sum();
    assert_eq!(
        (managed, unmanaged),
        (1, 3001),
        "every node is counted once, by kind: {clusters:?}"
    );
}

#[tokio::test]
async fn the_key_of_a_name_is_the_one_lowercase_of_the_database_so_a_final_sigma_is_one_node() {
    let Some(w) = world().await else { return };
    let a = w.asset("sig-a", "10.12.3.1").await;
    // O `to_lowercase` do Rust poe o sigma final (`ς`) e o `lower()` do banco nem sempre: duas chaves para o mesmo nome.
    for age in [20, 10] {
        w.ok(&a, vec![nb("p1", "ΟΔΥΣΣΕΥΣ", "q")], age).await;
    }
    let neighbors: Vec<Value> = w
        .nodes(&w.admin.token)
        .await
        .into_iter()
        .filter(|n| n["kind"] == "neighbor")
        .collect();
    assert_eq!(
        neighbors.len(),
        1,
        "the same name is the same node: {neighbors:?}"
    );
}

#[tokio::test]
async fn the_graph_etag_changes_when_a_high_link_decays_with_the_clock_and_nothing_else_changed() {
    let Some(w) = world().await else { return };
    let (a, b) = (
        w.asset("dec-a", "10.12.4.1").await,
        w.asset("dec-b", "10.12.4.2").await,
    );
    w.ok(
        &a,
        vec![with_address(nb("a1", "dec-b", "b1"), "10.12.4.2")],
        30,
    )
    .await;
    w.ok(
        &b,
        vec![with_address(nb("b1", "dec-a", "a1"), "10.12.4.1")],
        20,
    )
    .await;
    // A ponta de A e de ha 71 h (a de B e de agora): o enlace nao e obsoleto, mas a confianca vence com o relogio.
    let mut tx = w.env.owner().await;
    sqlx::query("SELECT set_config('tarantula.topology_rebind','on',true)")
        .execute(&mut *tx)
        .await
        .expect("mark");
    let aged = sqlx::query("UPDATE tarantula.topology_links SET observed_by_a=observed_by_a-interval '71 hours' WHERE organization_id=$1 AND confidence='high'")
        .bind(&w.org)
        .execute(&mut *tx)
        .await
        .expect("age one end")
        .rows_affected();
    tx.commit().await.expect("commit");
    assert_eq!(aged, 1, "one high link");
    let real = common::now() as i64;
    let clock = TestClock::at(real);
    let app = w.env.app_with_clock(&clock);
    let graph = |headers: Vec<(&'static str, String)>| {
        let app = app.clone();
        let url = w.url("topology/graph");
        let token = w.admin.token.clone();
        async move {
            let headers: Vec<(&str, &str)> =
                headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
            common::send(
                &app,
                common::request("GET", &url, Some(&token), &headers, Value::Null),
            )
            .await
        }
    };
    // Agora: a ponta de 71 h ainda esta dentro das 72 h (o enlace e `high`).
    let (status, headers, body) = graph(vec![]).await;
    assert_eq!(status, 200);
    assert_eq!(body["links"][0]["confidence"], "high", "{body}");
    let etag = headers
        .get("ETag")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    let (status, _, _) = graph(vec![("If-None-Match", etag.clone())]).await;
    assert_eq!(status, 304, "nothing changed: the same tag answers 304");
    // Duas horas depois: a ponta de 73 h venceu, a leitura mostra `medium` e a etiqueta antiga nao vale mais.
    clock.set(real + 2 * 3600);
    let (status, _, body) = graph(vec![("If-None-Match", etag)]).await;
    assert_eq!(status, 200, "the decayed link must not be answered 304");
    assert_eq!(body["links"][0]["confidence"], "medium", "{body}");
}

#[tokio::test]
async fn a_report_the_database_refuses_is_audited_with_its_real_code() {
    let Some(w) = world().await else { return };
    let a = w.asset("grd-a", "10.12.5.1").await;
    // Uma regra do banco que o relatorio nao pode conhecer: um gatilho temporario SO desta organizacao recusa a
    // observacao (23514), depois do parser e das conferencias do job.
    let suffix: String = w.org.chars().filter(char::is_ascii_alphanumeric).collect();
    let trigger = format!("zz_refuse_{suffix}");
    let mut tx = w.env.owner().await;
    sqlx::query("CREATE OR REPLACE FUNCTION tarantula.zz_topology_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test' USING ERRCODE = '23514'; END $$")
        .execute(&mut *tx).await.expect("function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER {trigger} BEFORE INSERT ON tarantula.topology_observations FOR EACH ROW WHEN (NEW.organization_id = '{}') EXECUTE FUNCTION tarantula.zz_topology_refuse()",
        w.org.replace('\'', "")
    )))
    .execute(&mut *tx).await.expect("trigger");
    tx.commit().await.expect("commit");
    assert_eq!(
        w.report(&a, vec![nb("p1", "x", "q")], true, 5).await,
        Reply::Rejected
    );
    let mut tx = w.env.owner().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER {trigger} ON tarantula.topology_observations"
    )))
    .execute(&mut *tx)
    .await
    .expect("drop");
    tx.commit().await.expect("commit");
    let audit = w.audit_actions().await;
    let codes: Vec<&str> = audit
        .iter()
        .filter(|(action, _)| action == "topology.ingest_failed")
        .filter_map(|(_, d)| d["refusal_code"].as_str())
        .collect();
    assert_eq!(
        codes,
        vec!["topology_guard"],
        "the real cause, not 'report of another job'"
    );
    // Controle: sem o gatilho o mesmo relatorio e aceito.
    w.ok(&a, vec![nb("p1", "x", "q")], 3).await;
}
