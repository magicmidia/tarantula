//! 07-T8 (PERF): regressão de CUSTO das leituras quentes do caminho da sessão do AGENT, numa base com volume. Um teste de
//! comportamento não vê o problema (o resultado é o mesmo), então estes leem o plano ou as linhas tocadas.
//!   * `the_status_schedules_of_an_agent_...` (0540): a leitura por AGENT das agendas de status usa o índice e não varre a
//!     tabela; o controle positivo remove o índice (numa transação revertida) e o plano vira varredura sequencial.
//!   * `the_collection_schedule_package_...` (0541): `collection_schedule_entries` lê as linhas do AGENT e dos ativos dele,
//!     não as da organização inteira (instrumento: as linhas tocadas de `agent_status_schedules` na transação); o controle
//!     positivo roda a eleição da 0300 (a organização inteira) e o instrumento a enxerga.
//!   * `the_election_...` (0541): a eleição nova dá o mesmo AGENT que a da 0300 em estados variados (identidade e vínculo
//!     revogados, agenda vencida e revogada, vários AGENTs no mesmo ativo).

mod collection_support;
mod common;
mod org_fixture;

use collection_support::publish_model;
use org_fixture::Env;
use serde_json::Value;

/// AGENTs na base de volume; cinco agendas cada (como a frota da carga): 15 000 linhas bastam para o planejador preferir o índice.
const AGENTS: i64 = 3_000;
const SCHEDULES_PER_AGENT: i64 = 5;

type Tx = sqlx::Transaction<'static, sqlx::Postgres>;

/// Os testes rodam em série: o controle do primeiro faz `DROP INDEX` (bloqueio exclusivo, revertido) e o `ANALYZE` dos outros dois
/// travaria com ele (deadlock entre as próprias transações do arquivo).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug)]
struct Scan {
    node: String,
    relation: Option<String>,
    index: Option<String>,
}

fn collect(plan: &Value, scans: &mut Vec<Scan>) {
    let text = |key: &str| plan.get(key).and_then(Value::as_str).map(str::to_owned);
    // Um `Bitmap Heap Scan` leva a relação; o índice está no `Bitmap Index Scan` filho.
    if let (Some(node), relation, index) =
        (text("Node Type"), text("Relation Name"), text("Index Name"))
        && (relation.is_some() || index.is_some())
    {
        scans.push(Scan {
            node,
            relation,
            index,
        });
    }
    for child in plan
        .get("Plans")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        collect(child, scans);
    }
}

/// Os acessos a tabela do plano de `sql`, como o dono do esquema em contexto global (o contexto da rotina SECURITY DEFINER).
async fn plan_of(tx: &mut Tx, sql: &str) -> Vec<Scan> {
    let plan: Value =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN (FORMAT JSON) {sql}")))
            .fetch_one(&mut **tx)
            .await
            .expect("explain");
    let mut scans = Vec::new();
    collect(&plan[0]["Plan"], &mut scans);
    scans
}

fn reads_table(scans: &[Scan], node: &str) -> bool {
    scans
        .iter()
        .any(|scan| scan.node == node && scan.relation.as_deref() == Some("agent_status_schedules"))
}

struct Volume {
    org: String,
    user: String,
    agent_hex: String,
}

/// Dentro de `tx` (revertida pelo teste: o volume não fica no banco compartilhado), uma organização com `AGENTS` AGENTs
/// vinculados, 5 ativos e 5 agendas de status por AGENT, inseridos em massa como o dono, e as estatísticas atualizadas.
async fn volume(env: &Env, tx: &mut Tx, user: &str) -> Volume {
    let org = env.org("plan").await;
    let tag = common::random_hex();
    sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) SELECT decode(md5($1||g::text),'hex'), decode(md5($1||'c'||g::text)||md5($1||'d'||g::text),'hex') FROM generate_series(1,$2::int) g")
        .bind(&tag)
        .bind(AGENTS)
        .execute(&mut **tx)
        .await
        .expect("agents");
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) SELECT decode(md5($1||g::text),'hex'), $3 FROM generate_series(1,$2::int) g")
        .bind(&tag)
        .bind(AGENTS)
        .bind(&org)
        .execute(&mut **tx)
        .await
        .expect("bindings");
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags) SELECT $1, 'qp'||g||'.example.net', 'qp'||g, 'active', '192.0.2.7', '[\"qp\"]'::jsonb FROM generate_series(1,$2::int) g")
        .bind(&org)
        .bind(AGENTS * SCHEDULES_PER_AGENT)
        .execute(&mut **tx)
        .await
        .expect("assets");
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) SELECT $2||'-'||a.rn, a.organization_id, decode(md5($2||(((a.rn-1)/$4::int)+1)::text),'hex'), a.id, 443, 60, clock_timestamp()+interval '1 minute', clock_timestamp()+interval '30 days', 2000, $3 FROM (SELECT id, organization_id, row_number() OVER (ORDER BY id) rn FROM tarantula.assets WHERE organization_id=$1) a")
        .bind(&org)
        .bind(&tag)
        .bind(user)
        .bind(SCHEDULES_PER_AGENT as i32)
        .execute(&mut **tx)
        .await
        .expect("schedules");
    for table in VOLUME_TABLES {
        sqlx::query(sqlx::AssertSqlSafe(format!("ANALYZE tarantula.{table}")))
            .execute(&mut **tx)
            .await
            .expect("analyze");
    }
    let agent: Vec<u8> = sqlx::query_scalar("SELECT decode(md5($1||'1'),'hex')")
        .bind(&tag)
        .fetch_one(&mut **tx)
        .await
        .expect("agent id");
    Volume {
        org,
        user: user.to_owned(),
        agent_hex: agent.iter().map(|byte| format!("{byte:02x}")).collect(),
    }
}

const VOLUME_TABLES: [&str; 4] = [
    "agent_identities",
    "agent_organization_bindings",
    "assets",
    "agent_status_schedules",
];

/// `ANALYZE` grava `pg_class.reltuples/relpages` no lugar, fora da transação: o `ROLLBACK` do teste desfaz as linhas mas deixa
/// a estatística do volume (15 000 agendas) no banco compartilhado e distorce os planos das suítes seguintes. Refaz o `ANALYZE`
/// com as tabelas já sem o volume e prova que a estatística voltou ao tamanho real.
async fn restore_statistics(env: &Env) {
    let mut tx = env.owner().await;
    for table in VOLUME_TABLES {
        sqlx::query(sqlx::AssertSqlSafe(format!("ANALYZE tarantula.{table}")))
            .execute(&mut *tx)
            .await
            .expect("analyze after rollback");
        let (estimated, actual): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT (SELECT reltuples::bigint FROM pg_class WHERE oid = 'tarantula.{table}'::regclass), (SELECT count(*) FROM tarantula.{table})")))
            .fetch_one(&mut *tx)
            .await
            .expect("statistics");
        assert!(
            estimated <= actual + actual / 10 + 100,
            "{table}: the statistics still describe the rolled-back volume ({estimated} estimated, {actual} real)"
        );
    }
    tx.commit().await.expect("commit the statistics");
}

/// A leitura de `assigned_agent_status_schedules` (0021/0027): todas as agendas do AGENT na organização, ativas ou não.
fn schedules_of_agent(volume: &Volume) -> String {
    format!(
        "SELECT schedule.schedule_id FROM tarantula.agent_status_schedules schedule WHERE schedule.agent_instance_id = decode('{}','hex') AND schedule.organization_id = ANY(ARRAY['{}'])",
        volume.agent_hex, volume.org
    )
}

#[tokio::test]
async fn the_status_schedules_of_an_agent_are_read_through_the_index_not_by_scanning_the_table() {
    let _serial = SERIAL.lock().await;
    let Some(env) = Env::new().await else { return };
    let user = common::insert_user(
        &env.db.migration,
        &format!("plan-{}", common::random_hex()),
        true,
    )
    .await;
    let mut tx = env.owner_as(&user).await;
    let volume = volume(&env, &mut tx, &user).await;
    let sql = schedules_of_agent(&volume);

    // O índice da 0540 serve a leitura; nenhum acesso varre a tabela.
    let scans = plan_of(&mut tx, &sql).await;
    assert!(
        !reads_table(&scans, "Seq Scan")
            && scans
                .iter()
                .any(|scan| scan.index.as_deref() == Some("agent_status_schedules_by_agent")),
        "a leitura por AGENT deve usar agent_status_schedules_by_agent: {scans:?}"
    );

    // Controle positivo: sem o índice (DDL dentro da transação) o mesmo plano é varredura sequencial; o teste acima sabe falhar.
    sqlx::query("DROP INDEX tarantula.agent_status_schedules_by_agent")
        .execute(&mut *tx)
        .await
        .expect("drop index in a transaction");
    let without = plan_of(&mut tx, &sql).await;
    assert!(
        reads_table(&without, "Seq Scan"),
        "sem o índice a leitura deveria varrer a tabela: {without:?}"
    );
    tx.rollback()
        .await
        .expect("rollback leaves no volume and keeps the index");
    restore_statistics(&env).await;
}

/// Uma agenda de coleta (`config`, pausada: não pede a autorização de quem a criou) da organização que mira os ativos com a etiqueta `qp`.
async fn collection_schedule(tx: &mut Tx, org: &str, user: &str, model: &[u8; 32]) {
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,'config',$2) RETURNING id")
        .bind(org)
        .bind(user)
        .fetch_one(&mut **tx)
        .await
        .expect("schedule");
    sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,filter_tag,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,1,'Plan','paused',$3,'dump','qp','interval',3600,date_trunc('second',clock_timestamp()),clock_timestamp(),$4,clock_timestamp(),clock_timestamp()+interval '1 hour',$4)")
        .bind(org)
        .bind(&id)
        .bind(model.as_slice())
        .bind(user)
        .execute(&mut **tx)
        .await
        .expect("revision");
}

/// Linhas de `agent_status_schedules` tocadas por esta transação (varredura sequencial + linhas buscadas por índice).
async fn rows_touched(tx: &mut Tx) -> i64 {
    sqlx::query_scalar("SELECT COALESCE(seq_tup_read,0)+COALESCE(idx_tup_fetch,0) FROM pg_stat_xact_all_tables WHERE relid = 'tarantula.agent_status_schedules'::regclass")
        .fetch_one(&mut **tx)
        .await
        .expect("transaction statistics")
}

/// A eleição da 0300 (a CTE `serving`): agrega as agendas ativas da ORGANIZAÇÃO inteira e fica com o menor id por ativo.
const ORGANIZATION_WIDE_ELECTION: &str = "WITH serving AS (SELECT status_schedule.asset_id, (array_agg(status_schedule.agent_instance_id ORDER BY status_schedule.agent_instance_id))[1] AS elected FROM tarantula.agent_status_schedules status_schedule JOIN tarantula.agent_identities identity ON identity.agent_instance_id = status_schedule.agent_instance_id AND identity.status = 'active' JOIN tarantula.agent_organization_bindings binding ON binding.agent_instance_id = status_schedule.agent_instance_id AND binding.organization_id = status_schedule.organization_id AND binding.status = 'active' WHERE status_schedule.organization_id = $1 AND status_schedule.status = 'active' AND status_schedule.expires_at > clock_timestamp() GROUP BY status_schedule.asset_id) SELECT asset_id FROM serving WHERE elected = decode($2,'hex') ORDER BY asset_id";

/// Os ativos que o pacote dá ao AGENT (o `assets` das entradas de `collection_schedule_entries`), em ordem.
async fn packaged_assets(tx: &mut Tx, org: &str, agent_hex: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT a ->> 'asset_id' FROM tarantula.collection_schedule_entries(decode($2,'hex'), $1) entry, jsonb_array_elements(entry.assets) a ORDER BY 1")
        .bind(org)
        .bind(agent_hex)
        .fetch_all(&mut **tx)
        .await
        .expect("collection schedule entries")
}

#[tokio::test]
async fn the_collection_schedule_package_reads_the_rows_of_its_agent_not_of_the_organization() {
    let _serial = SERIAL.lock().await;
    let Some(env) = Env::new().await else { return };
    let model = publish_model(&env, "ssh").await;
    let user = common::insert_user(
        &env.db.migration,
        &format!("plan-{}", common::random_hex()),
        true,
    )
    .await;
    let mut tx = env.owner_as(&user).await;
    let volume = volume(&env, &mut tx, &user).await;
    collection_schedule(&mut tx, &volume.org, &volume.user, &model).await;
    let everything = AGENTS * SCHEDULES_PER_AGENT;

    let before = rows_touched(&mut tx).await;
    let assets = packaged_assets(&mut tx, &volume.org, &volume.agent_hex).await;
    let package = rows_touched(&mut tx).await - before;
    // Controle: o AGENT recebeu os 5 ativos dele; se a lista viesse vazia a eleição nem teria sido lida e o teste não provaria nada.
    assert_eq!(
        assets.len() as i64,
        SCHEDULES_PER_AGENT,
        "the package gives the agent its own assets"
    );
    assert!(
        package <= 200,
        "the package read {package} rows of agent_status_schedules for one agent of {everything} schedules: it reads the whole organization"
    );

    // Controle positivo: a eleição da 0300 lê a organização inteira e o instrumento a enxerga.
    let before = rows_touched(&mut tx).await;
    let old: Vec<String> = sqlx::query_scalar(ORGANIZATION_WIDE_ELECTION)
        .bind(&volume.org)
        .bind(&volume.agent_hex)
        .fetch_all(&mut *tx)
        .await
        .expect("organization-wide election");
    let whole = rows_touched(&mut tx).await - before;
    assert_eq!(
        old, assets,
        "the organization-wide election gives the same assets"
    );
    assert!(
        whole >= everything,
        "the instrument must see the organization-wide read ({whole} rows)"
    );
    tx.rollback().await.expect("rollback leaves no volume");
    restore_statistics(&env).await;
}

#[tokio::test]
async fn the_election_gives_the_same_agent_as_the_organization_wide_one_in_every_state() {
    let _serial = SERIAL.lock().await;
    let Some(env) = Env::new().await else { return };
    let model = publish_model(&env, "ssh").await;
    let org = env.org("elect").await;
    let tag = common::random_hex();
    let user = common::insert_user(&env.db.migration, &format!("elect-{tag}"), true).await;
    let mut tx = env.owner_as(&user).await;
    // Seis AGENTs de id crescente (o id decide a eleição), quatro ativos.
    let hex_id = |n: i32| format!("{n:032x}");
    for n in 1..=6 {
        sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES (decode($1,'hex'), decode(md5($2||$1)||md5($1||$2),'hex'))")
            .bind(hex_id(n))
            .bind(&tag)
            .execute(&mut *tx)
            .await
            .expect("agent");
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES (decode($1,'hex'),$2)")
            .bind(hex_id(n))
            .bind(&org)
            .execute(&mut *tx)
            .await
            .expect("binding");
    }
    let mut assets = Vec::new();
    for n in 0..4 {
        assets.push(
            sqlx::query_scalar::<_, String>("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags) VALUES ($1,$2,$2,'active','192.0.2.7','[\"qp\"]'::jsonb) RETURNING id")
                .bind(&org)
                .bind(format!("el{n}-{tag}.example.net"))
                .fetch_one(&mut *tx)
                .await
                .expect("asset"),
        );
    }
    // (agente, ativo, estado da agenda): a1 tem a identidade revogada; a4 o vínculo; a2 vence no ativo 2; a5 revoga a agenda do ativo 3.
    let serves = [
        (1, 0, "active"),
        (1, 1, "active"),
        (2, 0, "active"),
        (2, 1, "active"),
        (2, 2, "expired"),
        (3, 0, "active"),
        (3, 2, "active"),
        (4, 3, "active"),
        (5, 3, "revoked"),
        (6, 3, "active"),
    ];
    for (agent, asset, state) in serves {
        let (status, next_due, expires) = match state {
            "revoked" => (
                "revoked",
                "clock_timestamp()+interval '1 minute'",
                "clock_timestamp()+interval '30 days'",
            ),
            "expired" => (
                "active",
                "clock_timestamp()-interval '2 hours'",
                "clock_timestamp()-interval '1 hour'",
            ),
            _ => (
                "active",
                "clock_timestamp()+interval '1 minute'",
                "clock_timestamp()+interval '30 days'",
            ),
        };
        sqlx::query(sqlx::AssertSqlSafe(format!("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by,status) VALUES ($1,$2,decode($3,'hex'),$4,443,60,{next_due},{expires},2000,$5,$6)")))
            .bind(format!("el-{tag}-{agent}-{asset}"))
            .bind(&org)
            .bind(hex_id(agent))
            .bind(&assets[asset])
            .bind(&user)
            .bind(status)
            .execute(&mut *tx)
            .await
            .expect("status schedule");
    }
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id = decode($1,'hex')")
        .bind(hex_id(1))
        .execute(&mut *tx)
        .await
        .expect("revoke identity");
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id = decode($1,'hex')")
        .bind(hex_id(4))
        .execute(&mut *tx)
        .await
        .expect("revoke binding");
    collection_schedule(&mut tx, &org, &user, &model).await;

    // O esperado, raciocinado à mão: ativo 0 -> a2 (a1 sem identidade); ativo 1 -> a2; ativo 2 -> a3 (a2 vencido); ativo 3 -> a6 (a4 sem vínculo, a5 revogado).
    let expected = [
        (1, vec![]),
        (2, vec![assets[0].clone(), assets[1].clone()]),
        (3, vec![assets[2].clone()]),
        (4, vec![]),
        (5, vec![]),
        (6, vec![assets[3].clone()]),
    ];
    for (agent, mut want) in expected {
        want.sort();
        let package = packaged_assets(&mut tx, &org, &hex_id(agent)).await;
        let old: Vec<String> = sqlx::query_scalar(ORGANIZATION_WIDE_ELECTION)
            .bind(&org)
            .bind(hex_id(agent))
            .fetch_all(&mut *tx)
            .await
            .expect("organization-wide election");
        assert_eq!(
            package, want,
            "agent {agent}: the package gives the elected assets"
        );
        assert_eq!(
            package, old,
            "agent {agent}: the same assets as the organization-wide election of 0300"
        );
    }
    tx.rollback().await.expect("rollback leaves no rows");
}
