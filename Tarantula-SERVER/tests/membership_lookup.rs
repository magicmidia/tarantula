//! `user_membership_target` (0028): organization administrators resolve a login inside their own
//! organization through a definer routine that raises the global context only while it runs.

mod common;

use common::*;

#[tokio::test]
async fn organization_administrator_lookup_restores_the_callers_context() {
    let Some(db) = database().await else { return };
    let label = random_hex();
    let (admin_name, operator_name, target_name) = (
        format!("lookup-admin-{label}"),
        format!("lookup-operator-{label}"),
        format!("lookup-target-{label}"),
    );
    let admin_id = insert_user(&db.migration, &admin_name, false).await;
    let operator_id = insert_user(&db.migration, &operator_name, false).await;
    let target_id = insert_user(&db.migration, &target_name, false).await;
    let mut setup = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *setup)
        .await
        .unwrap();
    let organization_id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("lookup-{label}"))
            .fetch_one(&mut *setup)
            .await
            .unwrap();
    for (user, role) in [
        (&admin_id, "organization_administrator"),
        (&operator_id, "operator"),
    ] {
        sqlx::query(
            "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3)",
        )
        .bind(&organization_id)
        .bind(user)
        .bind(role)
        .execute(&mut *setup)
        .await
        .unwrap();
    }
    setup.commit().await.unwrap();

    for (caller, expects_row) in [(&admin_id, true), (&operator_id, false)] {
        let mut transaction = db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','false',true), set_config('tarantula.user_id',$1,true)")
            .bind(caller)
            .execute(&mut *transaction)
            .await
            .unwrap();
        let visible_before: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(visible_before, 1, "baseline: the caller sees only itself");
        // Typed with different case and padding: the routine normalizes like the login does.
        let found: Vec<(String, String)> =
            sqlx::query_as("SELECT id, username FROM tarantula.user_membership_target($1,$2)")
                .bind(format!("  {}  ", target_name.to_uppercase()))
                .bind(&organization_id)
                .fetch_all(&mut *transaction)
                .await
                .unwrap();
        if expects_row {
            assert_eq!(found, [(target_id.clone(), target_name.clone())]);
        } else {
            assert!(
                found.is_empty(),
                "only organization administrators resolve logins"
            );
        }
        let flag: Option<String> =
            sqlx::query_scalar("SELECT current_setting('tarantula.global_administrator', true)")
                .fetch_one(&mut *transaction)
                .await
                .unwrap();
        assert_eq!(flag.as_deref(), Some("false"), "caller context restored");
        let visible_after: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(
            visible_after, 1,
            "the caller still cannot read other accounts"
        );
        transaction.rollback().await.unwrap();
    }
}
