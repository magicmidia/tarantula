//! O despacho tipado: uma linha por operacao chama o metodo do `api-client` com os argumentos ja montados
//! (`Args`) e devolve a resposta como `Out`. O primeiro texto saiu de um script descartavel (as assinaturas de
//! `api/*.rs`); desde entao e mantido a mao, e `tests/coverage.rs` confere que toda operacao da tabela tem linha.
//! Sem regra de negocio e sem impressao: quem imprime e `render`.
//!
//! Uma tabela de ponteiros de funcao em vez de um `match` gigante: cada operacao e um corpo proprio, de quadro
//! pequeno. Num `match` unico o quadro da funcao soma os futuros das 250 chamadas e estoura a pilha em modo debug.
#![allow(clippy::too_many_lines, unused_variables)]

use std::{future::Future, pin::Pin};

use tarantula_api_client::Client;

use crate::args::{Args, CliError, Out, acc, dl, val, ver};

type Fut<'a> = Pin<Box<dyn Future<Output = Result<Out, CliError>> + 'a>>;
type Op = for<'a> fn(&'a Client, &'a Args) -> Fut<'a>;

/// Os ids das operacoes que este despacho sabe chamar.
pub fn operations() -> impl Iterator<Item = &'static str> {
    OPS.iter().map(|(id, _)| *id)
}

pub async fn call(c: &Client, op: &str, a: &Args) -> Result<Out, CliError> {
    match OPS.iter().find(|(id, _)| *id == op) {
        Some((_, run)) => {
            // A uma operacao, uma chamada: o corpo cru dessa resposta e o que se mostra (`Out::with_raw`).
            let (client, raw) = c.with_raw_capture();
            Ok(run(&client, a).await?.with_raw(raw.take()))
        }
        None => Err(CliError::Internal(format!("operacao sem despacho: {op}"))),
    }
}

static OPS: &[(&str, Op)] = &[
    ("updateOwnProfile", |c, a| {
        Box::pin(async move { ver(c.update_own_profile(a.rev()?, &a.body()?).await?) })
    }),
    ("listOwnSessions", |c, a| {
        Box::pin(async move { val(c.list_own_sessions(&a.query()?).await?) })
    }),
    ("revokeOtherSessions", |c, a| {
        Box::pin(async move {
            c.revoke_other_sessions().await?;
            Ok(Out::Empty)
        })
    }),
    ("revokeOwnSession", |c, a| {
        Box::pin(async move {
            c.revoke_own_session(a.p(0)).await?;
            Ok(Out::Empty)
        })
    }),
    ("listUsers", |c, a| {
        Box::pin(async move { val(c.list_users(&a.query()?).await?) })
    }),
    ("getUser", |c, a| {
        Box::pin(async move { ver(c.get_user(a.p(0)).await?) })
    }),
    ("updateUser", |c, a| {
        Box::pin(async move { ver(c.update_user(a.p(0), a.rev()?, &a.body()?).await?) })
    }),
    ("listUserMemberships", |c, a| {
        Box::pin(async move { val(c.list_user_memberships(a.p(0), &a.query()?).await?) })
    }),
    ("listUserSessions", |c, a| {
        Box::pin(async move { val(c.list_user_sessions(a.p(0), &a.query()?).await?) })
    }),
    ("revokeUserSessions", |c, a| {
        Box::pin(async move {
            c.revoke_user_sessions(a.p(0)).await?;
            Ok(Out::Empty)
        })
    }),
    ("revokeUserSession", |c, a| {
        Box::pin(async move {
            c.revoke_user_session(a.p(0), a.p(1)).await?;
            Ok(Out::Empty)
        })
    }),
    ("getRoleCatalog", |c, a| {
        Box::pin(async move { val(c.get_role_catalog().await?) })
    }),
    ("getInstanceSettings", |c, a| {
        Box::pin(async move { ver(c.get_instance_settings().await?) })
    }),
    ("changeInstanceSettings", |c, a| {
        Box::pin(async move { ver(c.change_instance_settings(a.rev()?, &a.body()?).await?) })
    }),
    ("getMaintenance", |c, a| {
        Box::pin(async move { ver(c.get_maintenance().await?) })
    }),
    ("changeMaintenance", |c, a| {
        Box::pin(async move { ver(c.change_maintenance(a.rev()?, &a.body()?).await?) })
    }),
    ("getPasswordCheckSettings", |c, a| {
        Box::pin(async move { ver(c.get_password_check_settings().await?) })
    }),
    ("changePasswordCheckSettings", |c, a| {
        Box::pin(async move {
            ver(c
                .change_password_check_settings(a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getOrganizationPasswordCheck", |c, a| {
        Box::pin(async move { ver(c.get_organization_password_check(a.org()?).await?) })
    }),
    ("getOrganizationSecondFactorPolicy", |c, a| {
        Box::pin(async move { ver(c.get_organization_second_factor_policy(a.org()?).await?) })
    }),
    ("changeOrganizationSecondFactorPolicy", |c, a| {
        Box::pin(async move {
            ver(c
                .change_organization_second_factor_policy(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("changeOrganizationPasswordCheck", |c, a| {
        Box::pin(async move {
            ver(c
                .change_organization_password_check(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getRecoveryMaterialState", |c, a| {
        Box::pin(async move { ver(c.get_recovery_material_state().await?) })
    }),
    ("getRestoreHold", |c, a| {
        Box::pin(async move { val(c.get_restore_hold().await?) })
    }),
    ("releaseRestoreHold", |c, a| {
        Box::pin(async move { val(c.release_restore_hold(&a.body()?).await?) })
    }),
    ("listOrganizations", |c, a| {
        Box::pin(async move { val(c.list_organizations(&a.query()?).await?) })
    }),
    ("createOrganization", |c, a| {
        Box::pin(async move { val(c.create_organization(&a.body()?).await?) })
    }),
    ("getOrganization", |c, a| {
        Box::pin(async move { ver(c.get_organization(a.org()?).await?) })
    }),
    ("updateOrganization", |c, a| {
        Box::pin(async move {
            ver(c
                .update_organization(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listOrganizationMemberships", |c, a| {
        Box::pin(async move {
            val(c
                .list_organization_memberships(a.org()?, &a.query()?)
                .await?)
        })
    }),
    ("createOrganizationMembership", |c, a| {
        Box::pin(async move {
            ver(c
                .create_organization_membership(a.org()?, &a.body()?)
                .await?)
        })
    }),
    ("updateOrganizationMembership", |c, a| {
        Box::pin(async move {
            ver(c
                .update_organization_membership(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("summarizeOrganizationAssets", |c, a| {
        Box::pin(async move { val(c.summarize_organization_assets(a.org()?).await?) })
    }),
    ("listOrganizationAssets", |c, a| {
        Box::pin(async move { val(c.list_organization_assets(a.org()?, &a.query()?).await?) })
    }),
    ("createOrganizationAsset", |c, a| {
        Box::pin(async move { val(c.create_organization_asset(a.org()?, &a.body()?).await?) })
    }),
    ("exportOrganizationAssets", |c, a| {
        Box::pin(async move { dl(c.export_organization_assets(a.org()?, &a.query()?).await?) })
    }),
    ("importOrganizationAssets", |c, a| {
        Box::pin(async move {
            val(c
                .import_organization_assets(a.org()?, &a.query()?, a.csv()?)
                .await?)
        })
    }),
    ("getOrganizationAsset", |c, a| {
        Box::pin(async move { ver(c.get_organization_asset(a.org()?, a.p(0)).await?) })
    }),
    ("deleteOrganizationAsset", |c, a| {
        Box::pin(async move {
            val(c
                .delete_organization_asset(a.org()?, a.p(0), a.rev()?)
                .await?)
        })
    }),
    ("updateOrganizationAsset", |c, a| {
        Box::pin(async move {
            val(c
                .update_organization_asset(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("restoreOrganizationAsset", |c, a| {
        Box::pin(async move {
            val(c
                .restore_organization_asset(a.org()?, a.p(0), a.rev()?)
                .await?)
        })
    }),
    ("listStatusSchedules", |c, a| {
        Box::pin(async move { val(c.list_status_schedules(a.org()?, &a.query()?).await?) })
    }),
    ("createStatusSchedule", |c, a| {
        Box::pin(async move { val(c.create_status_schedule(a.org()?, &a.body()?).await?) })
    }),
    ("listAgentEnrollmentGrants", |c, a| {
        Box::pin(async move {
            val(c
                .list_agent_enrollment_grants(a.org()?, &a.query()?)
                .await?)
        })
    }),
    ("issueAgentEnrollmentGrant", |c, a| {
        Box::pin(async move { val(c.issue_agent_enrollment_grant(a.org()?, &a.body()?).await?) })
    }),
    ("revokeAgentEnrollmentGrant", |c, a| {
        Box::pin(async move {
            c.revoke_agent_enrollment_grant(a.org()?, a.p(0)).await?;
            Ok(Out::Empty)
        })
    }),
    ("listStatusAgents", |c, a| {
        Box::pin(async move { val(c.list_status_agents(a.org()?, &a.query()?).await?) })
    }),
    ("updateStatusSchedule", |c, a| {
        Box::pin(async move {
            val(c
                .update_status_schedule(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("revokeStatusSchedule", |c, a| {
        Box::pin(async move { val(c.revoke_status_schedule(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("listMyOperatorGrants", |c, a| {
        Box::pin(async move { val(c.list_my_operator_grants(&a.query()?).await?) })
    }),
    ("listOperatorGrants", |c, a| {
        Box::pin(async move { val(c.list_operator_grants(a.org()?, &a.query()?).await?) })
    }),
    ("createOperatorGrant", |c, a| {
        Box::pin(async move { ver(c.create_operator_grant(a.org()?, &a.body()?).await?) })
    }),
    ("getOperatorGrant", |c, a| {
        Box::pin(async move { ver(c.get_operator_grant(a.org()?, a.p(0)).await?) })
    }),
    ("updateOperatorGrant", |c, a| {
        Box::pin(async move {
            ver(c
                .update_operator_grant(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("revokeOperatorGrant", |c, a| {
        Box::pin(async move { val(c.revoke_operator_grant(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("listOperatorGrantLimits", |c, a| {
        Box::pin(async move { val(c.list_operator_grant_limits(a.org()?).await?) })
    }),
    ("setOperatorGrantLimit", |c, a| {
        Box::pin(async move {
            val(c
                .set_operator_grant_limit(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("listSites", |c, a| {
        Box::pin(async move { val(c.list_sites(a.org()?, &a.query()?).await?) })
    }),
    ("createSite", |c, a| {
        Box::pin(async move { ver(c.create_site(a.org()?, &a.body()?).await?) })
    }),
    ("getSite", |c, a| {
        Box::pin(async move { ver(c.get_site(a.org()?, a.p(0)).await?) })
    }),
    ("updateSite", |c, a| {
        Box::pin(async move {
            ver(c
                .update_site(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("deleteSite", |c, a| {
        Box::pin(async move { val(c.delete_site(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("listCredentials", |c, a| {
        Box::pin(async move { val(c.list_credentials(a.org()?, &a.query()?).await?) })
    }),
    ("createCredential", |c, a| {
        Box::pin(async move { ver(c.create_credential(a.org()?, &a.body()?).await?) })
    }),
    ("getCredential", |c, a| {
        Box::pin(async move { ver(c.get_credential(a.org()?, a.p(0)).await?) })
    }),
    ("updateCredential", |c, a| {
        Box::pin(async move {
            ver(c
                .update_credential(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("deleteCredential", |c, a| {
        Box::pin(async move { val(c.delete_credential(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("replaceCredentialSecret", |c, a| {
        Box::pin(async move {
            ver(c
                .replace_credential_secret(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getAssetCredentials", |c, a| {
        Box::pin(async move { val(c.get_asset_credentials(a.org()?, a.p(0)).await?) })
    }),
    ("linkAssetCredential", |c, a| {
        Box::pin(async move {
            ver(c
                .link_asset_credential(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("updateAssetCredential", |c, a| {
        Box::pin(async move {
            ver(c
                .update_asset_credential(a.org()?, a.p(0), a.p(1), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("unlinkAssetCredential", |c, a| {
        Box::pin(async move {
            val(c
                .unlink_asset_credential(a.org()?, a.p(0), a.p(1), a.rev()?)
                .await?)
        })
    }),
    ("listAssetHostKeys", |c, a| {
        Box::pin(async move {
            val(c
                .list_asset_host_keys(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("registerAssetHostKey", |c, a| {
        Box::pin(async move {
            ver(c
                .register_asset_host_key(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("decideAssetHostKey", |c, a| {
        Box::pin(async move {
            ver(c
                .decide_asset_host_key(a.org()?, a.p(0), a.p(1), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getAssetSnmpEngine", |c, a| {
        Box::pin(async move { ver(c.get_asset_snmp_engine(a.org()?, a.p(0)).await?) })
    }),
    ("decideAssetSnmpEngine", |c, a| {
        Box::pin(async move {
            val(c
                .decide_asset_snmp_engine(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getAssetRestTrust", |c, a| {
        Box::pin(async move { ver(c.get_asset_rest_trust(a.org()?, a.p(0)).await?) })
    }),
    ("setAssetRestTrust", |c, a| {
        Box::pin(async move {
            ver(c
                .set_asset_rest_trust(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("revokeAssetRestTrust", |c, a| {
        Box::pin(async move {
            ver(c
                .revoke_asset_rest_trust(a.org()?, a.p(0), a.rev()?)
                .await?)
        })
    }),
    ("listAgents", |c, a| {
        Box::pin(async move { val(c.list_agents(a.org()?, &a.query()?).await?) })
    }),
    ("getAgent", |c, a| {
        Box::pin(async move { ver(c.get_agent(a.org()?, a.p(0)).await?) })
    }),
    ("updateAgent", |c, a| {
        Box::pin(async move {
            ver(c
                .update_agent(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("revokeAgentBinding", |c, a| {
        Box::pin(async move {
            ver(c
                .revoke_agent_binding(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("revokeAgentIdentity", |c, a| {
        Box::pin(async move {
            ver(c
                .revoke_agent_identity(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("reconfirmAgentBinding", |c, a| {
        Box::pin(async move {
            ver(c
                .reconfirm_agent_binding(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("issueAgentReenrollmentGrant", |c, a| {
        Box::pin(async move {
            val(c
                .issue_agent_reenrollment_grant(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("getAgentBindings", |c, a| {
        Box::pin(async move { val(c.get_agent_bindings(a.org()?, a.p(0)).await?) })
    }),
    ("getAgentLogs", |c, a| {
        Box::pin(async move { val(c.get_agent_logs(a.org()?, a.p(0), &a.query()?).await?) })
    }),
    ("downloadAgentLogs", |c, a| {
        Box::pin(async move { dl(c.download_agent_logs(a.org()?, a.p(0), &a.query()?).await?) })
    }),
    ("listProblemReports", |c, a| {
        Box::pin(async move { val(c.list_problem_reports(a.org()?, &a.query()?).await?) })
    }),
    ("createProblemReport", |c, a| {
        Box::pin(async move { acc(c.create_problem_report(a.org()?, &a.body()?).await?) })
    }),
    ("getProblemReport", |c, a| {
        Box::pin(async move { val(c.get_problem_report(a.org()?, a.p(0)).await?) })
    }),
    ("downloadProblemReport", |c, a| {
        Box::pin(async move { dl(c.download_problem_report(a.org()?, a.p(0)).await?) })
    }),
    ("listOrganizationAuditEvents", |c, a| {
        Box::pin(async move {
            val(c
                .list_organization_audit_events(a.org()?, &a.query()?)
                .await?)
        })
    }),
    ("listAuditEvents", |c, a| {
        Box::pin(async move { val(c.list_audit_events(&a.query()?).await?) })
    }),
    ("searchGlobal", |c, a| {
        Box::pin(async move { val(c.search_global(&a.query()?).await?) })
    }),
    ("getChangelog", |c, a| {
        Box::pin(async move { val(c.get_changelog().await?) })
    }),
    ("listDeviceModels", |c, a| {
        Box::pin(async move { val(c.list_device_models(&a.query()?).await?) })
    }),
    ("getDeviceModel", |c, a| {
        Box::pin(async move { ver(c.get_device_model(a.p(0)).await?) })
    }),
    ("listAssetVersions", |c, a| {
        Box::pin(async move { ver(c.list_asset_versions(a.org()?, a.p(0), &a.query()?).await?) })
    }),
    ("getAssetVersion", |c, a| {
        Box::pin(async move { ver(c.get_asset_version(a.org()?, a.p(0), a.p(1)).await?) })
    }),
    ("getAssetVersionContent", |c, a| {
        Box::pin(async move {
            val(c
                .get_asset_version_content(a.org()?, a.p(0), a.p(1), &a.query()?)
                .await?)
        })
    }),
    ("getAssetConfiguration", |c, a| {
        Box::pin(async move { ver(c.get_asset_configuration(a.org()?, a.p(0)).await?) })
    }),
    ("listAssetFacts", |c, a| {
        Box::pin(async move { val(c.list_asset_facts(a.org()?, a.p(0)).await?) })
    }),
    ("compareTexts", |c, a| {
        Box::pin(async move { val(c.compare_texts(a.org()?, &a.body()?).await?) })
    }),
    ("getOrganizationTransportPolicy", |c, a| {
        Box::pin(async move { ver(c.get_organization_transport_policy(a.org()?).await?) })
    }),
    ("putOrganizationTransportPolicy", |c, a| {
        Box::pin(async move {
            ver(c
                .put_organization_transport_policy(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getRetentionPolicy", |c, a| {
        Box::pin(async move { ver(c.get_retention_policy(a.org()?).await?) })
    }),
    ("putRetentionPolicy", |c, a| {
        Box::pin(async move {
            ver(c
                .put_retention_policy(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getRetentionEstimate", |c, a| {
        Box::pin(async move { val(c.get_retention_estimate(a.org()?).await?) })
    }),
    ("whatIfRetention", |c, a| {
        Box::pin(async move {
            val(c
                .what_if_retention(a.org()?, &a.query()?, &a.body()?)
                .await?)
        })
    }),
    ("runRetention", |c, a| {
        Box::pin(async move { val(c.run_retention(a.org()?).await?) })
    }),
    ("protectConfigVersion", |c, a| {
        Box::pin(async move { val(c.protect_config_version(a.org()?, a.p(0), a.p(1)).await?) })
    }),
    ("restoreConfigVersion", |c, a| {
        Box::pin(async move { val(c.restore_config_version(a.org()?, a.p(0), a.p(1)).await?) })
    }),
    ("unprotectConfigVersion", |c, a| {
        Box::pin(async move {
            c.unprotect_config_version(a.org()?, a.p(0), a.p(1)).await?;
            Ok(Out::Empty)
        })
    }),
    ("getCredentialDeliveryPolicy", |c, a| {
        Box::pin(async move { ver(c.get_credential_delivery_policy(a.org()?).await?) })
    }),
    ("putCredentialDeliveryPolicy", |c, a| {
        Box::pin(async move {
            ver(c
                .put_credential_delivery_policy(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getAssetTransportPolicy", |c, a| {
        Box::pin(async move { ver(c.get_asset_transport_policy(a.org()?, a.p(0)).await?) })
    }),
    ("patchAssetTransportPolicy", |c, a| {
        Box::pin(async move {
            ver(c
                .patch_asset_transport_policy(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listCollections", |c, a| {
        Box::pin(async move { val(c.list_collections(a.org()?, &a.query()?).await?) })
    }),
    ("createCollection", |c, a| {
        Box::pin(async move { acc(c.create_collection(a.org()?, &a.body()?).await?) })
    }),
    ("getCollection", |c, a| {
        Box::pin(async move { val(c.get_collection(a.org()?, a.p(0)).await?) })
    }),
    ("cancelCollection", |c, a| {
        Box::pin(async move { val(c.cancel_collection(a.org()?, a.p(0)).await?) })
    }),
    ("resolveUncertainJob", |c, a| {
        Box::pin(async move {
            val(c
                .resolve_uncertain_job(a.org()?, a.p(0), a.p(1), &a.body()?)
                .await?)
        })
    }),
    ("listGitDestinations", |c, a| {
        Box::pin(async move { val(c.list_git_destinations(a.org()?).await?) })
    }),
    ("createGitDestination", |c, a| {
        Box::pin(async move { ver(c.create_git_destination(a.org()?, &a.body()?).await?) })
    }),
    ("getGitDestination", |c, a| {
        Box::pin(async move { ver(c.get_git_destination(a.org()?, a.p(0)).await?) })
    }),
    ("updateGitDestination", |c, a| {
        Box::pin(async move {
            ver(c
                .update_git_destination(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("deleteGitDestination", |c, a| {
        Box::pin(async move {
            c.delete_git_destination(a.org()?, a.p(0), a.rev()?).await?;
            Ok(Out::Empty)
        })
    }),
    ("testGitDestination", |c, a| {
        Box::pin(async move { val(c.test_git_destination(a.org()?, a.p(0)).await?) })
    }),
    ("runGitDestination", |c, a| {
        Box::pin(async move { val(c.run_git_destination(a.org()?, a.p(0)).await?) })
    }),
    ("acknowledgeGitDestinationDivergence", |c, a| {
        Box::pin(async move {
            ver(c
                .acknowledge_git_destination_divergence(a.org()?, a.p(0))
                .await?)
        })
    }),
    ("listGitDestinationExports", |c, a| {
        Box::pin(async move {
            val(c
                .list_git_destination_exports(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("listSchedules", |c, a| {
        Box::pin(async move { val(c.list_schedules(a.org()?, &a.query()?).await?) })
    }),
    ("createSchedule", |c, a| {
        Box::pin(async move { ver(c.create_schedule(a.org()?, &a.body()?).await?) })
    }),
    ("getSchedule", |c, a| {
        Box::pin(async move { ver(c.get_schedule(a.org()?, a.p(0)).await?) })
    }),
    ("replaceSchedule", |c, a| {
        Box::pin(async move {
            ver(c
                .replace_schedule(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("removeSchedule", |c, a| {
        Box::pin(async move { ver(c.remove_schedule(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("pauseSchedule", |c, a| {
        Box::pin(async move { ver(c.pause_schedule(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("resumeSchedule", |c, a| {
        Box::pin(async move {
            ver(c
                .resume_schedule(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("runSchedule", |c, a| {
        Box::pin(async move { acc(c.run_schedule(a.org()?, a.p(0)).await?) })
    }),
    ("listScheduleExecutions", |c, a| {
        Box::pin(async move {
            val(c
                .list_schedule_executions(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("cancelScheduleExecution", |c, a| {
        Box::pin(async move {
            val(c
                .cancel_schedule_execution(a.org()?, a.p(0), a.p(1))
                .await?)
        })
    }),
    ("listServerRuns", |c, a| {
        Box::pin(async move { val(c.list_server_runs(a.org()?, &a.query()?).await?) })
    }),
    ("listChangeWindows", |c, a| {
        Box::pin(async move { val(c.list_change_windows(a.org()?, &a.query()?).await?) })
    }),
    ("createChangeWindow", |c, a| {
        Box::pin(async move { ver(c.create_change_window(a.org()?, &a.body()?).await?) })
    }),
    ("evaluateChangeWindows", |c, a| {
        Box::pin(async move { val(c.evaluate_change_windows(a.org()?, &a.query()?).await?) })
    }),
    ("getChangeWindow", |c, a| {
        Box::pin(async move { ver(c.get_change_window(a.org()?, a.p(0)).await?) })
    }),
    ("replaceChangeWindow", |c, a| {
        Box::pin(async move {
            ver(c
                .replace_change_window(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("removeChangeWindow", |c, a| {
        Box::pin(async move { ver(c.remove_change_window(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("getSchedulePolicy", |c, a| {
        Box::pin(async move { ver(c.get_schedule_policy(a.org()?).await?) })
    }),
    ("updateSchedulePolicy", |c, a| {
        Box::pin(async move {
            ver(c
                .update_schedule_policy(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listPolicies", |c, a| {
        Box::pin(async move { val(c.list_policies(a.org()?, &a.query()?).await?) })
    }),
    ("createPolicy", |c, a| {
        Box::pin(async move { ver(c.create_policy(a.org()?, &a.body()?).await?) })
    }),
    ("getPolicy", |c, a| {
        Box::pin(async move { ver(c.get_policy(a.org()?, a.p(0)).await?) })
    }),
    ("listPolicyRevisions", |c, a| {
        Box::pin(async move {
            val(c
                .list_policy_revisions(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("comparePolicyRevisions", |c, a| {
        Box::pin(async move {
            val(c
                .compare_policy_revisions(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("getPolicyRevision", |c, a| {
        Box::pin(async move { ver(c.get_policy_revision(a.org()?, a.p(0), a.p(1)).await?) })
    }),
    ("updatePolicyDraft", |c, a| {
        Box::pin(async move {
            ver(c
                .update_policy_draft(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("restorePolicyDraft", |c, a| {
        Box::pin(async move { ver(c.restore_policy_draft(a.org()?, a.p(0), &a.body()?).await?) })
    }),
    ("discardPolicyDraft", |c, a| {
        Box::pin(async move { ver(c.discard_policy_draft(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("publishPolicy", |c, a| {
        Box::pin(async move { ver(c.publish_policy(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("retirePolicy", |c, a| {
        Box::pin(async move { ver(c.retire_policy(a.org()?, a.p(0)).await?) })
    }),
    ("duplicatePolicy", |c, a| {
        Box::pin(async move { ver(c.duplicate_policy(a.org()?, a.p(0), &a.body()?).await?) })
    }),
    ("simulatePolicy", |c, a| {
        Box::pin(async move { acc(c.simulate_policy(a.org()?, a.p(0), &a.body()?).await?) })
    }),
    ("getPolicySimulation", |c, a| {
        Box::pin(async move { val(c.get_policy_simulation(a.org()?, a.p(0), a.p(1)).await?) })
    }),
    ("listPolicySimulationAffected", |c, a| {
        Box::pin(async move {
            val(c
                .list_policy_simulation_affected(a.org()?, a.p(0), a.p(1), &a.query()?)
                .await?)
        })
    }),
    ("cancelPolicySimulation", |c, a| {
        Box::pin(async move { val(c.cancel_policy_simulation(a.org()?, a.p(0), a.p(1)).await?) })
    }),
    ("importPolicyReference", |c, a| {
        Box::pin(async move {
            val(c
                .import_policy_reference(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("generatePolicyFromDiff", |c, a| {
        Box::pin(async move {
            val(c
                .generate_policy_from_diff(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("listPolicyExceptions", |c, a| {
        Box::pin(async move {
            val(c
                .list_policy_exceptions(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("createPolicyException", |c, a| {
        Box::pin(async move {
            val(c
                .create_policy_exception(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("revokePolicyException", |c, a| {
        Box::pin(async move { val(c.revoke_policy_exception(a.org()?, a.p(0), a.p(1)).await?) })
    }),
    ("listAssetCompliance", |c, a| {
        Box::pin(async move {
            val(c
                .list_asset_compliance(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("listPolicyResults", |c, a| {
        Box::pin(async move { val(c.list_policy_results(a.org()?, a.p(0), &a.query()?).await?) })
    }),
    ("getComplianceSummary", |c, a| {
        Box::pin(async move { val(c.get_compliance_summary(a.org()?, &a.query()?).await?) })
    }),
    ("listComplianceChanges", |c, a| {
        Box::pin(async move { val(c.list_compliance_changes(a.org()?, &a.query()?).await?) })
    }),
    ("listAlerts", |c, a| {
        Box::pin(async move { val(c.list_alerts(a.org()?, &a.query()?).await?) })
    }),
    ("getAlert", |c, a| {
        Box::pin(async move { ver(c.get_alert(a.org()?, a.p(0)).await?) })
    }),
    ("acknowledgeAlert", |c, a| {
        Box::pin(async move { ver(c.acknowledge_alert(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("silenceAlert", |c, a| {
        Box::pin(async move {
            ver(c
                .silence_alert(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("resolveAlert", |c, a| {
        Box::pin(async move { ver(c.resolve_alert(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("getAlertSettings", |c, a| {
        Box::pin(async move { ver(c.get_alert_settings(a.org()?).await?) })
    }),
    ("putAlertSettings", |c, a| {
        Box::pin(async move { ver(c.put_alert_settings(a.org()?, a.rev()?, &a.body()?).await?) })
    }),
    ("listNotificationChannels", |c, a| {
        Box::pin(async move { val(c.list_notification_channels(a.org()?).await?) })
    }),
    ("createNotificationChannel", |c, a| {
        Box::pin(async move { ver(c.create_notification_channel(a.org()?, &a.body()?).await?) })
    }),
    ("getNotificationChannel", |c, a| {
        Box::pin(async move { ver(c.get_notification_channel(a.org()?, a.p(0)).await?) })
    }),
    ("replaceNotificationChannel", |c, a| {
        Box::pin(async move {
            ver(c
                .replace_notification_channel(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("deleteNotificationChannel", |c, a| {
        Box::pin(async move {
            c.delete_notification_channel(a.org()?, a.p(0), a.rev()?)
                .await?;
            Ok(Out::Empty)
        })
    }),
    ("testNotificationChannel", |c, a| {
        Box::pin(async move { val(c.test_notification_channel(a.org()?, a.p(0)).await?) })
    }),
    ("listNotificationRules", |c, a| {
        Box::pin(async move { val(c.list_notification_rules(a.org()?).await?) })
    }),
    ("createNotificationRule", |c, a| {
        Box::pin(async move { ver(c.create_notification_rule(a.org()?, &a.body()?).await?) })
    }),
    ("replaceNotificationRule", |c, a| {
        Box::pin(async move {
            ver(c
                .replace_notification_rule(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("deleteNotificationRule", |c, a| {
        Box::pin(async move {
            c.delete_notification_rule(a.org()?, a.p(0), a.rev()?)
                .await?;
            Ok(Out::Empty)
        })
    }),
    ("listNotificationDeliveries", |c, a| {
        Box::pin(async move {
            val(c
                .list_notification_deliveries(a.org()?, &a.query()?)
                .await?)
        })
    }),
    ("retryNotificationDelivery", |c, a| {
        Box::pin(async move { val(c.retry_notification_delivery(a.org()?, a.p(0)).await?) })
    }),
    ("listNotifications", |c, a| {
        Box::pin(async move { val(c.list_notifications(a.org()?, &a.query()?).await?) })
    }),
    ("getUnreadNotificationCount", |c, a| {
        Box::pin(async move { val(c.get_unread_notification_count(a.org()?).await?) })
    }),
    ("readAllNotifications", |c, a| {
        Box::pin(async move { val(c.read_all_notifications(a.org()?, &a.body()?).await?) })
    }),
    ("readNotification", |c, a| {
        Box::pin(async move { val(c.read_notification(a.org()?, a.p(0)).await?) })
    }),
    ("listNotificationDestinations", |c, a| {
        Box::pin(async move { val(c.list_notification_destinations().await?) })
    }),
    ("createNotificationDestination", |c, a| {
        Box::pin(async move { ver(c.create_notification_destination(&a.body()?).await?) })
    }),
    ("replaceNotificationDestination", |c, a| {
        Box::pin(async move {
            ver(c
                .replace_notification_destination(a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("deleteNotificationDestination", |c, a| {
        Box::pin(async move {
            c.delete_notification_destination(a.p(0), a.rev()?).await?;
            Ok(Out::Empty)
        })
    }),
    ("previewChange", |c, a| {
        Box::pin(async move { val(c.preview_change(a.org()?, &a.body()?).await?) })
    }),
    ("listChanges", |c, a| {
        Box::pin(async move { val(c.list_changes(a.org()?, &a.query()?).await?) })
    }),
    ("createChange", |c, a| {
        Box::pin(async move { val(c.create_change(a.org()?, &a.body()?).await?) })
    }),
    ("getChange", |c, a| {
        Box::pin(async move { ver(c.get_change(a.org()?, a.p(0)).await?) })
    }),
    ("previewExistingChange", |c, a| {
        Box::pin(async move { val(c.preview_existing_change(a.org()?, a.p(0)).await?) })
    }),
    ("confirmChange", |c, a| {
        Box::pin(async move {
            ver(c
                .confirm_change(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("cancelChange", |c, a| {
        Box::pin(async move { ver(c.cancel_change(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("resolveChange", |c, a| {
        Box::pin(async move {
            ver(c
                .resolve_change(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listChangeCycleBlocks", |c, a| {
        Box::pin(async move { val(c.list_change_cycle_blocks(a.org()?, &a.query()?).await?) })
    }),
    ("releaseChangeCycleBlock", |c, a| {
        Box::pin(async move {
            ver(c
                .release_change_cycle_block(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getChangeSettings", |c, a| {
        Box::pin(async move { ver(c.get_change_settings(a.org()?).await?) })
    }),
    ("putChangeSettings", |c, a| {
        Box::pin(async move {
            ver(c
                .put_change_settings(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getWritePolicy", |c, a| {
        Box::pin(async move { ver(c.get_write_policy(a.org()?).await?) })
    }),
    ("putWritePolicy", |c, a| {
        Box::pin(async move { ver(c.put_write_policy(a.org()?, a.rev()?, &a.body()?).await?) })
    }),
    ("getAutomationSettings", |c, a| {
        Box::pin(async move { ver(c.get_automation_settings(a.org()?).await?) })
    }),
    ("putAutomationSettings", |c, a| {
        Box::pin(async move {
            ver(c
                .put_automation_settings(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listAutomationAuthorizations", |c, a| {
        Box::pin(async move {
            val(c
                .list_automation_authorizations(a.org()?, &a.query()?)
                .await?)
        })
    }),
    ("createAutomationAuthorization", |c, a| {
        Box::pin(async move {
            ver(c
                .create_automation_authorization(a.org()?, &a.body()?)
                .await?)
        })
    }),
    ("getAutomationAuthorization", |c, a| {
        Box::pin(async move { ver(c.get_automation_authorization(a.org()?, a.p(0)).await?) })
    }),
    ("renewAutomationAuthorization", |c, a| {
        Box::pin(async move {
            ver(c
                .renew_automation_authorization(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("revokeAutomationAuthorization", |c, a| {
        Box::pin(async move {
            ver(c
                .revoke_automation_authorization(a.org()?, a.p(0), a.rev()?)
                .await?)
        })
    }),
    ("listWriteAuthorizations", |c, a| {
        Box::pin(async move { val(c.list_write_authorizations(a.org()?, &a.query()?).await?) })
    }),
    ("getWriteAuthorization", |c, a| {
        Box::pin(async move { ver(c.get_write_authorization(a.org()?, a.p(0)).await?) })
    }),
    ("revokeWriteAuthorization", |c, a| {
        Box::pin(async move {
            ver(c
                .revoke_write_authorization(a.org()?, a.p(0), a.rev()?)
                .await?)
        })
    }),
    ("listServiceAccounts", |c, a| {
        Box::pin(async move { val(c.list_service_accounts(a.org()?, &a.query()?).await?) })
    }),
    ("createServiceAccount", |c, a| {
        Box::pin(async move { ver(c.create_service_account(a.org()?, &a.body()?).await?) })
    }),
    ("getServiceAccount", |c, a| {
        Box::pin(async move { ver(c.get_service_account(a.org()?, a.p(0)).await?) })
    }),
    ("updateServiceAccount", |c, a| {
        Box::pin(async move {
            ver(c
                .update_service_account(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("revokeServiceAccount", |c, a| {
        Box::pin(async move { ver(c.revoke_service_account(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("adoptServiceAccount", |c, a| {
        Box::pin(async move {
            ver(c
                .adopt_service_account(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listServiceAccountTokens", |c, a| {
        Box::pin(async move {
            val(c
                .list_service_account_tokens(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("issueServiceAccountToken", |c, a| {
        Box::pin(async move {
            val(c
                .issue_service_account_token(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("revokeServiceAccountToken", |c, a| {
        Box::pin(async move {
            val(c
                .revoke_service_account_token(a.org()?, a.p(0), a.p(1))
                .await?)
        })
    }),
    ("listDiscoveryScopes", |c, a| {
        Box::pin(async move { val(c.list_discovery_scopes(a.org()?, &a.query()?).await?) })
    }),
    ("createDiscoveryScope", |c, a| {
        Box::pin(async move { ver(c.create_discovery_scope(a.org()?, &a.body()?).await?) })
    }),
    ("getDiscoveryScope", |c, a| {
        Box::pin(async move { ver(c.get_discovery_scope(a.org()?, a.p(0)).await?) })
    }),
    ("updateDiscoveryScope", |c, a| {
        Box::pin(async move {
            ver(c
                .update_discovery_scope(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("removeDiscoveryScope", |c, a| {
        Box::pin(async move { ver(c.remove_discovery_scope(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("listDiscoveryRuns", |c, a| {
        Box::pin(async move { val(c.list_discovery_runs(a.org()?, &a.query()?).await?) })
    }),
    ("createDiscoveryRun", |c, a| {
        Box::pin(async move { acc(c.create_discovery_run(a.org()?, &a.body()?).await?) })
    }),
    ("getDiscoveryRun", |c, a| {
        Box::pin(async move { ver(c.get_discovery_run(a.org()?, a.p(0)).await?) })
    }),
    ("cancelDiscoveryRun", |c, a| {
        Box::pin(async move { ver(c.cancel_discovery_run(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("listPortChecks", |c, a| {
        Box::pin(async move { val(c.list_port_checks(a.org()?, &a.query()?).await?) })
    }),
    ("createPortCheck", |c, a| {
        Box::pin(async move { acc(c.create_port_check(a.org()?, &a.body()?).await?) })
    }),
    ("getPortCheck", |c, a| {
        Box::pin(async move { ver(c.get_port_check(a.org()?, a.p(0)).await?) })
    }),
    ("cancelPortCheck", |c, a| {
        Box::pin(async move { ver(c.cancel_port_check(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("listDiscoveryRunCandidates", |c, a| {
        Box::pin(async move {
            val(c
                .list_discovery_run_candidates(a.org()?, a.p(0), &a.query()?)
                .await?)
        })
    }),
    ("listDiscoveryCandidates", |c, a| {
        Box::pin(async move { val(c.list_discovery_candidates(a.org()?, &a.query()?).await?) })
    }),
    ("getDiscoveryCandidate", |c, a| {
        Box::pin(async move { ver(c.get_discovery_candidate(a.org()?, a.p(0)).await?) })
    }),
    ("ignoreDiscoveryCandidate", |c, a| {
        Box::pin(async move {
            ver(c
                .ignore_discovery_candidate(a.org()?, a.p(0), a.rev()?)
                .await?)
        })
    }),
    ("restoreDiscoveryCandidate", |c, a| {
        Box::pin(async move {
            ver(c
                .restore_discovery_candidate(a.org()?, a.p(0), a.rev()?)
                .await?)
        })
    }),
    ("registerDiscoveryCandidate", |c, a| {
        Box::pin(async move {
            ver(c
                .register_discovery_candidate(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getTopologyGraph", |c, a| {
        Box::pin(async move { val(c.get_topology_graph(a.org()?, &a.query()?).await?) })
    }),
    ("listTopologyLinks", |c, a| {
        Box::pin(async move { val(c.list_topology_links(a.org()?, &a.query()?).await?) })
    }),
    ("createTopologyLink", |c, a| {
        Box::pin(async move { ver(c.create_topology_link(a.org()?, &a.body()?).await?) })
    }),
    ("getTopologyLink", |c, a| {
        Box::pin(async move { ver(c.get_topology_link(a.org()?, a.p(0)).await?) })
    }),
    ("updateTopologyLink", |c, a| {
        Box::pin(async move {
            ver(c
                .update_topology_link(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("deleteTopologyLink", |c, a| {
        Box::pin(async move { ver(c.delete_topology_link(a.org()?, a.p(0), a.rev()?).await?) })
    }),
    ("resolveTopologyLink", |c, a| {
        Box::pin(async move {
            ver(c
                .resolve_topology_link(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listTopologyNodes", |c, a| {
        Box::pin(async move { val(c.list_topology_nodes(a.org()?, &a.query()?).await?) })
    }),
    ("bindTopologyNode", |c, a| {
        Box::pin(async move { val(c.bind_topology_node(a.org()?, a.p(0), &a.body()?).await?) })
    }),
    ("unbindTopologyNode", |c, a| {
        Box::pin(async move { val(c.unbind_topology_node(a.org()?, a.p(0)).await?) })
    }),
    ("refreshTopology", |c, a| {
        Box::pin(async move { acc(c.refresh_topology(a.org()?, &a.body()?).await?) })
    }),
    ("getTopologySettings", |c, a| {
        Box::pin(async move { ver(c.get_topology_settings(a.org()?).await?) })
    }),
    ("putTopologySettings", |c, a| {
        Box::pin(async move {
            ver(c
                .put_topology_settings(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("getAssetNeighbors", |c, a| {
        Box::pin(async move { val(c.get_asset_neighbors(a.org()?, a.p(0)).await?) })
    }),
    ("createTerminalSession", |c, a| {
        Box::pin(async move {
            val(c
                .create_terminal_session(a.org()?, a.p(0), &a.body()?)
                .await?)
        })
    }),
    ("getTerminalAvailability", |c, a| {
        Box::pin(async move { val(c.get_terminal_availability(a.org()?, a.p(0)).await?) })
    }),
    ("getTerminalCredentials", |c, a| {
        Box::pin(async move { ver(c.get_terminal_credentials(a.org()?, a.p(0)).await?) })
    }),
    ("putTerminalCredentials", |c, a| {
        Box::pin(async move {
            ver(c
                .put_terminal_credentials(a.org()?, a.p(0), a.rev()?, &a.body()?)
                .await?)
        })
    }),
    ("listTerminalSessions", |c, a| {
        Box::pin(async move { val(c.list_terminal_sessions(a.org()?, &a.query()?).await?) })
    }),
    ("getTerminalSession", |c, a| {
        Box::pin(async move { val(c.get_terminal_session(a.org()?, a.p(0)).await?) })
    }),
    ("closeTerminalSession", |c, a| {
        Box::pin(async move { val(c.close_terminal_session(a.org()?, a.p(0)).await?) })
    }),
    ("downloadTerminalRecording", |c, a| {
        Box::pin(async move { dl(c.download_terminal_recording(a.org()?, a.p(0)).await?) })
    }),
    ("getTerminalSettings", |c, a| {
        Box::pin(async move { ver(c.get_terminal_settings(a.org()?).await?) })
    }),
    ("putTerminalSettings", |c, a| {
        Box::pin(async move {
            ver(c
                .put_terminal_settings(a.org()?, a.rev()?, &a.body()?)
                .await?)
        })
    }),
];
