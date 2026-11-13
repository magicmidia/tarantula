//! Os parametros de consulta tipados do `api-client` montados dos `--flags` (os campos sao `pub`, os
//! `pairs()` sao do cliente). Uma linha por estrutura; `tests/coverage.rs` confere que a tabela e estas linhas
//! falam dos mesmos campos.

use tarantula_api_client::{PageQuery, models::*};

use crate::args::{CliError, FromQuery, Query};

macro_rules! query {
    ($t:ty { $($f:ident : $k:ident),* $(,)? }) => {
        impl FromQuery for $t {
            fn from_query(q: &Query) -> Result<Self, CliError> {
                Ok(Self { $($f: q.$k(stringify!($f))?),* })
            }
        }
    };
}

query!(ComparePolicyRevisionsQuery { from: r, to: r });
query!(DownloadAgentLogsQuery {
    level: s,
    component: s,
    code: s,
    since: i,
    until: i
});
query!(EvaluateChangeWindowsQuery { asset: r, at: i });
query!(ExportOrganizationAssetsQuery {
    q: s,
    status: s,
    observed_status: s,
    tag: s,
    site_id: s,
    vendor: s
});
query!(GetAgentLogsQuery {
    level: s,
    component: s,
    code: s,
    since: i,
    until: i,
    after: s,
    limit: i
});
query!(GetAssetVersionContentQuery { representation: s });
query!(GetComplianceSummaryQuery {
    site: s,
    policy: s,
    days: i
});
query!(GetTopologyGraphQuery {
    site: s,
    focus: s,
    depth: i,
    include_stale: b,
    limit: i,
    group: s,
    expand: s
});
query!(ImportOrganizationAssetsQuery { mode: r });
impl FromQuery for ListAlertsQuery {
    fn from_query(q: &Query) -> Result<Self, CliError> {
        Ok(Self {
            cursor: q.s("cursor")?,
            limit: q.i("limit")?,
            state: q.s("state")?,
            severity: q.s("severity")?,
            r#type: q.s("type")?,
            asset: q.s("asset")?,
            agent: q.s("agent")?,
            silenced: q.b("silenced")?,
        })
    }
}
query!(ListAssetComplianceQuery {
    cursor: s,
    limit: i,
    policy: s
});
query!(ListAssetHostKeysQuery { state: s });
query!(ListAuditEventsQuery {
    cursor: s,
    limit: i,
    actor_id: s,
    action: s,
    outcome: s,
    from_unix_seconds: i,
    to_unix_seconds: i
});
impl FromQuery for SearchGlobalQuery {
    fn from_query(q: &Query) -> Result<Self, CliError> {
        Ok(Self {
            q: q.r("q")?,
            organization_id: q.s("organization_id")?,
            r#type: q.s("type")?,
            cursor: q.s("cursor")?,
            limit: q.i("limit")?,
        })
    }
}
query!(ListAutomationAuthorizationsQuery {
    cursor: s,
    limit: i,
    state: s,
    policy: s
});
query!(ListChangeCycleBlocksQuery { released: b });
query!(ListChangeWindowsQuery {
    cursor: s,
    limit: i,
    state: s,
    enabled: b
});
query!(ListChangesQuery {
    cursor: s,
    limit: i,
    state: s,
    asset: s,
    origin: s,
    rule: s
});
query!(ListCollectionsQuery {
    cursor: s,
    limit: i,
    asset_id: s
});
query!(ListComplianceChangesQuery {
    cursor: s,
    limit: i,
    policy: s,
    asset: s,
    outcome: s
});
query!(ListCredentialsQuery {
    cursor: s,
    limit: i,
    q: s
});
query!(ListDeviceModelsQuery {
    cursor: s,
    limit: i,
    model_id: s
});
query!(ListDiscoveryCandidatesQuery {
    cursor: s,
    limit: i,
    state: s,
    scope: s,
    run: s,
    network: s
});
query!(ListDiscoveryRunCandidatesQuery {
    cursor: s,
    limit: i,
    state: s,
    network: s
});
query!(ListDiscoveryRunsQuery {
    cursor: s,
    limit: i,
    state: s,
    scope: s
});
query!(ListGitDestinationExportsQuery {
    cursor: s,
    limit: i,
    state: s
});
query!(ListNotificationDeliveriesQuery {
    cursor: s,
    limit: i,
    state: s,
    channel: s,
    alert: s
});
query!(ListNotificationsQuery {
    cursor: s,
    limit: i,
    unread: b,
    severity: s,
    kind: s
});
query!(ListOperatorGrantsQuery {
    cursor: s,
    limit: i,
    user_id: s,
    capability: s,
    state: s
});
query!(ListOrganizationAssetsQuery {
    cursor: s,
    limit: i,
    q: s,
    status: s,
    observed_status: s,
    tag: s,
    site_id: s,
    vendor: s,
    sort: s,
    deleted: s
});
query!(ListOrganizationAuditEventsQuery {
    cursor: s,
    limit: i,
    actor_id: s,
    action: s,
    outcome: s,
    from_unix_seconds: i,
    to_unix_seconds: i
});
query!(ListPoliciesQuery {
    cursor: s,
    limit: i,
    status: s,
    mode: s,
    q: s
});
query!(ListPolicyExceptionsQuery {
    cursor: s,
    limit: i,
    state: s
});
query!(ListPolicyResultsQuery {
    cursor: s,
    limit: i,
    outcome: s,
    severity: s,
    site: s,
    rule: s
});
query!(ListPolicySimulationAffectedQuery {
    cursor: s,
    limit: i,
    rule: s,
    outcome: s
});
query!(ListPortChecksQuery {
    cursor: s,
    limit: i,
    state: s
});
query!(ListScheduleExecutionsQuery {
    cursor: s,
    limit: i,
    source: s
});
query!(ListSchedulesQuery {
    cursor: s,
    limit: i,
    kind: s,
    state: s,
    asset_id: s
});
query!(ListServerRunsQuery {
    cursor: s,
    limit: i,
    kind: s,
    source: s
});
query!(ListServiceAccountsQuery {
    cursor: s,
    limit: i,
    state: s,
    q: s
});
query!(ListSitesQuery {
    cursor: s,
    limit: i,
    q: s
});
query!(ListTopologyLinksQuery {
    cursor: s,
    limit: i,
    state: s,
    source: s,
    confidence: s,
    asset: s,
    include_stale: b
});
query!(ListTopologyNodesQuery {
    cursor: s,
    limit: i,
    kind: s,
    unbound: b
});
query!(ListWriteAuthorizationsQuery {
    cursor: s,
    limit: i,
    change: s,
    state: s
});
query!(ListTerminalSessionsQuery {
    cursor: s,
    limit: i,
    state: s,
    asset: s,
    user: s,
    mode: s
});
query!(PageQuery {
    cursor: s,
    limit: i
});
