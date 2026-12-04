<?php

use App\Http\Controllers\AgentAdminController;
use App\Http\Controllers\AgentEnrollmentController;
use App\Http\Controllers\AgentLogController;
use App\Http\Controllers\AlertController;
use App\Http\Controllers\AssetController;
use App\Http\Controllers\AssetCredentialController;
use App\Http\Controllers\AssetNeighborsController;
use App\Http\Controllers\AssetOperationsController;
use App\Http\Controllers\AuditController;
use App\Http\Controllers\ChangelogController;
use App\Http\Controllers\ComplianceApiController;
use App\Http\Controllers\ComplianceController;
use App\Http\Controllers\CredentialController;
use App\Http\Controllers\CredentialPolicyController;
use App\Http\Controllers\GitExportController;
use App\Http\Controllers\InstanceController;
use App\Http\Controllers\MaintenanceController;
use App\Http\Controllers\MembershipController;
use App\Http\Controllers\NotificationBellController;
use App\Http\Controllers\NotificationDestinationController;
use App\Http\Controllers\NotificationSettingsController;
use App\Http\Controllers\OperatorGrantController;
use App\Http\Controllers\OrganizationController;
use App\Http\Controllers\OverviewController;
use App\Http\Controllers\PasswordCheckController;
use App\Http\Controllers\PasswordController;
use App\Http\Controllers\ProblemReportController;
use App\Http\Controllers\ProfileController;
use App\Http\Controllers\RetentionController;
use App\Http\Controllers\ScheduleController;
use App\Http\Controllers\SearchController;
use App\Http\Controllers\SecondFactorPolicyController;
use App\Http\Controllers\ServiceAccountController;
use App\Http\Controllers\SessionController;
use App\Http\Controllers\SiteController;
use App\Http\Controllers\StatusScheduleController;
use App\Http\Controllers\TerminalCredentialsController;
use App\Http\Controllers\TerminalRecordingController;
use App\Http\Controllers\TerminalSessionController;
use App\Http\Controllers\TerminalSettingsController;
use App\Http\Controllers\ToolsController;
use App\Http\Controllers\ToolsDiscoveryController;
use App\Http\Controllers\ToolsPortCheckController;
use App\Http\Controllers\TopologyApiController;
use App\Http\Controllers\TopologyController;
use App\Http\Controllers\UserController;
use App\Http\Controllers\WriteSettingsController;
use App\Http\Middleware\EnforcePasswordChange;
use App\Http\Middleware\RequireServerSession;
use Illuminate\Support\Facades\Route;

// IDs de rota: 1 a 64 caracteres de [A-Za-z0-9._-] que não começam por ponto (rejeita ".", ".." e vazio, que
// reescreveriam o caminho da chamada ao SERVER). Cobre UUIDs e os IDs hexadecimais do SERVER.
foreach (['organizationId', 'userId', 'assetId', 'scheduleId', 'grantId'] as $parameter) {
    Route::pattern($parameter, '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
}
Route::pattern('siteId', '[A-Za-z0-9][A-Za-z0-9._-]{0,63}'); // W2

Route::get('/login', [SessionController::class, 'create'])->name('login');
Route::post('/login', [SessionController::class, 'store'])->middleware('throttle:login')->name('login.store');

Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->group(function (): void {
    Route::get('/', [OverviewController::class, 'index'])->name('overview');
    Route::get('/search', [SearchController::class, 'index'])->middleware('throttle:search')->name('search'); // 07-T15: busca global do topo (JSON), 30/min por sessão (AppServiceProvider)
    Route::get('/settings/general', [InstanceController::class, 'index'])->name('settings.general');
    Route::patch('/settings/general', [InstanceController::class, 'update'])->name('settings.general.update');
    Route::get('/settings/security', [PasswordController::class, 'index'])->name('settings.security');
    Route::patch('/settings/security/password-check', [PasswordCheckController::class, 'updateInstallation'])->name('settings.security.password-check.update');
    Route::patch('/organizations/{organizationId}/password-check', [PasswordCheckController::class, 'updateOrganization'])->name('organizations.password-check.update');
    Route::patch('/organizations/{organizationId}/second-factor-policy', [SecondFactorPolicyController::class, 'updateOrganization'])->name('organizations.second-factor-policy.update');
    Route::get('/settings/organizations', [OrganizationController::class, 'settings'])->name('settings.organizations');
    // Rota antiga: mantida por compatibilidade com links e favoritos.
    Route::redirect('/account/password', '/settings/security')->name('account.password.index');
    Route::post('/account/password', [PasswordController::class, 'update'])->name('account.password.update');
    Route::post('/account/totp', [PasswordController::class, 'rotateTotp'])->name('account.totp.rotate');
    // 07-T19 (DEC-139): o segundo fator é opcional por conta; o SERVER decide (senha atual + código, sessão viva).
    Route::post('/account/mfa/disable', [PasswordController::class, 'disableMfa'])->name('account.mfa.disable');
    Route::post('/account/mfa/enable', [PasswordController::class, 'enableMfa'])->name('account.mfa.enable');
    Route::get('/organizations', [OrganizationController::class, 'index'])->name('organizations.index');
    Route::post('/organizations', [OrganizationController::class, 'store'])->name('organizations.store');
    Route::get('/users', [UserController::class, 'index'])->name('users.index');
    Route::post('/users', [UserController::class, 'store'])->name('users.store');
    Route::patch('/users/{userId}', [UserController::class, 'updateStatus'])->name('users.status');
    Route::patch('/organizations/{organizationId}', [OrganizationController::class, 'updateStatus'])->name('organizations.status');
    Route::get('/organizations/{organizationId}/members', [MembershipController::class, 'index'])->name('organizations.members.index');
    Route::get('/organizations/{organizationId}/assets', [AssetController::class, 'index'])->name('organizations.assets.index');
    // W3: antes de `/assets/{assetId}` (o detalhe aceitaria "export" como id).
    Route::get('/organizations/{organizationId}/assets/export', [AssetController::class, 'export'])->name('organizations.assets.export');
    Route::get('/organizations/{organizationId}/status-schedules', [StatusScheduleController::class, 'index'])->name('organizations.status-schedules.index');
    Route::get('/organizations/{organizationId}/agent-enrollment-grants', [AgentEnrollmentController::class, 'index'])->name('organizations.agent-enrollment.index');
    Route::post('/organizations/{organizationId}/agent-enrollment-grants', [AgentEnrollmentController::class, 'store'])->name('organizations.agent-enrollment.store');
    Route::delete('/organizations/{organizationId}/agent-enrollment-grants/{grantId}', [AgentEnrollmentController::class, 'destroy'])->name('organizations.agent-enrollment.destroy');
    // A4: o AGENT da organização (rótulo, revogar o vínculo, reinscrever). O `agentId` é validado no controlador (o padrão global vem depois).
    Route::patch('/organizations/{organizationId}/agents/{agentId}', [AgentAdminController::class, 'update'])->name('organizations.agents.update');
    Route::post('/organizations/{organizationId}/agents/{agentId}/revoke-binding', [AgentAdminController::class, 'revokeBinding'])->name('organizations.agents.revoke-binding');
    Route::post('/organizations/{organizationId}/agents/{agentId}/reconfirm-binding', [AgentAdminController::class, 'reconfirmBinding'])->name('organizations.agents.reconfirm-binding');
    Route::post('/organizations/{organizationId}/agents/{agentId}/reenrollment-grants', [AgentAdminController::class, 'reenroll'])->name('organizations.agents.reenroll');
    Route::post('/organizations/{organizationId}/status-schedules', [StatusScheduleController::class, 'store'])->name('organizations.status-schedules.store');
    Route::patch('/organizations/{organizationId}/status-schedules/{scheduleId}', [StatusScheduleController::class, 'update'])->name('organizations.status-schedules.update');
    Route::delete('/organizations/{organizationId}/status-schedules/{scheduleId}', [StatusScheduleController::class, 'destroy'])->name('organizations.status-schedules.destroy');
    Route::post('/organizations/{organizationId}/assets', [AssetController::class, 'store'])->name('organizations.assets.store');
    Route::patch('/organizations/{organizationId}/assets/{assetId}', [AssetController::class, 'update'])->name('organizations.assets.update');
    Route::post('/organizations/{organizationId}/members', [MembershipController::class, 'store'])->name('organizations.members.store');
    Route::patch('/organizations/{organizationId}/members/{userId}', [MembershipController::class, 'update'])->name('organizations.members.update');
    Route::post('/logout', [SessionController::class, 'destroy'])->name('logout');

    // --- W2: Dispositivos (detalhe, excluir, restaurar) e Sites ---
    Route::get('/organizations/{organizationId}/assets/{assetId}', [AssetController::class, 'show'])->name('organizations.assets.show');
    Route::delete('/organizations/{organizationId}/assets/{assetId}', [AssetController::class, 'destroy'])->name('organizations.assets.destroy');
    Route::post('/organizations/{organizationId}/assets/{assetId}/restore', [AssetController::class, 'restore'])->name('organizations.assets.restore');
    Route::get('/organizations/{organizationId}/sites', [SiteController::class, 'index'])->name('organizations.sites.index');
    Route::post('/organizations/{organizationId}/sites', [SiteController::class, 'store'])->name('organizations.sites.store');
    Route::patch('/organizations/{organizationId}/sites/{siteId}', [SiteController::class, 'update'])->name('organizations.sites.update');
    Route::delete('/organizations/{organizationId}/sites/{siteId}', [SiteController::class, 'destroy'])->name('organizations.sites.destroy');
    // --- fim W2 ---
});

// --- W1 (trilha W1: usuários, segurança, organizações e permissões de operação; 01R-T11). Bloco próprio, no fim, para a integração. ---
// sessionId = UUID público da sessão (o SERVER recusa o resto; aqui o formato barra o que reescreveria o caminho da chamada).
Route::pattern('sessionId', '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}');
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->group(function (): void {
    Route::get('/users/{userId}', [UserController::class, 'show'])->name('users.show');
    Route::patch('/users/{userId}/profile', [UserController::class, 'updateProfile'])->name('users.profile.update');
    Route::delete('/users/{userId}/sessions', [UserController::class, 'revokeSessions'])->name('users.sessions.destroy');
    Route::delete('/users/{userId}/sessions/{sessionId}', [UserController::class, 'revokeSession'])->name('users.sessions.revoke');
    Route::patch('/account/profile', [ProfileController::class, 'update'])->name('account.profile.update');
    Route::post('/account/sessions/revoke-others', [ProfileController::class, 'revokeOthers'])->name('account.sessions.revoke-others');
    Route::delete('/account/sessions/{sessionId}', [ProfileController::class, 'revokeSession'])->name('account.sessions.revoke');
    Route::patch('/organizations/{organizationId}/name', [OrganizationController::class, 'rename'])->name('organizations.rename');
    Route::post('/organizations/{organizationId}/operator-grants', [OperatorGrantController::class, 'store'])->name('organizations.operator-grants.store');
    Route::patch('/organizations/{organizationId}/operator-grants/{grantId}', [OperatorGrantController::class, 'update'])->name('organizations.operator-grants.update');
    Route::delete('/organizations/{organizationId}/operator-grants/{grantId}', [OperatorGrantController::class, 'destroy'])->name('organizations.operator-grants.destroy');
});

// --- W3 (trilha W3: Atividade, Changelog e importação/exportação CSV de dispositivos; 01R-T11). Bloco próprio, no fim, para a integração. ---
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->group(function (): void {
    Route::get('/activity', [AuditController::class, 'installation'])->name('activity.index');
    Route::get('/organizations/{organizationId}/activity', [AuditController::class, 'organization'])->name('organizations.activity.index');
    Route::get('/changelog', [ChangelogController::class, 'index'])->name('changelog.index');
    Route::post('/organizations/{organizationId}/assets/import', [AssetController::class, 'import'])->name('organizations.assets.import');
});

// --- V3 (trilha WEB V3: operações no detalhe do dispositivo; 03-T20/T21). Bloco próprio, no fim, para a integração. ---
foreach (['collectionId', 'hostKeyId'] as $parameter) {
    Route::pattern($parameter, '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
}
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/organizations/{organizationId}')->group(function (): void {
    Route::get('/assets/{assetId}/collections', [AssetOperationsController::class, 'collections'])->name('organizations.assets.collections.index');
    Route::post('/assets/{assetId}/collections', [AssetOperationsController::class, 'collect'])->name('organizations.assets.collections.store');
    Route::post('/assets/{assetId}/collections/{collectionId}/cancel', [AssetOperationsController::class, 'cancel'])->name('organizations.assets.collections.cancel');
    Route::post('/assets/{assetId}/host-keys', [AssetOperationsController::class, 'registerHostKey'])->name('organizations.assets.host-keys.store');
    Route::patch('/assets/{assetId}/host-keys/{hostKeyId}', [AssetOperationsController::class, 'decideHostKey'])->name('organizations.assets.host-keys.update');
    Route::put('/assets/{assetId}/rest-trust', [AssetOperationsController::class, 'setRestTrust'])->name('organizations.assets.rest-trust.update');
    Route::delete('/assets/{assetId}/rest-trust', [AssetOperationsController::class, 'revokeRestTrust'])->name('organizations.assets.rest-trust.destroy');
    Route::put('/assets/{assetId}/organization-transport-policy', [AssetOperationsController::class, 'setOrganizationTransport'])->name('organizations.assets.org-transport.update');
    Route::patch('/assets/{assetId}/transport-policy', [AssetOperationsController::class, 'setAssetTransport'])->name('organizations.assets.transport.update');
});

// --- V4 (trilha V4: Credenciais, vínculos por dispositivo, Retenção e política de entrega de credenciais; 03-T21). Bloco próprio, no fim, para a integração. ---
Route::pattern('credentialId', '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
Route::pattern('versionId', '[0-9a-f]{32}');
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->group(function (): void {
    Route::get('/organizations/{organizationId}/credentials', [CredentialController::class, 'index'])->name('credentials.index');
    Route::post('/organizations/{organizationId}/credentials', [CredentialController::class, 'store'])->name('credentials.store');
    Route::patch('/organizations/{organizationId}/credentials/{credentialId}', [CredentialController::class, 'update'])->name('credentials.update');
    Route::put('/organizations/{organizationId}/credentials/{credentialId}/secret', [CredentialController::class, 'replaceSecret'])->name('credentials.secret');
    Route::delete('/organizations/{organizationId}/credentials/{credentialId}', [CredentialController::class, 'destroy'])->name('credentials.destroy');
    Route::get('/organizations/{organizationId}/assets/{assetId}/credentials', [AssetCredentialController::class, 'index'])->name('assets.credentials.index');
    Route::post('/organizations/{organizationId}/assets/{assetId}/credentials', [AssetCredentialController::class, 'store'])->name('assets.credentials.store');
    Route::patch('/organizations/{organizationId}/assets/{assetId}/credentials/{credentialId}', [AssetCredentialController::class, 'update'])->name('assets.credentials.update');
    Route::delete('/organizations/{organizationId}/assets/{assetId}/credentials/{credentialId}', [AssetCredentialController::class, 'destroy'])->name('assets.credentials.destroy');
    Route::get('/organizations/{organizationId}/retention', [RetentionController::class, 'show'])->name('retention.show');
    Route::put('/organizations/{organizationId}/retention', [RetentionController::class, 'update'])->name('retention.update');
    Route::post('/organizations/{organizationId}/retention/runs', [RetentionController::class, 'run'])->name('retention.run');
    Route::put('/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/protection', [RetentionController::class, 'protect'])->name('retention.protect');
    Route::delete('/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/protection', [RetentionController::class, 'unprotect'])->name('retention.unprotect');
    Route::get('/organizations/{organizationId}/credential-policy', [CredentialPolicyController::class, 'show'])->name('credential-policy.show');
    Route::put('/organizations/{organizationId}/credential-policy', [CredentialPolicyController::class, 'update'])->name('credential-policy.update');
});

// --- W3-T20 (trilha W3: Exportação Git em Configurações; 03-T17/T20). Bloco próprio, no fim, para a integração. ---
Route::pattern('destinationId', '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/organizations/{organizationId}/git-export')->group(function (): void {
    Route::get('/', [GitExportController::class, 'show'])->name('git-export.show');
    Route::post('/destinations', [GitExportController::class, 'store'])->name('git-export.store');
    Route::patch('/destinations/{destinationId}', [GitExportController::class, 'update'])->name('git-export.update');
    Route::delete('/destinations/{destinationId}', [GitExportController::class, 'destroy'])->name('git-export.destroy');
    Route::post('/destinations/{destinationId}/test', [GitExportController::class, 'test'])->name('git-export.test');
    Route::post('/destinations/{destinationId}/run', [GitExportController::class, 'run'])->name('git-export.run');
    Route::post('/destinations/{destinationId}/acknowledge-divergence', [GitExportController::class, 'acknowledge'])->name('git-export.acknowledge');
});

// --- 04-T13 (trilha WEB-T13: Conformidade — políticas, resultados, simulação/importação e mudanças). Bloco próprio, no fim, para a integração. ---
foreach (['policyId', 'simulationId', 'exceptionId', 'changeId', 'blockId'] as $parameter) {
    Route::pattern($parameter, '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
}
Route::pattern('authorizationId', '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/organizations/{organizationId}/compliance')->group(function (): void {
    Route::get('/', [ComplianceController::class, 'index'])->name('compliance.index');
    Route::get('/changes', [ComplianceController::class, 'changes'])->name('compliance.changes');
    Route::get('/policies/{policyId}', [ComplianceController::class, 'show'])->name('compliance.policies.show');
    // JSON: o navegador chama estas rotas para ler e operar sem recarregar a página; cada uma só repassa ao SERVER.
    Route::prefix('/api')->group(function (): void {
        Route::get('/pickers', [ComplianceApiController::class, 'pickers'])->name('compliance.api.pickers');
        Route::get('/overview', [ComplianceApiController::class, 'overview'])->name('compliance.api.overview');
        Route::get('/assets', [ComplianceApiController::class, 'assets'])->name('compliance.api.assets');
        Route::post('/policies', [ComplianceApiController::class, 'create'])->name('compliance.api.policies.create');
        Route::put('/policies/{policyId}/draft', [ComplianceApiController::class, 'saveDraft'])->name('compliance.api.draft.save');
        Route::post('/policies/{policyId}/draft', [ComplianceApiController::class, 'restoreDraft'])->name('compliance.api.draft.restore');
        Route::delete('/policies/{policyId}/draft', [ComplianceApiController::class, 'discardDraft'])->name('compliance.api.draft.discard');
        Route::post('/policies/{policyId}/publish', [ComplianceApiController::class, 'publish'])->name('compliance.api.publish');
        Route::post('/policies/{policyId}/retire', [ComplianceApiController::class, 'retire'])->name('compliance.api.retire');
        Route::post('/policies/{policyId}/duplicate', [ComplianceApiController::class, 'duplicate'])->name('compliance.api.duplicate');
        Route::get('/policies/{policyId}/revisions-diff', [ComplianceApiController::class, 'revisionsDiff'])->name('compliance.api.revisions-diff');
        Route::post('/policies/{policyId}/exceptions', [ComplianceApiController::class, 'createException'])->name('compliance.api.exceptions.create');
        Route::delete('/policies/{policyId}/exceptions/{exceptionId}', [ComplianceApiController::class, 'revokeException'])->name('compliance.api.exceptions.revoke');
        Route::post('/policies/{policyId}/simulate', [ComplianceApiController::class, 'simulate'])->name('compliance.api.simulate');
        Route::get('/policies/{policyId}/simulations/{simulationId}', [ComplianceApiController::class, 'simulation'])->name('compliance.api.simulation');
        Route::get('/policies/{policyId}/simulations/{simulationId}/affected', [ComplianceApiController::class, 'affected'])->name('compliance.api.affected');
        Route::post('/policies/{policyId}/simulations/{simulationId}/cancel', [ComplianceApiController::class, 'cancelSimulation'])->name('compliance.api.simulation.cancel');
        Route::post('/policies/{policyId}/import-reference', [ComplianceApiController::class, 'importReference'])->name('compliance.api.import-reference');
        Route::post('/policies/{policyId}/from-diff', [ComplianceApiController::class, 'fromDiff'])->name('compliance.api.from-diff');
        Route::post('/changes/preview', [ComplianceApiController::class, 'previewChange'])->name('compliance.api.changes.preview');
        Route::post('/assets/{assetId}/versions/{versionId}/restore', [ComplianceApiController::class, 'restoreVersion'])->name('compliance.api.versions.restore');
        Route::post('/changes', [ComplianceApiController::class, 'createChange'])->name('compliance.api.changes.create');
        Route::get('/changes/{changeId}', [ComplianceApiController::class, 'change'])->name('compliance.api.changes.show');
        Route::post('/changes/{changeId}/preview', [ComplianceApiController::class, 'previewExisting'])->name('compliance.api.changes.preview-existing');
        Route::post('/changes/{changeId}/confirm', [ComplianceApiController::class, 'confirmChange'])->name('compliance.api.changes.confirm');
        Route::post('/changes/{changeId}/cancel', [ComplianceApiController::class, 'cancelChange'])->name('compliance.api.changes.cancel');
        Route::post('/changes/{changeId}/resolve', [ComplianceApiController::class, 'resolveChange'])->name('compliance.api.changes.resolve');
        Route::get('/change-cycle-blocks', [ComplianceApiController::class, 'cycleBlocks'])->name('compliance.api.cycle-blocks');
        Route::post('/change-cycle-blocks/{blockId}/release', [ComplianceApiController::class, 'releaseCycleBlock'])->name('compliance.api.cycle-blocks.release');
        Route::get('/change-settings', [ComplianceApiController::class, 'settings'])->name('compliance.api.settings.show');
        Route::put('/change-settings', [ComplianceApiController::class, 'updateSettings'])->name('compliance.api.settings.update');
        // 07-T18 (correção automática, P-47): a chave da organização e as autorizações. Só repassa; papel e TOTP são do SERVER.
        Route::get('/automation-settings', [ComplianceApiController::class, 'automationSettings'])->name('compliance.api.automation.settings');
        Route::put('/automation-settings', [ComplianceApiController::class, 'updateAutomationSettings'])->name('compliance.api.automation.settings.update');
        Route::get('/automation-authorizations', [ComplianceApiController::class, 'automationAuthorizations'])->name('compliance.api.automation.index');
        Route::post('/automation-authorizations', [ComplianceApiController::class, 'createAutomationAuthorization'])->name('compliance.api.automation.create');
        Route::get('/automation-authorizations/{authorizationId}', [ComplianceApiController::class, 'automationAuthorization'])->name('compliance.api.automation.show');
        Route::put('/automation-authorizations/{authorizationId}', [ComplianceApiController::class, 'renewAutomationAuthorization'])->name('compliance.api.automation.renew');
        Route::delete('/automation-authorizations/{authorizationId}', [ComplianceApiController::class, 'revokeAutomationAuthorization'])->name('compliance.api.automation.revoke');
    });
});
// --- 04-T14 (trilha WEB-T14: Alertas, Notificações, Agendas e janelas, Logs do AGENT e Relatório de problema). Bloco próprio, no fim, para a integração. ---
foreach (['alertId', 'notificationId', 'channelId', 'ruleId', 'deliveryId', 'reportId', 'windowId', 'executionId'] as $parameter) {
    Route::pattern($parameter, '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
}
Route::pattern('agentId', '[0-9a-fA-F]{32}');
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/organizations/{organizationId}')->group(function (): void {
    // `alerts/settings` antes de `alerts/{alertId}` (o detalhe aceitaria "settings" como id).
    Route::get('/alerts', [AlertController::class, 'index'])->name('alerts.index');
    Route::get('/alerts/settings', [AlertController::class, 'settings'])->name('alerts.settings');
    Route::put('/alerts/settings', [AlertController::class, 'updateSettings'])->name('alerts.settings.update');
    Route::get('/alerts/{alertId}', [AlertController::class, 'show'])->name('alerts.show');
    Route::post('/alerts/{alertId}/acknowledge', [AlertController::class, 'acknowledge'])->name('alerts.acknowledge');
    Route::post('/alerts/{alertId}/silence', [AlertController::class, 'silence'])->name('alerts.silence');
    Route::post('/alerts/{alertId}/resolve', [AlertController::class, 'resolve'])->name('alerts.resolve');

    Route::get('/agent-logs', [AgentLogController::class, 'index'])->name('agent-logs.index');
    Route::get('/agents/list', [AgentLogController::class, 'agentList'])->name('agents.list');
    Route::get('/agents/{agentId}/logs/poll', [AgentLogController::class, 'poll'])->name('agent-logs.poll');
    Route::get('/agents/{agentId}/logs/download', [AgentLogController::class, 'download'])->name('agent-logs.download');
    Route::post('/problem-reports', [ProblemReportController::class, 'store'])->name('problem-reports.store');
    Route::get('/problem-reports/{reportId}/download', [ProblemReportController::class, 'download'])->name('problem-reports.download');

    // Sino: só repassa a sessão e a organização (o SERVER entrega as notificações de quem chama; nada de `user_id`).
    Route::get('/bell/count', [NotificationBellController::class, 'count'])->name('bell.count');
    Route::get('/bell/items', [NotificationBellController::class, 'items'])->name('bell.items');
    Route::post('/bell/read-all', [NotificationBellController::class, 'readAll'])->name('bell.read-all');
    Route::post('/bell/{notificationId}/read', [NotificationBellController::class, 'read'])->name('bell.read');

    Route::get('/settings/notifications', [NotificationSettingsController::class, 'show'])->name('notifications.settings');
    Route::post('/notification-channels', [NotificationSettingsController::class, 'storeChannel'])->name('notification-channels.store');
    Route::put('/notification-channels/{channelId}', [NotificationSettingsController::class, 'updateChannel'])->name('notification-channels.update');
    Route::delete('/notification-channels/{channelId}', [NotificationSettingsController::class, 'destroyChannel'])->name('notification-channels.destroy');
    Route::post('/notification-channels/{channelId}/test', [NotificationSettingsController::class, 'testChannel'])->name('notification-channels.test');
    Route::post('/notification-rules', [NotificationSettingsController::class, 'storeRule'])->name('notification-rules.store');
    Route::put('/notification-rules/{ruleId}', [NotificationSettingsController::class, 'updateRule'])->name('notification-rules.update');
    Route::delete('/notification-rules/{ruleId}', [NotificationSettingsController::class, 'destroyRule'])->name('notification-rules.destroy');
    Route::post('/notification-deliveries/{deliveryId}/retry', [NotificationSettingsController::class, 'retryDelivery'])->name('notification-deliveries.retry');

    Route::get('/schedules', [ScheduleController::class, 'index'])->name('schedules.index');
    Route::post('/schedules', [ScheduleController::class, 'store'])->name('schedules.store');
    Route::put('/schedules/{scheduleId}', [ScheduleController::class, 'update'])->name('schedules.update');
    Route::post('/schedules/{scheduleId}/pause', [ScheduleController::class, 'pause'])->name('schedules.pause');
    Route::post('/schedules/{scheduleId}/resume', [ScheduleController::class, 'resume'])->name('schedules.resume');
    Route::post('/schedules/{scheduleId}/run', [ScheduleController::class, 'run'])->name('schedules.run');
    Route::delete('/schedules/{scheduleId}', [ScheduleController::class, 'destroy'])->name('schedules.destroy');
    Route::post('/schedules/{scheduleId}/executions/{executionId}/cancel', [ScheduleController::class, 'cancelExecution'])->name('schedules.executions.cancel');
    Route::post('/change-windows', [ScheduleController::class, 'storeWindow'])->name('change-windows.store');
    Route::put('/change-windows/{windowId}', [ScheduleController::class, 'updateWindow'])->name('change-windows.update');
    Route::delete('/change-windows/{windowId}', [ScheduleController::class, 'destroyWindow'])->name('change-windows.destroy');
});
// Destinos de webhook da INSTALAÇÃO (só o administrador global; o SERVER recusa os demais).
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->group(function (): void {
    Route::get('/settings/notification-destinations', [NotificationDestinationController::class, 'show'])->name('notification-destinations.show');
    Route::post('/settings/notification-destinations', [NotificationDestinationController::class, 'store'])->name('notification-destinations.store');
    Route::put('/settings/notification-destinations/{destinationId}', [NotificationDestinationController::class, 'update'])->name('notification-destinations.update');
    Route::delete('/settings/notification-destinations/{destinationId}', [NotificationDestinationController::class, 'destroy'])->name('notification-destinations.destroy');
});

// --- 05-T6/T10 (trilha WEB-T6: Topologia, Ferramentas e painel Vizinhos). Bloco próprio, no fim, para a integração. ---
// As rotas `/topology/api` e `/tools/api` respondem JSON e só repassam ao SERVER (a decisão é dele); o layout do grafo é calculado no navegador.
foreach (['linkId', 'nodeId', 'scopeId', 'runId', 'candidateId', 'checkId'] as $parameter) {
    Route::pattern($parameter, '[A-Za-z0-9][A-Za-z0-9._-]{0,63}');
}
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/organizations/{organizationId}')->group(function (): void {
    Route::get('/topology', [TopologyController::class, 'index'])->name('topology.index');
    Route::prefix('/topology/api')->group(function (): void {
        Route::get('/graph', [TopologyApiController::class, 'graph'])->name('topology.api.graph');
        Route::get('/links', [TopologyApiController::class, 'links'])->name('topology.api.links');
        Route::post('/links', [TopologyApiController::class, 'createLink'])->name('topology.api.links.create');
        Route::get('/links/{linkId}', [TopologyApiController::class, 'link'])->name('topology.api.links.show');
        Route::put('/links/{linkId}', [TopologyApiController::class, 'updateLink'])->name('topology.api.links.update');
        Route::delete('/links/{linkId}', [TopologyApiController::class, 'deleteLink'])->name('topology.api.links.delete');
        Route::post('/links/{linkId}/resolve', [TopologyApiController::class, 'resolveLink'])->name('topology.api.links.resolve');
        Route::get('/nodes', [TopologyApiController::class, 'nodes'])->name('topology.api.nodes');
        Route::post('/nodes/{nodeId}/bind', [TopologyApiController::class, 'bind'])->name('topology.api.nodes.bind');
        Route::post('/nodes/{nodeId}/unbind', [TopologyApiController::class, 'unbind'])->name('topology.api.nodes.unbind');
        Route::post('/refresh', [TopologyApiController::class, 'refresh'])->name('topology.api.refresh');
        Route::get('/settings', [TopologyApiController::class, 'settings'])->name('topology.api.settings.show');
        Route::put('/settings', [TopologyApiController::class, 'updateSettings'])->name('topology.api.settings.update');
        Route::get('/pickers', [TopologyApiController::class, 'pickers'])->name('topology.api.pickers');
    });
    Route::get('/assets/{assetId}/neighbors', [AssetNeighborsController::class, 'show'])->name('assets.neighbors');

    Route::get('/tools', [ToolsController::class, 'index'])->name('tools.index');
    Route::prefix('/tools/api')->group(function (): void {
        Route::get('/scopes', [ToolsDiscoveryController::class, 'scopes'])->name('tools.api.scopes');
        Route::post('/scopes', [ToolsDiscoveryController::class, 'createScope'])->name('tools.api.scopes.create');
        Route::put('/scopes/{scopeId}', [ToolsDiscoveryController::class, 'updateScope'])->name('tools.api.scopes.update');
        Route::delete('/scopes/{scopeId}', [ToolsDiscoveryController::class, 'removeScope'])->name('tools.api.scopes.remove');
        Route::get('/runs', [ToolsDiscoveryController::class, 'runs'])->name('tools.api.runs');
        Route::post('/runs', [ToolsDiscoveryController::class, 'createRun'])->name('tools.api.runs.create');
        Route::get('/runs/{runId}', [ToolsDiscoveryController::class, 'run'])->name('tools.api.runs.show');
        Route::post('/runs/{runId}/cancel', [ToolsDiscoveryController::class, 'cancelRun'])->name('tools.api.runs.cancel');
        Route::get('/candidates', [ToolsDiscoveryController::class, 'candidates'])->name('tools.api.candidates');
        Route::post('/candidates/{candidateId}/ignore', [ToolsDiscoveryController::class, 'ignore'])->name('tools.api.candidates.ignore');
        Route::post('/candidates/{candidateId}/restore', [ToolsDiscoveryController::class, 'restore'])->name('tools.api.candidates.restore');
        Route::post('/candidates/{candidateId}/register', [ToolsDiscoveryController::class, 'register'])->name('tools.api.candidates.register');
        Route::get('/pickers', [ToolsDiscoveryController::class, 'pickers'])->name('tools.api.pickers');
        Route::post('/port-checks', [ToolsPortCheckController::class, 'create'])->name('tools.api.port-checks.create');
        Route::get('/port-checks/{checkId}', [ToolsPortCheckController::class, 'show'])->name('tools.api.port-checks.show');
        Route::post('/port-checks/{checkId}/cancel', [ToolsPortCheckController::class, 'cancel'])->name('tools.api.port-checks.cancel');
    });
});

// --- WEB-T9 (05-T9: terminal remoto, v1 somente leitura). O PHP só emite o ticket e repassa o fluxo da gravação; o WebSocket é do navegador ao SERVER. Bloco próprio, no fim, para a integração. ---
Route::pattern('terminalSessionId', '[0-9a-f]{32}');
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/organizations/{organizationId}')->group(function (): void {
    Route::post('/assets/{assetId}/terminal-sessions', [TerminalSessionController::class, 'store'])->name('terminal-sessions.store');
    Route::post('/terminal-sessions/{terminalSessionId}/close', [TerminalSessionController::class, 'close'])->name('terminal-sessions.close');
    Route::get('/terminal-sessions/{terminalSessionId}/recording', [TerminalRecordingController::class, 'download'])->name('terminal-sessions.recording');
    // WEB-T9b: administração do terminal (Configurações e a declaração da credencial somente-leitura). Quem pode e o TOTP são do SERVER.
    Route::get('/settings/terminal', [TerminalSettingsController::class, 'show'])->name('terminal-settings.show');
    Route::put('/settings/terminal', [TerminalSettingsController::class, 'update'])->name('terminal-settings.update');
    // A7: escrita offline (DEC-020/035): política da organização e autorizações de escrita. Quem pode, a prova fresca e a revogação são do SERVER.
    Route::get('/settings/write', [WriteSettingsController::class, 'show'])->name('write-settings.show');
    Route::put('/settings/write', [WriteSettingsController::class, 'update'])->name('write-settings.update');
    Route::post('/write-authorizations/{authorizationId}/revoke', [WriteSettingsController::class, 'revoke'])->where('authorizationId', '[0-9a-f]{32}')->name('write-authorizations.revoke');
    Route::get('/assets/{assetId}/terminal-credentials/candidates', [TerminalCredentialsController::class, 'candidates'])->name('terminal-credentials.candidates');
    Route::put('/assets/{assetId}/terminal-credentials', [TerminalCredentialsController::class, 'update'])->name('terminal-credentials.update');
});

// --- 06-T10 (contas de serviço e tokens; DEC-131). O PHP só adapta: papel, escopo, TOTP e limites são do SERVER. Bloco próprio, no fim, para a integração. ---
// A página que pode exibir o valor de um token (uma única vez) nunca é guardada por cache do navegador nem de intermediário.
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/organizations/{organizationId}/service-accounts')->group(function (): void {
    Route::get('/', [ServiceAccountController::class, 'index'])->middleware('cache.headers:no_store;private')->name('organizations.service-accounts.index');
    Route::post('/', [ServiceAccountController::class, 'store'])->name('organizations.service-accounts.store');
    Route::patch('/{accountId}', [ServiceAccountController::class, 'update'])->name('organizations.service-accounts.update');
    Route::delete('/{accountId}', [ServiceAccountController::class, 'destroy'])->name('organizations.service-accounts.destroy');
    Route::post('/{accountId}/adopt', [ServiceAccountController::class, 'adopt'])->name('organizations.service-accounts.adopt');
    Route::post('/{accountId}/tokens', [ServiceAccountController::class, 'issueToken'])->name('organizations.service-accounts.tokens.store');
    Route::delete('/{accountId}/tokens/{tokenId}', [ServiceAccountController::class, 'revokeToken'])->name('organizations.service-accounts.tokens.destroy');
});

// --- 07-T17 (manutenção: estado do modo manutenção e da cerca de restauração; liberação da cerca; DEC-138). O PHP só adapta: papel, TOTP e estado são do SERVER. Bloco próprio, no fim, para a integração. ---
// A página nunca é guardada por cache: mostra estado operacional e a liberação é irreversível.
Route::middleware([RequireServerSession::class, EnforcePasswordChange::class])->prefix('/settings/maintenance')->group(function (): void {
    Route::get('/', [MaintenanceController::class, 'show'])->middleware('cache.headers:no_store;private')->name('settings.maintenance');
    Route::post('/toggle', [MaintenanceController::class, 'toggle'])->name('settings.maintenance.toggle');
    Route::post('/restore-hold/release', [MaintenanceController::class, 'release'])->name('settings.maintenance.release');
});
