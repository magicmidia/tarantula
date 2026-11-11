<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\CompliancePanels;
use App\Support\ComplianceShapes;
use App\Support\ServerPage;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Telas de Conformidade (04-T13): lista de políticas com o resumo, detalhe da política (regras, resultados, exceções, versões, escopo) e
 * Mudanças. A WEB não avalia política, não calcula percentual e não decide capacidade: mostra o que o SERVER devolve. Cada leitura chega como
 * estado (`unavailable` nunca vira lista vazia). As operações ficam no ComplianceApiController.
 */
class ComplianceController extends Controller
{
    private const TABS = ['regras', 'resultados', 'excecoes', 'versoes', 'escopo'];

    private const MODES = ['alert', 'fix_with_approval', 'fix_automatically'];

    private const OUTCOMES = ['compliant', 'violation', 'not_applicable', 'insufficient_data', 'error'];

    private const SEVERITIES = ['critical', 'medium', 'low'];

    private const CHANGE_STATES = ['requested', 'authorized', 'prepared', 'started', 'verifying', 'completed', 'failed', 'uncertain', 'cancelled'];

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $panels = $this->panels($request, $organizationId, $api);
        $status = CompliancePanels::oneOf($request->query('status'), ['active', 'retired']) ?? 'active';
        $mode = CompliancePanels::oneOf($request->query('mode'), self::MODES);
        $q = is_string($request->query('q')) ? mb_substr(trim($request->query('q')), 0, 80) : '';
        $query = CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => ServerPage::cursor($request->query('cursor')), 'status' => $status, 'mode' => $mode, 'q' => $q]);
        $policies = $panels->page($panels->base().'/policies?'.http_build_query($query), ComplianceShapes::POLICY_ITEM);
        $summaryRead = $panels->read($panels->base().'/compliance/summary?days=30');
        $summary = ['state' => $summaryRead['state'], 'data' => $summaryRead['state'] === 'ready' ? ComplianceShapes::summary($summaryRead['json']) : null];
        if ($summary['state'] === 'ready' && $summary['data'] === null) {
            $summary['state'] = 'unavailable';
        }
        if ($panels->unauthorized()) {
            return $this->expired($request);
        }
        if ($policies['state'] === 'not_found') {
            abort(404);
        }
        $user = $request->session()->get('server_user');

        return Inertia::render('Compliance/Index', [
            'user' => $user, 'organizationId' => $organizationId,
            'state' => $policies['state'] === 'ready' ? 'ready' : $policies['state'],
            'policies' => $policies, 'summary' => $summary,
            'access' => $policies['state'] === 'ready' ? $panels->access((bool) ($user['is_global_administrator'] ?? false)) : ['manage' => false, 'apply' => false],
            'filters' => ['status' => $status, 'mode' => $mode, 'q' => $q], 'success' => $request->session()->get('success'),
        ]);
    }

    public function show(Request $request, string $organizationId, string $policyId, ServerApi $api): Response|RedirectResponse
    {
        $panels = $this->panels($request, $organizationId, $api);
        $base = $panels->base().'/policies/'.rawurlencode($policyId);
        $tab = CompliancePanels::oneOf($request->query('tab'), self::TABS) ?? 'regras';
        $read = $panels->read($base);
        if ($panels->unauthorized()) {
            return $this->expired($request);
        }
        if ($read['state'] === 'not_found') {
            abort(404);
        }
        $user = $request->session()->get('server_user');
        $props = ['user' => $user, 'organizationId' => $organizationId, 'tab' => $tab, 'state' => $read['state'], 'policy' => null, 'summary' => ['state' => 'unavailable', 'data' => null],
            'results' => null, 'exceptions' => null, 'revisions' => null, 'filters' => [], 'access' => ['manage' => false, 'apply' => false], 'success' => $request->session()->get('success')];
        $policy = $read['state'] === 'ready' ? ComplianceShapes::policy($read['json']) : null;
        if ($read['state'] === 'ready' && $policy === null) {
            $props['state'] = 'unavailable';
        }
        if ($policy === null) {
            return Inertia::render('Compliance/Show', $props);
        }
        $props['policy'] = $policy;
        $props['access'] = $panels->access((bool) ($user['is_global_administrator'] ?? false));
        $summaryRead = $panels->read($panels->base().'/compliance/summary?'.http_build_query(['policy' => $policyId, 'days' => 30]));
        $summary = $summaryRead['state'] === 'ready' ? ComplianceShapes::summary($summaryRead['json']) : null;
        $props['summary'] = ['state' => $summaryRead['state'] === 'ready' && $summary === null ? 'unavailable' : $summaryRead['state'], 'data' => $summary];

        $cursor = ServerPage::cursor($request->query('cursor'));
        if ($tab === 'resultados') {
            $f = ['outcome' => CompliancePanels::oneOf($request->query('outcome'), self::OUTCOMES), 'severity' => CompliancePanels::oneOf($request->query('severity'), self::SEVERITIES),
                'rule' => is_string($request->query('rule')) && preg_match('/^[a-z][a-z0-9_]{0,31}$/D', $request->query('rule')) === 1 ? $request->query('rule') : null];
            $props['filters'] = $f;
            $props['results'] = $panels->page($base.'/results?'.http_build_query(CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => $cursor] + $f)),
                ComplianceShapes::POLICY_RESULT + ['outcome' => 's', 'severity' => 's', 'reason' => '?s', 'evidence' => 'a'],
                fn (array $row, mixed $raw): ?array => ComplianceShapes::result($raw, ComplianceShapes::POLICY_RESULT));
        } elseif ($tab === 'excecoes') {
            $state = CompliancePanels::oneOf($request->query('state'), ['active', 'expired', 'revoked']);
            $props['filters'] = ['state' => $state];
            $props['exceptions'] = $panels->page($base.'/exceptions?'.http_build_query(CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => $cursor, 'state' => $state])), ComplianceShapes::EXCEPTION);
        } elseif ($tab === 'versoes') {
            $props['revisions'] = $panels->page($base.'/revisions?'.http_build_query(CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => $cursor])), ComplianceShapes::REVISION);
        }
        if ($panels->unauthorized()) {
            return $this->expired($request);
        }

        return Inertia::render('Compliance/Show', $props);
    }

    /** Mudanças: lista da organização (leitura de todo membro), configuração de escrita só para administradores. */
    public function changes(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $panels = $this->panels($request, $organizationId, $api);
        $state = CompliancePanels::oneOf($request->query('state'), self::CHANGE_STATES);
        $asset = CompliancePanels::id($request->query('asset'));
        $open = CompliancePanels::id($request->query('change'));
        $page = $panels->page($panels->base().'/changes?'.http_build_query(CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => ServerPage::cursor($request->query('cursor')), 'state' => $state, 'asset' => $asset])),
            ['id' => 's', 'asset_id' => 's', 'origin' => 's', 'state' => 's', 'row_version' => 'i', 'steps_count' => 'i', 'requested_by' => '?s', 'code' => '?s', 'closed_code' => '?s',
                'action_type' => '?s', 'partial_effect' => '?b', 'cancel_requested_at_unix_seconds' => '?i', 'created_at_unix_seconds' => '?i', 'started_at_unix_seconds' => '?i']);
        if ($panels->unauthorized()) {
            return $this->expired($request);
        }
        if ($page['state'] === 'not_found') {
            abort(404);
        }
        $user = $request->session()->get('server_user');

        return Inertia::render('Compliance/Changes', [
            'user' => $user, 'organizationId' => $organizationId, 'state' => $page['state'], 'changes' => $page,
            'access' => $page['state'] === 'ready' ? $panels->access((bool) ($user['is_global_administrator'] ?? false)) : ['manage' => false, 'apply' => false],
            'filters' => ['state' => $state, 'asset' => $asset], 'open' => $open, 'success' => $request->session()->get('success'),
        ]);
    }

    private function panels(Request $request, string $organizationId, ServerApi $api): CompliancePanels
    {
        return new CompliancePanels($api, (string) $request->session()->get('server_token'), $organizationId);
    }
}
