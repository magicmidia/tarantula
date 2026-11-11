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
 * Telas de Conformidade (04-T13): UMA tela mestre-detalhe como no mockup (lista de políticas à esquerda, política escolhida à direita, URL
 * `?policy={id}&tab=`) e a tela de Mudanças. A WEB não avalia política, não calcula percentual e não decide capacidade: mostra o que o SERVER
 * devolve. Cada leitura chega como estado (`unavailable` nunca vira lista vazia). Os dados da lista e os do detalhe são propriedades separadas
 * (funções), então trocar de política é uma recarga PARCIAL do Inertia que só lê o detalhe. As operações ficam no ComplianceApiController.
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
        $query = CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => ServerPage::cursor($request->query('list_cursor')), 'status' => $status, 'mode' => $mode, 'q' => $q]);
        $policies = $panels->page($panels->base().'/policies?'.http_build_query($query), ComplianceShapes::POLICY_ITEM);
        if ($panels->unauthorized()) {
            return $this->expired($request);
        }
        if ($policies['state'] === 'not_found') {
            abort(404);
        }
        $user = $request->session()->get('server_user');
        // Sem política na URL, a primeira da lista fica escolhida (como o mockup); só a leitura do detalhe depende disso.
        $asked = CompliancePanels::id($request->query('policy'));
        $selected = $asked ?? ($policies['data'][0]['id'] ?? null);
        $tab = CompliancePanels::oneOf($request->query('tab'), self::TABS) ?? 'regras';
        $ready = $policies['state'] === 'ready';
        $memo = [];
        $access = function () use (&$memo, $panels, $user, $ready): array {
            return $memo['access'] ??= $ready ? $panels->access((bool) ($user['is_global_administrator'] ?? false)) : ['manage' => false, 'apply' => false];
        };

        return Inertia::render('Compliance/Index', [
            'user' => $user, 'organizationId' => $organizationId, 'state' => $policies['state'], 'policies' => $policies,
            'filters' => ['status' => $status, 'mode' => $mode, 'q' => $q], 'success' => $request->session()->get('success'),
            'summary' => fn () => $this->summary($panels),
            'automatic' => fn () => $ready ? $this->automatic($panels) : ['state' => 'unavailable', 'completed' => 0, 'total' => 0],
            'access' => $access,
            'selected' => $selected, 'tab' => $tab,
            'detail' => fn () => $ready && $selected !== null ? $this->detail($request, $panels, $selected, $tab, $access()) : null,
        ]);
    }

    /** Endereço antigo da política: segue para a tela única, com a política escolhida. */
    public function show(Request $request, string $organizationId, string $policyId): RedirectResponse
    {
        $keep = array_filter(['tab' => $request->query('tab'), 'cursor' => $request->query('cursor'), 'outcome' => $request->query('outcome'), 'severity' => $request->query('severity'),
            'rule' => $request->query('rule'), 'state' => $request->query('state')], fn ($v) => is_string($v) && $v !== '');

        return redirect('/organizations/'.rawurlencode($organizationId).'/compliance?'.http_build_query(['policy' => $policyId] + $keep));
    }

    /** @return array{state:string,data:?array<string,mixed>} */
    private function summary(CompliancePanels $panels): array
    {
        $read = $panels->read($panels->base().'/compliance/summary?days=30');
        $data = $read['state'] === 'ready' ? ComplianceShapes::summary($read['json']) : null;

        return ['state' => $read['state'] === 'ready' && $data === null ? 'unavailable' : $read['state'], 'data' => $data];
    }

    /**
     * Cartão "Correções automáticas (7 d)": mudanças de origem automática dos últimos 7 dias, lidas do SERVER (a correção automática vem DESLIGADA por
     * padrão: sem adesão da organização e da regra o número é 0 de verdade). Até 100 mudanças; `total` diz o que foi lido.
     *
     * @return array{state:string,completed:int,total:int,failed?:int,capped?:bool}
     */
    private function automatic(CompliancePanels $panels): array
    {
        $page = $panels->page($panels->base().'/changes?'.http_build_query(['limit' => 100, 'origin' => 'automatic']), ['id' => 's', 'state' => 's', 'created_at_unix_seconds' => '?i']);
        if ($page['state'] !== 'ready') {
            return ['state' => $page['state'], 'completed' => 0, 'total' => 0];
        }
        $since = time() - 7 * 86400;
        $week = array_filter($page['data'], fn (array $c): bool => ($c['created_at_unix_seconds'] ?? 0) >= $since);

        return ['state' => 'ready', 'completed' => count(array_filter($week, fn (array $c): bool => $c['state'] === 'completed')), 'total' => count($week),
            'failed' => count(array_filter($week, fn (array $c): bool => $c['state'] === 'failed')), 'capped' => $page['nextCursor'] !== null];
    }

    /**
     * Política escolhida: leitura, resumo dela e a aba aberta. Só o que a aba mostra é lido.
     *
     * @param  array{manage:bool,apply:bool}  $access
     * @return array<string,mixed>
     */
    private function detail(Request $request, CompliancePanels $panels, string $policyId, string $tab, array $access): array
    {
        $base = $panels->base().'/policies/'.rawurlencode($policyId);
        $out = ['state' => 'ready', 'policy' => null, 'summary' => ['state' => 'unavailable', 'data' => null], 'results' => null, 'exceptions' => null, 'revisions' => null, 'filters' => [], 'access' => $access];
        $read = $panels->read($base);
        $out['state'] = $read['state'];
        $policy = $read['state'] === 'ready' ? ComplianceShapes::policy($read['json']) : null;
        if ($read['state'] === 'ready' && $policy === null) {
            $out['state'] = 'unavailable';
        }
        if ($policy === null) {
            return $out;
        }
        $out['policy'] = $policy;
        $summaryRead = $panels->read($panels->base().'/compliance/summary?'.http_build_query(['policy' => $policyId, 'days' => 30]));
        $summary = $summaryRead['state'] === 'ready' ? ComplianceShapes::summary($summaryRead['json']) : null;
        $out['summary'] = ['state' => $summaryRead['state'] === 'ready' && $summary === null ? 'unavailable' : $summaryRead['state'], 'data' => $summary];

        $cursor = ServerPage::cursor($request->query('cursor'));
        if ($tab === 'resultados') {
            $f = ['outcome' => CompliancePanels::oneOf($request->query('outcome'), self::OUTCOMES), 'severity' => CompliancePanels::oneOf($request->query('severity'), self::SEVERITIES),
                'rule' => is_string($request->query('rule')) && preg_match('/^[a-z][a-z0-9_]{0,31}$/D', $request->query('rule')) === 1 ? $request->query('rule') : null];
            $out['filters'] = $f;
            $out['results'] = $panels->page($base.'/results?'.http_build_query(CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => $cursor] + $f)),
                ComplianceShapes::POLICY_RESULT + ['outcome' => 's', 'severity' => 's', 'reason' => '?s', 'evidence' => 'a'],
                fn (array $row, mixed $raw): ?array => ComplianceShapes::result($raw, ComplianceShapes::POLICY_RESULT));
        } elseif ($tab === 'excecoes') {
            $state = CompliancePanels::oneOf($request->query('state'), ['active', 'expired', 'revoked']);
            $out['filters'] = ['state' => $state];
            $out['exceptions'] = $panels->page($base.'/exceptions?'.http_build_query(CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => $cursor, 'state' => $state])), ComplianceShapes::EXCEPTION);
        } elseif ($tab === 'versoes') {
            $out['revisions'] = $panels->page($base.'/revisions?'.http_build_query(CompliancePanels::query(['limit' => CompliancePanels::PAGE, 'cursor' => $cursor])), ComplianceShapes::REVISION);
        }

        return $out;
    }

    /** Mudanças: lista da organização (leitura de todo membro), configuração de escrita e bloqueios de ciclo só para administradores. */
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
