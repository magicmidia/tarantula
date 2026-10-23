<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\RoleCatalog;
use App\Support\ServerPage;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class MembershipController extends Controller
{
    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $encoded = rawurlencode($organizationId);
        $grantState = in_array($request->query('grant_state'), self::GRANT_STATES, true) ? (string) $request->query('grant_state') : '';
        $membersQuery = http_build_query(array_filter(['limit' => 50, 'cursor' => ServerPage::cursor($request->query('cursor'))]));
        $grantsQuery = http_build_query(array_filter(['limit' => 50, 'cursor' => ServerPage::cursor($request->query('grants_cursor')), 'state' => $grantState]));
        try {
            // Em paralelo; cada leitura falha sozinha (uma lista fora do ar não derruba a tela inteira).
            $results = $api->getMany($token, [
                'me' => '/api/v1/auth/me',
                'memberships' => "/api/v1/organizations/$encoded/memberships?$membersQuery",
                'roles' => '/api/v1/roles',
                'grants' => "/api/v1/organizations/$encoded/operator-grants?$grantsQuery",
                'limits' => "/api/v1/organizations/$encoded/operator-grant-limits",
                'sites' => "/api/v1/organizations/$encoded/sites?limit=100",
            ]);
        } catch (\Throwable) {
            $results = [];
        }
        foreach ($results as $result) {
            if ($result instanceof ServerResponse && $result->unauthorized()) {
                return $this->expired($request);
            }
        }
        $identity = $results['me'] ?? null;
        $memberships = $results['memberships'] ?? null;
        if ($memberships instanceof ServerResponse && in_array($memberships->status(), [403, 404], true)) {
            abort($memberships->status());
        }

        $page = $memberships instanceof ServerResponse && $memberships->successful() ? ($memberships->json() ?? []) : [];
        $ready = $memberships instanceof ServerResponse && $memberships->successful();
        $limits = $results['limits'] ?? null;
        $sites = ServerPage::from($results['sites'] ?? null);

        return Inertia::render('Organizations/Members', [
            'user' => $identity instanceof ServerResponse && $identity->successful() ? $identity->json() : $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'members' => $page['data'] ?? [],
            'nextCursor' => $page['next_cursor'] ?? null,
            // Contagens por papel na tela só valem quando esta página cobre todos os vínculos.
            'listComplete' => $ready && ! ServerPage::cursor($request->query('cursor')) && ($page['next_cursor'] ?? null) === null,
            'serverState' => $ready ? 'ready' : 'unavailable',
            'success' => $request->session()->get('success'),
            // W1: papéis (fonte única), permissões de operação, limites, sites e, sob demanda, ativos para o escopo.
            'roles' => RoleCatalog::from($results['roles'] ?? null),
            'grants' => ServerPage::from($results['grants'] ?? null) + ['filter' => $grantState],
            'grantLimits' => [
                'state' => $limits instanceof ServerResponse && $limits->successful() && is_array($limits->json('data')) ? 'ready' : 'unavailable',
                'data' => $limits instanceof ServerResponse && $limits->successful() && is_array($limits->json('data')) ? array_values($limits->json('data')) : [],
            ],
            'sites' => ['state' => $sites['state'], 'data' => $this->named($sites['data'], 'name')],
            'assetOptions' => Inertia::optional(fn () => $this->assetOptions($api, $token, $organizationId)),
        ]);
    }

    private const GRANT_STATES = ['scheduled', 'active', 'expired', 'revoked'];

    /** @param list<mixed> $items
     * @return list<array{id:string,name:string}> */
    private function named(array $items, string $field): array
    {
        $named = [];
        foreach ($items as $item) {
            if (is_array($item) && is_string($item['id'] ?? null) && is_string($item[$field] ?? null)) {
                $named[] = ['id' => $item['id'], 'name' => $item[$field]];
            }
        }

        return $named;
    }

    /**
     * Ativos para escolher o escopo "um ativo" (recarga parcial, só quando a pessoa escolhe esse escopo). Primeira página
     * (100): `more` avisa quando há outros.
     *
     * @return array{state:string,data:list<array{id:string,name:string}>,more:bool}
     */
    private function assetOptions(ServerApi $api, string $token, string $organizationId): array
    {
        try {
            $response = $api->request($token)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/assets?limit=100');
        } catch (\Throwable) {
            return ['state' => 'unavailable', 'data' => [], 'more' => false];
        }
        $page = ServerPage::from($response);
        $assets = [];
        foreach ($page['data'] as $asset) {
            if (is_array($asset) && is_string($asset['id'] ?? null)) {
                $name = (string) ($asset['display_name'] ?? '') !== '' ? $asset['display_name'] : ($asset['hostname'] ?? $asset['id']);
                $assets[] = ['id' => $asset['id'], 'name' => (string) $name];
            }
        }

        return ['state' => $page['state'], 'data' => $assets, 'more' => $page['nextCursor'] !== null];
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'username' => ['required', 'string', 'max:64'],
            'role' => ['required', 'in:organization_administrator,operator,reader'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->post('/api/v1/organizations/'.rawurlencode($organizationId).'/memberships', [
                    'username' => $input['username'],
                    'role' => $input['role'],
                ]);
        } catch (\Throwable) {
            return $this->uncertain('membership');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('membership');
        }
        if ($response->status() === 403) {
            return back()->withErrors(['membership' => 'Sua conta não pode administrar membros desta organização.']);
        }
        if ($response->status() === 404) {
            abort(404);
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, ['username', 'role'], 'membership')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            return back()->withErrors(['membership' => $response->status() === 409
                ? 'A conta já possui vínculo ou a chave foi usada com dados diferentes.'
                : 'Não foi possível criar o vínculo.']);
        }

        return redirect()->route('organizations.members.index', $organizationId)->with('success', 'Vínculo criado.');
    }

    public function update(Request $request, string $organizationId, string $userId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'role' => ['required', 'in:organization_administrator,operator,reader'],
            'status' => ['required', 'in:active,revoked'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders([
                    'If-Match' => '"'.$input['revision'].'"',
                    'Idempotency-Key' => $input['idempotency_key'],
                ])
                ->patch('/api/v1/organizations/'.rawurlencode($organizationId).'/memberships/'.rawurlencode($userId), [
                    'role' => $input['role'],
                    'status' => $input['status'],
                ]);
        } catch (\Throwable) {
            return $this->uncertain('membership');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('membership');
        }
        if ($response->status() === 403) {
            return back()->withErrors(['membership' => 'Sua conta não pode administrar membros desta organização.']);
        }
        if ($response->status() === 404) {
            abort(404);
        }
        if ($response->status() === 412) {
            return back()->withErrors(['membership' => 'Este vínculo mudou desde a última leitura. Atualize a lista antes de editar.']);
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, [], 'membership')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            return back()->withErrors(['membership' => 'Não foi possível atualizar o vínculo.']);
        }

        return redirect()->route('organizations.members.index', $organizationId)->with('success', 'Vínculo atualizado.');
    }
}
