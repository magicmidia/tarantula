<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsServerMutations;
use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Inertia\Inertia;
use Inertia\Response;

class OrganizationController extends Controller
{
    use SendsServerMutations;

    public function store(Request $request, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'name' => ['required', 'string', 'max:160'],
            'idempotency_key' => self::idempotencyKeyRules(required: false),
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => ($input['idempotency_key'] ?? null) ?: (string) Str::uuid()])
                ->post('/api/v1/organizations', ['name' => $input['name']]);
        } catch (\Throwable) {
            return $this->uncertain('organization');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('organization');
        }
        if ($response->status() === 403) {
            return back()->withErrors(['organization' => 'Sua conta não tem permissão para criar organizações.']);
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, ['name'], 'organization')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            return back()->withErrors(['organization' => $response->status() === 409
                ? 'A chave de operação foi reutilizada com dados diferentes.'
                : 'Não foi possível criar a organização.']);
        }

        return redirect($this->landing())->with('success', 'Organização criada.');
    }

    public function updateStatus(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'status' => ['required', 'in:active,suspended'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders([
                    'If-Match' => '"'.$input['revision'].'"',
                    'Idempotency-Key' => $input['idempotency_key'],
                ])
                ->patch('/api/v1/organizations/'.rawurlencode($organizationId), ['status' => $input['status']]);
        } catch (\Throwable) {
            return $this->uncertain('organization', sameKey: false);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('organization', sameKey: false);
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, [], 'organization')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            $message = match ($response->status()) {
                403 => 'Somente um administrador global pode suspender ou reativar organizações.',
                404 => 'A organização não existe nesta instalação.',
                412 => 'A organização foi alterada desde a leitura. Atualize a lista.',
                default => 'Não foi possível alterar o estado da organização.',
            };

            return back()->withErrors(['organization' => $message]);
        }

        return redirect($this->landing())->with('success', 'Estado da organização atualizado pelo SERVER.');
    }

    /**
     * W1: renomear (PATCH com If-Match). Nome duplicado (409 `organization_name_exists`, sem distinguir caixa) vira erro do
     * campo `name`; só o administrador global renomeia, e o SERVER decide.
     */
    public function rename(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'name' => ['required', 'string', 'max:160'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->mutate($request, $api, 'PATCH', '/api/v1/organizations/'.rawurlencode($organizationId), ['name' => $input['name']], [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], 'organization', ['name'], [
            'organization_name_exists' => ['name', 'Já existe uma organização com este nome (maiúsculas e minúsculas não diferenciam).'],
            403 => ['organization', 'Somente um administrador global pode renomear organizações.'],
            404 => ['organization', 'A organização não existe nesta instalação.'],
            409 => ['organization', 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
            412 => ['organization', 'A organização foi alterada desde a leitura. Atualize a lista.'],
            428 => ['organization', 'A organização foi alterada desde a leitura. Atualize a lista.'],
        ]);

        return $result instanceof RedirectResponse ? $result : redirect($this->landing())->with('success', 'Organização renomeada pelo SERVER.');
    }

    public function index(Request $request, ServerApi $api): Response|RedirectResponse
    {
        return $this->list($request, $api, 'Organizations/Index');
    }

    public function settings(Request $request, ServerApi $api): Response|RedirectResponse
    {
        return $this->list($request, $api, 'Settings/Organizations', checks: true);
    }

    /** A lista existe em três telas (Visão geral do administrador global, página de administração e Configurações): volta-se à de origem. */
    private function landing(): string
    {
        return match (parse_url(url()->previous(), PHP_URL_PATH)) {
            '/settings/organizations' => route('settings.organizations', absolute: false),
            '/' => route('overview', absolute: false),
            default => route('organizations.index', absolute: false),
        };
    }

    /**
     * @param  bool  $checks  Configurações > Organizações: junta o interruptor da consulta remota de senhas (DEC-108) de cada
     *                        organização, lido do SERVER (GET por organização; 403 = sem permissão para ver/alterar).
     */
    private function list(Request $request, ServerApi $api, string $component, bool $checks = false): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        if ($checks && $this->mustChangePassword($request)) {
            return $this->restricted($request, $api, $token);
        }
        $query = ['limit' => 50];
        if (is_string($request->query('cursor')) && $request->query('cursor') !== '') {
            $query['cursor'] = $request->query('cursor');
        }
        try {
            $userResponse = $api->request($token)->get('/api/v1/auth/me');
            $organizationsResponse = $api->request($token)->get('/api/v1/organizations?'.http_build_query($query));
            if ($userResponse->unauthorized() || $organizationsResponse->unauthorized()) {
                return $this->expired($request);
            }
            if ($checks && $this->mustChangePassword($request)) {
                return $this->restricted($request, $api, $token);
            }
            if (! $userResponse->successful() || ! $organizationsResponse->successful()) {
                return Inertia::render($component, [
                    'user' => $request->session()->get('server_user'),
                    'organizations' => [],
                    'nextCursor' => null,
                    'serverState' => 'unavailable',
                    'success' => $request->session()->get('success'),
                ] + ($checks ? ['passwordChecks' => [], 'secondFactorPolicies' => [], 'restricted' => false] : []));
            }
            $user = $userResponse->json();
            $request->session()->put('server_user', $user);
            $page = $organizationsResponse->json() ?? [];

            return Inertia::render($component, [
                'user' => $user,
                'organizations' => $page['data'] ?? [],
                'nextCursor' => $page['next_cursor'] ?? null,
                'serverState' => 'ready',
                'success' => $request->session()->get('success'),
            ] + ($checks ? ['passwordChecks' => $this->passwordChecks($api, $token, $page['data'] ?? []), 'secondFactorPolicies' => $this->secondFactorPolicies($api, $token, $page['data'] ?? []), 'restricted' => false] : []));
        } catch (\Throwable) {
            return Inertia::render($component, [
                'user' => $request->session()->get('server_user'),
                'organizations' => [],
                'nextCursor' => null,
                'serverState' => 'unavailable',
                'success' => $request->session()->get('success'),
            ] + ($checks ? ['passwordChecks' => [], 'secondFactorPolicies' => [], 'restricted' => false] : []));
        }
    }

    private function mustChangePassword(Request $request): bool
    {
        return $request->session()->get('must_change_password') === true;
    }

    /**
     * Troca de senha pendente (DEC-108): o SERVER recusa a lista de organizações e libera só o interruptor da consulta.
     * Quem lista as organizações é o `/auth/me` (DEC-111: `password_check_organizations`, só com a pendência), relido aqui
     * e guardado na sessão; a tela mostra só o interruptor delas. Sem lista (SERVER antigo ou nenhuma organização
     * ativa), diz isso em vez de inventar. Se o `/auth/me` já informa que a pendência acabou, volta à tela completa.
     */
    private function restricted(Request $request, ServerApi $api, string $token): Response|RedirectResponse
    {
        try {
            $me = $api->request($token)->get('/api/v1/auth/me');
        } catch (\Throwable) {
            $me = null;
        }
        if ($me?->unauthorized()) {
            return $this->expired($request);
        }
        if ($me?->successful() && ! $this->mustChangePassword($request)) {
            return redirect()->route('settings.organizations');
        }
        $known = ServerApi::passwordCheckOrganizations($request->session()->get('password_check_organizations'));
        try {
            $checks = $this->passwordChecks($api, $token, $known);
        } catch (\Throwable) {
            $checks = [];
        }

        return Inertia::render('Settings/Organizations', [
            'user' => $request->session()->get('server_user'),
            'organizations' => array_map(fn (array $item) => ['id' => $item['id'], 'name' => $item['name'], 'status' => 'active', 'revision' => 1], $known),
            'nextCursor' => null,
            'serverState' => 'ready',
            'success' => $request->session()->get('success'),
            'passwordChecks' => $checks,
            'secondFactorPolicies' => [],
            'restricted' => true,
        ]);
    }

    /**
     * Interruptor da consulta remota de cada organização. Falha de uma não derruba as outras.
     *
     * @param  array<int,mixed>  $organizations
     * @return array<string,array{state:string,enabled?:bool,revision?:int,affected_accounts?:int|null}>
     */
    private function passwordChecks(ServerApi $api, string $token, array $organizations): array
    {
        $paths = [];
        foreach ($organizations as $organization) {
            if (is_array($organization) && is_string($organization['id'] ?? null)) {
                $paths[$organization['id']] = '/api/v1/organizations/'.rawurlencode($organization['id']).'/password-check';
            }
        }
        $checks = [];
        foreach ($api->getMany($token, $paths) as $id => $response) {
            $checks[(string) $id] = match (true) {
                ! $response instanceof ServerResponse => ['state' => 'unavailable'],
                $response->successful() && is_bool($response->json('enabled')) && is_int($response->json('revision')) => ['state' => 'ready', 'enabled' => $response->json('enabled'), 'revision' => $response->json('revision'),
                    // Contas que terão de trocar a senha no próximo login se a consulta for ligada; null = o SERVER não informou.
                    'affected_accounts' => is_int($response->json('affected_accounts')) && $response->json('affected_accounts') >= 0 ? $response->json('affected_accounts') : null],
                in_array($response->status(), [403, 404], true) && $response->json('code') !== 'password_change_required' => ['state' => 'forbidden'],
                default => ['state' => 'unavailable'],
            };
        }

        return $checks;
    }

    /**
     * Segundo fator obrigatório de cada organização (07-T21). Falha de uma não derruba as outras; 403/404 = sem permissão
     * (inclui o administrador cujo fator está desligado numa organização que o exige).
     *
     * @param  array<int,mixed>  $organizations
     * @return array<string,array{state:string,required?:bool,revision?:int,members_without_factor?:int|null}>
     */
    private function secondFactorPolicies(ServerApi $api, string $token, array $organizations): array
    {
        $paths = [];
        foreach ($organizations as $organization) {
            if (is_array($organization) && is_string($organization['id'] ?? null)) {
                $paths[$organization['id']] = '/api/v1/organizations/'.rawurlencode($organization['id']).'/second-factor-policy';
            }
        }
        $policies = [];
        foreach ($api->getMany($token, $paths) as $id => $response) {
            $policies[(string) $id] = match (true) {
                ! $response instanceof ServerResponse => ['state' => 'unavailable'],
                $response->successful() && is_bool($response->json('required')) && is_int($response->json('revision')) => ['state' => 'ready', 'required' => $response->json('required'), 'revision' => $response->json('revision'),
                    'members_without_factor' => is_int($response->json('members_without_factor')) && $response->json('members_without_factor') >= 0 ? $response->json('members_without_factor') : null],
                $response->status() === 403 && $response->json('code') === 'organization_second_factor_required' => ['state' => 'blocked'],
                in_array($response->status(), [403, 404], true) => ['state' => 'forbidden'],
                default => ['state' => 'unavailable'],
            };
        }

        return $policies;
    }
}
