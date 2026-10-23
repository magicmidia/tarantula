<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class MembershipController extends Controller
{
    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $query = ['limit' => 50];
        if (is_string($request->query('cursor')) && $request->query('cursor') !== '') {
            $query['cursor'] = $request->query('cursor');
        }
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $memberships = $api->request($token)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/memberships?'.http_build_query($query));
        } catch (\Throwable) {
            return Inertia::render('Organizations/Members', [
                'user' => $request->session()->get('server_user'),
                'organizationId' => $organizationId,
                'members' => [],
                'nextCursor' => null,
                'listComplete' => false,
                'serverState' => 'unavailable',
            ]);
        }
        if ($identity->unauthorized() || $memberships->unauthorized()) {
            return $this->expired($request);
        }
        if ($memberships->status() === 403 || $memberships->status() === 404) {
            abort($memberships->status());
        }

        $page = $memberships->successful() ? ($memberships->json() ?? []) : [];

        return Inertia::render('Organizations/Members', [
            'user' => $identity->successful() ? $identity->json() : $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'members' => $page['data'] ?? [],
            'nextCursor' => $page['next_cursor'] ?? null,
            // Contagens por papel na tela só valem quando esta página cobre todos os vínculos.
            'listComplete' => $memberships->successful() && ! isset($query['cursor']) && ($page['next_cursor'] ?? null) === null,
            'serverState' => $memberships->successful() ? 'ready' : 'unavailable',
            'success' => $request->session()->get('success'),
        ]);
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
