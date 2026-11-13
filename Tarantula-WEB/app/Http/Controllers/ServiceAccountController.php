<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\RoleCatalog;
use App\Support\ServerPage;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Contas de serviço e tokens (06-T10, DEC-131). O PHP só adapta chamadas e sessão: papel, escopo, elegibilidade, validade, limites,
 * TOTP e estado são do SERVER (a lista de escopos oferecidos vem de `GET /roles`, `service_eligible`; nada de capacidade aqui).
 *
 * O valor de um token é o segredo mais sensível que a WEB toca e aparece UMA vez: a resposta 201 é cifrada com `Crypt`, guardada na
 * sessão e puxada (`pull`) na leitura seguinte como `Inertia::flash` (nunca como prop; ver AgentEnrollmentController, o precedente).
 * Não vai a log, a banco, a URL nem a `Location`; o TOTP digitado vai só ao SERVER e não é guardado.
 */
class ServiceAccountController extends Controller
{
    private const ID = '/^[A-Za-z0-9._-]{1,64}$/D';

    /** Campos que a tela recebe: só o que o contrato do SERVER lista (nada além disso chega ao navegador). */
    private const ACCOUNT_FIELDS = ['id', 'name', 'description', 'role', 'scopes', 'state', 'owner', 'active_tokens', 'revision', 'created_at_unix_seconds', 'updated_at_unix_seconds', 'revoked_at_unix_seconds'];

    private const TOKEN_FIELDS = ['id', 'service_account_id', 'hint', 'label', 'state', 'created_at_unix_seconds', 'expires_at_unix_seconds', 'last_used_at_unix_seconds', 'revoked_at_unix_seconds'];

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $base = $this->base($organizationId);
        $q = $request->query('q');
        $q = is_string($q) ? mb_substr(trim($q), 0, 120) : '';
        $state = in_array($request->query('state'), ['active', 'dormant', 'revoked'], true) ? (string) $request->query('state') : '';
        $list = http_build_query(array_filter(['limit' => 50, 'cursor' => ServerPage::cursor($request->query('cursor')), 'state' => $state, 'q' => $q], fn (mixed $value): bool => $value !== null && $value !== ''));
        $account = $request->query('account');
        $account = is_string($account) && preg_match(self::ID, $account) === 1 ? $account : null;
        $paths = ['me' => '/api/v1/auth/me', 'accounts' => "$base?$list", 'roles' => '/api/v1/roles'];
        if ($account !== null) {
            $paths['account'] = $base.'/'.rawurlencode($account);
            $paths['tokens'] = $base.'/'.rawurlencode($account).'/tokens?limit=50';
        }
        try {
            $results = $api->getMany($token, $paths);
        } catch (\Throwable) {
            $results = [];
        }
        foreach ($results as $result) {
            if ($result instanceof ServerResponse && $result->unauthorized()) {
                return $this->expired($request);
            }
        }
        $accounts = $results['accounts'] ?? null;
        if ($accounts instanceof ServerResponse && $accounts->status() === 404) {
            abort(404);
        }
        $identity = $results['me'] ?? null;
        if ($identity instanceof ServerResponse && $identity->successful()) {
            $request->session()->put('server_user', $identity->json());
        }

        // Exibição única: o valor sai da sessão AQUI e só viaja como flash desta resposta.
        $encrypted = $request->session()->pull('issuedServiceToken');
        $tokenError = null;
        if (is_string($encrypted)) {
            try {
                Inertia::flash('issuedServiceToken', Crypt::decryptString($encrypted));
            } catch (DecryptException) {
                $tokenError = 'O token não pôde ser recuperado. Revogue-o na lista e emita outro.';
            }
        }
        $page = ServerPage::from($accounts);

        return Inertia::render('ServiceAccounts/Index', [
            'user' => $identity instanceof ServerResponse && $identity->successful() ? $identity->json() : $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'serverState' => $page['state'] === 'unavailable' ? 'unavailable' : 'ready',
            'success' => $request->session()->get('success'),
            'tokenError' => $tokenError,
            'accounts' => ['state' => $page['state'], 'data' => $this->pick($page['data'], self::ACCOUNT_FIELDS), 'nextCursor' => $page['nextCursor']],
            'filters' => ['q' => $q, 'state' => $state],
            'roles' => RoleCatalog::from($results['roles'] ?? null),
            'selected' => $account === null ? null : $this->selected($results, $account),
        ]);
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'description' => ['nullable', 'string', 'max:500'],
            'role' => ['required', 'string', 'max:32'],
            'scopes' => ['required', 'array', 'min:1', 'max:40'],
            'scopes.*' => ['required', 'string', 'regex:/^[a-z_.]{1,64}$/D'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->relay($request, $api, 'POST', $this->base($organizationId), [
            'name' => $input['name'],
            'description' => $input['description'] ?? null,
            'role' => $input['role'],
            'scopes' => array_values($input['scopes']),
        ], ['Idempotency-Key' => $input['idempotency_key']], 'account', ['name', 'description', 'role', 'scopes']);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $result->json('id'), 'Conta criada pelo SERVER. Ela ainda não tem token: emita um em “Emitir token”.');
    }

    public function update(Request $request, string $organizationId, string $accountId, ServerApi $api): RedirectResponse
    {
        abort_unless(preg_match(self::ID, $accountId) === 1, 404);
        $input = $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
            'scopes' => ['required', 'array', 'min:1', 'max:40'],
            'scopes.*' => ['required', 'string', 'regex:/^[a-z_.]{1,64}$/D'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->relay($request, $api, 'PATCH', $this->path($organizationId, $accountId), ['scopes' => array_values($input['scopes'])], [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], 'account', ['scopes']);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, $accountId, 'Escopos reduzidos pelo SERVER. A mudança vale já para todos os tokens da conta.');
    }

    public function destroy(Request $request, string $organizationId, string $accountId, ServerApi $api): RedirectResponse
    {
        abort_unless(preg_match(self::ID, $accountId) === 1, 404);
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1']]);
        $result = $this->relay($request, $api, 'DELETE', $this->path($organizationId, $accountId), null, ['If-Match' => '"'.$input['revision'].'"'], 'account', []);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, $accountId, 'Conta revogada pelo SERVER, com todos os tokens. A revogação é definitiva.');
    }

    public function adopt(Request $request, string $organizationId, string $accountId, ServerApi $api): RedirectResponse
    {
        abort_unless(preg_match(self::ID, $accountId) === 1, 404);
        $input = $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
            'totp_code' => ['required', 'string', 'regex:/^\d{6}$/D'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->relay($request, $api, 'POST', $this->path($organizationId, $accountId).'/adopt', ['totp_code' => $input['totp_code']], [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], 'account', ['totp_code']);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, $accountId, 'Você agora é a pessoa dona da conta. O SERVER revogou todos os tokens anteriores: emita novos.');
    }

    public function issueToken(Request $request, string $organizationId, string $accountId, ServerApi $api): RedirectResponse
    {
        abort_unless(preg_match(self::ID, $accountId) === 1, 404);
        $input = $request->validate([
            'label' => ['nullable', 'string', 'max:80'],
            // A faixa da validade é política do SERVER; ausente, ele aplica o padrão dele. Aqui só o tipo.
            'expires_in_seconds' => ['nullable', 'integer'],
            'totp_code' => ['required', 'string', 'regex:/^\d{6}$/D'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $body = ['totp_code' => $input['totp_code']]
            + (($input['label'] ?? null) !== null ? ['label' => $input['label']] : [])
            + (($input['expires_in_seconds'] ?? null) !== null ? ['expires_in_seconds' => (int) $input['expires_in_seconds']] : []);
        $result = $this->relay($request, $api, 'POST', $this->path($organizationId, $accountId).'/tokens', $body, ['Idempotency-Key' => $input['idempotency_key']], 'token', ['label', 'expires_in_seconds', 'totp_code']);
        if ($result instanceof RedirectResponse) {
            return $result;
        }
        if ($result->status() !== 201) {
            return $this->landing($organizationId, $accountId, 'A solicitação já foi aceita. O valor do token não pode ser exibido de novo: se o perdeu, revogue este token e emita outro.');
        }
        $value = $result->json('token');
        if (! is_string($value) || preg_match('/^tsa_[0-9a-f]{64}$/D', $value) !== 1) {
            return back()->withErrors(['token' => 'O SERVER emitiu o token, mas não retornou um valor válido. Revogue o token na lista e emita outro.']);
        }

        return $this->landing($organizationId, $accountId, 'Token emitido. Copie-o agora; ele não será exibido de novo.')
            ->with('issuedServiceToken', Crypt::encryptString($value));
    }

    public function revokeToken(Request $request, string $organizationId, string $accountId, string $tokenId, ServerApi $api): RedirectResponse
    {
        abort_unless(preg_match(self::ID, $accountId) === 1 && preg_match(self::ID, $tokenId) === 1, 404);
        $result = $this->relay($request, $api, 'DELETE', $this->path($organizationId, $accountId).'/tokens/'.rawurlencode($tokenId), null, [], 'token', []);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, $accountId, 'Token revogado pelo SERVER. O próximo pedido com ele já é recusado.');
    }

    /**
     * Uma mutação ao SERVER. Falha de transporte e 5xx são resultado INCERTO; 401 encerra a sessão da WEB; o `errors` do 400 vira erro de
     * campo; o resto vira a mensagem pt-BR do `code` do problema (com `limit` e `Retry-After` quando o SERVER os envia). A resposta de
     * sucesso volta inteira para quem chama (o 201 de uma emissão carrega o valor do token, que só `issueToken` lê).
     *
     * @param  array<string,string>  $headers
     * @param  array<string,mixed>|null  $body
     * @param  list<string>  $fields
     */
    private function relay(Request $request, ServerApi $api, string $method, string $path, ?array $body, array $headers, string $key, array $fields): ServerResponse|RedirectResponse
    {
        try {
            $pending = $api->request((string) $request->session()->get('server_token'))->withHeaders($headers);
            $response = $body === null ? $pending->send($method, $path) : $pending->send($method, $path, ['json' => $body]);
        } catch (\Throwable) {
            return $this->uncertain($key);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain($key);
        }
        if ($response->status() === 400 && ($errors = self::serverFieldErrors($response, $fields, $key)) !== []) {
            return back()->withErrors($errors);
        }
        if (! $response->successful()) {
            [$field, $message] = $this->problem($response, $key);

            return back()->withErrors([$field => $message]);
        }

        return $response;
    }

    /** @return array{0:string,1:string} campo do formulário e mensagem */
    private function problem(ServerResponse $response, string $key): array
    {
        $code = $response->json('code');
        $code = is_string($code) ? $code : '';
        $limit = $response->json('limit');
        $retry = (int) $response->header('Retry-After');
        $wait = $retry > 0 ? ' Tente de novo em '.($retry >= 120 ? (int) ceil($retry / 60).' min' : $retry.' s').'.' : '';

        return match (true) {
            $code === 'reauthentication_failed' => ['totp_code', 'O código do autenticador está errado, vencido ou já foi usado. Espere o próximo código e tente de novo.'],
            $code === 'reauthentication_locked' => ['totp_code', 'Códigos errados demais: a confirmação por código está bloqueada.'.$wait],
            $code === 'membership_required' => [$key, 'Para esta ação a sua conta precisa ter vínculo de administrador nesta organização.'],
            $code === 'service_account_owner_required' => [$key, 'Só a pessoa dona da conta emite tokens para ela. Adote a conta primeiro.'],
            $code === 'service_account_name_exists' => ['name', 'Já existe uma conta de serviço ativa com este nome nesta organização.'],
            $code === 'service_account_limit_reached' => [$key, 'A organização atingiu o limite'.(is_int($limit) ? " de $limit contas de serviço ativas" : ' de contas de serviço ativas').'. Revogue uma antes de criar outra.'],
            $code === 'token_limit_reached' => [$key, 'A conta já tem'.(is_int($limit) ? " $limit tokens ativos" : ' o máximo de tokens ativos').'. Revogue um antes de emitir outro.'],
            $code === 'issuance_rate_limited' => [$key, 'Tokens demais emitidos na última hora nesta organização.'.$wait],
            $code === 'service_account_revoked' => [$key, 'A conta está revogada, e a revogação é definitiva.'],
            $code === 'service_account_dormant' => [$key, 'O dono da conta não administra mais a organização. Adote a conta para voltar a emitir tokens.'],
            $code === 'already_owner' => [$key, 'A conta já pertence a você.'],
            $code === 'scope_exceeds_role' => ['scopes', 'Há um escopo que o papel da conta não permite.'],
            $code === 'scope_exceeds_owner' => ['scopes', 'Há um escopo que depende de uma permissão de operação em vigor concedida a você, e ela não existe agora.'],
            $code === 'scope_not_narrower' => ['scopes', 'Os escopos só podem diminuir. Para ampliar, crie outra conta.'],
            $response->status() === 403 => [$key, 'O SERVER negou esta ação para a sua conta nesta organização.'],
            $response->status() === 404 => [$key, 'A organização, a conta ou o token não foi encontrado.'],
            in_array($response->status(), [412, 428], true) => [$key, 'A conta mudou desde a leitura (talvez por outra pessoa). Recarregue a página antes de tentar de novo.'],
            $response->status() === 429 => [$key, 'Muitas solicitações.'.$wait],
            $response->status() === 409 => [$key, 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
            default => [$key, 'O SERVER recusou a operação.'],
        };
    }

    /** @param array<string,mixed> $results */
    private function selected(array $results, string $id): array
    {
        $account = $results['account'] ?? null;
        $tokens = ServerPage::from($results['tokens'] ?? null);
        $none = ['account' => null, 'tokens' => ['state' => 'unavailable', 'data' => [], 'nextCursor' => null]];
        if ($account instanceof ServerResponse && $account->status() === 404) {
            return ['state' => 'missing'] + $none;
        }
        if ($account instanceof ServerResponse && $account->status() === 403) {
            return ['state' => 'forbidden'] + $none;
        }
        $body = $account instanceof ServerResponse && $account->successful() ? $account->json() : null;
        if (! is_array($body) || ($body['id'] ?? null) !== $id) {
            return ['state' => 'unavailable'] + $none;
        }

        return [
            'state' => 'ready',
            'account' => array_intersect_key($body, array_flip(self::ACCOUNT_FIELDS)),
            'tokens' => ['state' => $tokens['state'], 'data' => $this->pick($tokens['data'], self::TOKEN_FIELDS), 'nextCursor' => $tokens['nextCursor']],
        ];
    }

    /**
     * @param  list<mixed>  $rows
     * @param  list<string>  $fields
     * @return list<array<string,mixed>>
     */
    private function pick(array $rows, array $fields): array
    {
        $keep = array_flip($fields);

        return array_values(array_map(fn (array $row): array => array_intersect_key($row, $keep), array_filter($rows, 'is_array')));
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId).'/service-accounts';
    }

    private function path(string $organizationId, string $accountId): string
    {
        return $this->base($organizationId).'/'.rawurlencode($accountId);
    }

    private function landing(string $organizationId, mixed $accountId, string $message): RedirectResponse
    {
        $query = is_string($accountId) && preg_match(self::ID, $accountId) === 1 ? ['account' => $accountId] : [];

        return redirect()->route('organizations.service-accounts.index', ['organizationId' => $organizationId] + $query)->with('success', $message);
    }
}
