<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\RoleCatalog;
use App\Support\ServerPage;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

class PasswordController extends Controller
{
    public function index(Request $request, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
        } catch (\Throwable) {
            return Inertia::render('Settings/Security', [
                'user' => $request->session()->get('server_user'),
                'serverState' => 'unavailable',
                'mustChangePassword' => $this->pendingChange($request),
                'passwordCheck' => null,
                'sessions' => ServerPage::from(null),
                'ownGrants' => ServerPage::from(null) + ['more' => false],
                'roles' => RoleCatalog::from(null),
                'success' => $request->session()->get('success'),
            ]);
        }
        if ($identity->unauthorized()) {
            return $this->expired($request);
        }
        $user = $identity->successful() ? $identity->json() : null;
        if (is_array($user) && is_bool($user['mfa_enabled'] ?? null)) {
            $request->session()->put('mfa_enabled', $user['mfa_enabled']);
        }

        return Inertia::render('Settings/Security', [
            'user' => $user ?? $request->session()->get('server_user'),
            'serverState' => $user !== null ? 'ready' : 'unavailable',
            // O SERVER decide (DEC-108): /auth/me é a fonte; o espelho da sessão e o flash só valem sem resposta dele.
            'mustChangePassword' => $user !== null ? ($user['must_change_password'] ?? false) === true : $this->pendingChange($request),
            'passwordCheck' => $user !== null ? $this->installationCheck($request, $api, $user) : null,
            'success' => $request->session()->get('success'),
        ] + $this->ownAccess($request, $api, $user));
    }

    /**
     * W1: sessões da própria conta, as próprias permissões de operação e o catálogo de papéis (para os rótulos). Com a troca
     * de senha pendente o SERVER recusa tudo isto (403), então nem se pergunta e o estado diz `blocked`.
     *
     * @param  array<string,mixed>|null  $user
     * @return array<string,mixed>
     */
    private function ownAccess(Request $request, ServerApi $api, ?array $user): array
    {
        $blocked = ['state' => 'blocked', 'data' => [], 'nextCursor' => null];
        if ($user === null || ($user['must_change_password'] ?? false) === true) {
            return ['sessions' => $blocked, 'ownGrants' => $blocked + ['more' => false], 'roles' => RoleCatalog::from(null)];
        }
        $sessionsQuery = http_build_query(array_filter(['limit' => 50, 'cursor' => ServerPage::cursor($request->query('sessions_cursor'))]));
        try {
            $results = $api->getMany((string) $request->session()->get('server_token'), [
                'sessions' => '/api/v1/auth/sessions?'.$sessionsQuery,
                'grants' => '/api/v1/auth/me/grants?limit=100',
                'roles' => '/api/v1/roles',
            ]);
        } catch (\Throwable) {
            $results = [];
        }
        $grants = $results['grants'] ?? null;

        return [
            'sessions' => ServerPage::from($results['sessions'] ?? null),
            // ponytail: primeira página (100); `more` avisa que há outras. Paginar quando alguém acumular mais permissões.
            'ownGrants' => ServerPage::from($grants) + ['more' => $grants instanceof ServerResponse && is_string($grants->json('next_cursor')) && $grants->json('next_cursor') !== ''],
            'roles' => RoleCatalog::from($results['roles'] ?? null),
        ];
    }

    private function pendingChange(Request $request): bool
    {
        return $request->session()->get('must_change_password') === true || $request->session()->get('password_change_required') === true;
    }

    /**
     * Cartão "Consulta de senhas comprometidas" (DEC-108): só o administrador global o recebe (null para os demais).
     * Com a troca pendente o SERVER recusa a leitura, então o cartão fica de fora até a senha mudar.
     *
     * @return array{state:string,settings?:array<string,mixed>}|null
     */
    private function installationCheck(Request $request, ServerApi $api, array $user): ?array
    {
        if (($user['is_global_administrator'] ?? false) !== true) {
            return null;
        }
        if (($user['must_change_password'] ?? false) === true) {
            return ['state' => 'blocked'];
        }
        try {
            $response = $api->request((string) $request->session()->get('server_token'))->get('/api/v1/password-check');
        } catch (\Throwable) {
            return ['state' => 'unavailable'];
        }
        if ($response->status() === 403) {
            return ['state' => 'forbidden'];
        }
        if (! $response->successful() || ! is_int($response->json('revision'))) {
            return ['state' => 'unavailable'];
        }

        return ['state' => 'ready', 'settings' => $response->json()];
    }

    public function update(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'current_password' => self::passwordRules(),
            // A política de senha (tamanho mínimo etc.) é do SERVER (DEC-034/053); aqui só o limite em bytes e a confirmação.
            'new_password' => [...self::passwordRules(), 'confirmed'],
            'new_password_confirmation' => self::passwordRules(),
            // DEC-139: o código só é exigido (e conferido) pelo SERVER enquanto o segundo fator da conta está ligado.
            'totp' => ['nullable', 'string', 'regex:/^\d{6}$/'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $payload = $validator->safe()->only(['current_password', 'new_password', 'totp']);
        $withTotp = ($payload['totp'] ?? null) !== null;
        if (! $withTotp) {
            unset($payload['totp']);
        }

        try {
            $response = $api->request((string) $request->session()->get('server_token'), slow: true)
                ->post('/api/v1/auth/password', $payload);
        } catch (\Throwable) {
            return back()->withErrors(['service' => 'Não foi possível confirmar se a senha mudou. Entre novamente; se a autenticação falhar, repita o fluxo.']);
        }

        if ($response->unauthorized() && $response->json('code') !== 'password_change_unauthorized') {
            return $this->expired($request);
        }
        if ($response->unauthorized()) {
            return back()->withErrors(['credentials' => 'A senha atual ou o código TOTP está incorreto.']);
        }
        // DEC-063: consulta ligada e sem resposta. Nada mudou, as sessões seguem válidas e o TOTP não foi consumido.
        if ($response->status() === 503 && $response->json('code') === 'remote_password_check_unavailable') {
            return back()->withErrors(['password_check' => 'Não foi possível consultar o serviço de senhas comprometidas; tente de novo. A senha não foi alterada. Um administrador pode desativar a consulta.']);
        }
        if ($response->status() === 422) {
            return back()->withErrors(['new_password' => $response->json('code') === 'password_blocked'
                ? 'Esta senha foi encontrada em vazamentos conhecidos. Escolha outra frase-senha.'
                : 'A senha é curta demais para a política de senhas do SERVER. Use uma frase-senha mais longa.']);
        }
        if ($response->status() === 413) {
            return back()->withErrors(['new_password' => 'A senha é longa demais: o limite é de 1024 bytes (letras acentuadas contam mais de um). Use uma frase-senha mais curta.']);
        }
        if ($response->status() === 400) {
            return back()->withErrors(['credentials' => 'O SERVER recusou os dados: confira a senha atual (no máximo 1024 bytes) e o código TOTP de 6 dígitos.']);
        }
        if ($response->status() === 429) {
            return back()->withErrors(['totp' => 'Muitas tentativas. Aguarde o desbloqueio para tentar novamente.']);
        }
        if (! $response->successful()) {
            return back()->withErrors(['service' => 'Não foi possível confirmar se a senha mudou. Entre novamente; se a autenticação falhar, repita o fluxo.']);
        }

        $request->session()->invalidate();
        $request->session()->regenerateToken();
        Inertia::clearHistory();

        return redirect()->route('login')->with('status', $withTotp ? 'Senha alterada. Entre novamente com a nova senha e o TOTP.' : 'Senha alterada. Entre novamente com a nova senha.');
    }

    /**
     * DEC-139: desliga o segundo fator da PRÓPRIA conta. O SERVER confere sessão, senha atual e um código novo, encerra as
     * outras sessões (esta fica) e audita; aqui só se leva o pedido e se traduz a resposta. Nada do que foi digitado volta
     * à tela.
     */
    public function disableMfa(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'current_password' => self::passwordRules(),
            'totp' => ['required', 'string', 'regex:/^\d{6}$/'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }

        return $this->changeMfa($request, $api, '/api/v1/auth/mfa/disable', $validator->validated(), 'Segundo fator desligado. As outras sessões da sua conta foram encerradas; daqui em diante o login pede só a senha.');
    }

    /** DEC-139: liga de novo com um segredo NOVO (gerado no navegador, mostrado uma vez) provado por um código. */
    public function enableMfa(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'current_password' => self::passwordRules(),
            'new_secret_base32' => ['required', 'string', 'regex:/^[A-Z2-7]{32}$/'],
            'new_totp' => ['required', 'string', 'regex:/^\d{6}$/'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }

        return $this->changeMfa($request, $api, '/api/v1/auth/mfa/enable', $validator->validated(), 'Segundo fator ligado com o novo autenticador. As outras sessões da sua conta foram encerradas; o próximo login pede o código.');
    }

    /** @param  array<string,mixed>  $payload */
    private function changeMfa(Request $request, ServerApi $api, string $path, array $payload, string $done): RedirectResponse
    {
        try {
            $response = $api->request((string) $request->session()->get('server_token'), slow: true)->post($path, $payload);
        } catch (\Throwable) {
            return back()->withErrors(['service' => 'Não foi possível confirmar se o segundo fator mudou. Recarregue a página e confira o estado atual antes de repetir.']);
        }

        if ($response->unauthorized() && $response->json('code') !== 'factor_rotation_unauthorized') {
            return $this->expired($request);
        }
        if ($response->unauthorized()) {
            return back()->withErrors(['mfa' => 'A senha ou o código está incorreto.']);
        }
        if ($response->status() === 409) {
            return back()->withErrors(['mfa' => 'O segundo fator já estava nesse estado. Recarregue a página.']);
        }
        if ($response->status() === 400) {
            return back()->withErrors(['mfa' => 'O SERVER recusou os dados: confira a senha atual (no máximo 1024 bytes), o código de 6 dígitos e, ao ligar, a chave Base32 do novo autenticador.']);
        }
        if ($response->status() === 429) {
            return back()->withErrors(['mfa' => 'Muitas tentativas. Aguarde o desbloqueio para tentar novamente.']);
        }
        if (! $response->successful()) {
            return back()->withErrors(['service' => 'Não foi possível confirmar se o segundo fator mudou. Recarregue a página e confira o estado atual antes de repetir.']);
        }

        // O espelho de sessão acompanha o que o SERVER acabou de fazer (as OUTRAS sessões caíram; esta fica).
        $request->session()->put('mfa_enabled', str_ends_with($path, '/enable'));

        return redirect()->route('settings.security')->with('success', $done);
    }

    public function rotateTotp(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'current_password' => self::passwordRules(),
            'current_totp' => ['required', 'string', 'regex:/^\d{6}$/'],
            'new_secret_base32' => ['required', 'string', 'max:128'],
            'new_totp' => ['required', 'string', 'regex:/^\d{6}$/'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }

        try {
            $response = $api->request((string) $request->session()->get('server_token'), slow: true)
                ->post('/api/v1/auth/totp', $validator->validated());
        } catch (\Throwable) {
            return back()->withErrors(['service' => 'Não foi possível confirmar se o autenticador mudou. Entre novamente; se o TOTP falhar, reinicie a rotação.']);
        }

        if ($response->unauthorized() && $response->json('code') !== 'factor_rotation_unauthorized') {
            return $this->expired($request);
        }
        if ($response->unauthorized()) {
            return back()->withErrors(['factor' => 'A senha ou um dos códigos TOTP está incorreto.']);
        }
        if ($response->status() === 400) {
            return back()->withErrors(['factor' => 'O SERVER recusou os dados: confira a senha atual (no máximo 1024 bytes), os códigos de 6 dígitos e a chave Base32 do novo autenticador.']);
        }
        if ($response->status() === 429) {
            return back()->withErrors(['factor' => 'Muitas tentativas. Aguarde o desbloqueio para tentar novamente.']);
        }
        if (! $response->successful()) {
            return back()->withErrors(['service' => 'Não foi possível confirmar se o autenticador mudou. Entre novamente; se o TOTP falhar, reinicie a rotação.']);
        }

        $request->session()->invalidate();
        $request->session()->regenerateToken();
        Inertia::clearHistory();

        return redirect()->route('login')->with('status', 'Autenticador atualizado. Entre novamente usando o novo TOTP.');
    }
}
