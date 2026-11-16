<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\ClientInfo;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class SessionController extends Controller
{
    public function create(Request $request): Response|RedirectResponse
    {
        if ($request->session()->has('server_token')) {
            return redirect()->route('overview');
        }

        return Inertia::render('Auth/Login', [
            'sessionExpired' => $request->session()->get('sessionExpired', false),
            'status' => $request->session()->get('status'),
        ]);
    }

    public function store(Request $request, ServerApi $api): RedirectResponse
    {
        // Só forma e tamanho; normalização e política do login são do SERVER (DEC-034/095).
        $input = $request->validate([
            'username' => ['required', 'string', 'max:64'],
            'password' => self::passwordRules(),
            // DEC-139: o código só é pedido pelo SERVER enquanto o segundo fator da conta está ligado; aqui só a forma.
            'totp' => ['nullable', 'string', 'regex:/^\d{6}$/'],
        ]);
        if (($input['totp'] ?? null) === null) {
            unset($input['totp']);
        }

        try {
            // W1: X-Client-Info (01R-T3) = só navegador e sistema, para a pessoa reconhecer a sessão na lista; nada de IP.
            $clientInfo = ClientInfo::fromUserAgent($request->userAgent());
            $response = $api->request(slow: true)
                ->withHeaders($clientInfo === null ? [] : ['X-Client-Info' => $clientInfo])
                ->post('/api/v1/auth/login', $input);
        } catch (\Throwable) {
            return back()->withErrors(['service' => 'O SERVER não está disponível. Tente novamente.'])->onlyInput('username');
        }

        if ($response->status() === 401 || $response->status() === 429) {
            return back()->withErrors(['credentials' => 'Usuário, senha ou código inválido.'])->onlyInput('username');
        }

        if (! $response->successful() || ! is_string($response->json('token'))) {
            return back()->withErrors(['service' => 'Não foi possível iniciar a sessão no SERVER.'])->onlyInput('username');
        }

        // Sessão anterior de OUTRO usuário no mesmo navegador: o token antigo continuaria válido no SERVER. Tenta revogá-lo
        // (melhor esforço, curto: falha ou demora não impede o login novo; o token expira sozinho por inatividade).
        $previous = $request->session()->get('server_token');
        if (is_string($previous) && $previous !== '' && $previous !== $response->json('token')) {
            try {
                $api->request($previous)->timeout(2)->post('/api/v1/auth/logout');
            } catch (\Throwable) {
                // O SERVER segue sendo a autoridade do fim da sessão antiga.
            }
        }

        // Descarta TUDO o que a sessão anterior guardava (outro usuário, organização ativa, flashes) antes de
        // gravar o novo token; só o destino pretendido sobrevive, para o fluxo "entrou de novo" continuar.
        $intended = $request->session()->get('url.intended');
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        $request->session()->put('server_token', $response->json('token'));
        // Início da sessão: a expiração absoluta (8 h, DEC-102) é conferida em RequireServerSession.
        $request->session()->put('server_session_started_at', now()->timestamp);
        // DEC-108: espelho do que o SERVER disse; ele continua decidindo a cada chamada (ver EnforcePasswordChange).
        $request->session()->put('must_change_password', $response->json('must_change_password') === true);
        // DEC-139: qual prova as confirmações sensíveis perguntam (código ou senha atual); só espelho, o SERVER decide.
        $request->session()->put('mfa_enabled', $response->json('mfa_enabled') !== false);
        if ($response->json('must_change_password') === true) {
            $request->session()->put('password_check_organizations', ServerApi::passwordCheckOrganizations($response->json('password_check_organizations')));
        }

        return redirect()->to(is_string($intended) ? $intended : route('overview'));
    }

    public function destroy(Request $request, ServerApi $api): RedirectResponse
    {
        $token = $request->session()->get('server_token');
        if (is_string($token)) {
            try {
                $api->request($token)->post('/api/v1/auth/logout');
            } catch (\Throwable) {
                // The local web session is still revoked when the SERVER is offline.
            }
        }
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        Inertia::clearHistory();

        return redirect()->route('login');
    }
}
