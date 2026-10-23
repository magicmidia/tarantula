<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsServerMutations;
use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

/**
 * Perfil próprio e sessões da própria conta (Configurações > Segurança; 01R-T2/T3). O login é imutável; o SERVER
 * recusa o que não é nome ou e-mail. A lista de sessões é lida em PasswordController::index (mesma tela).
 */
class ProfileController extends Controller
{
    use SendsServerMutations;

    public function update(Request $request, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'display_name' => ['sometimes', 'required', 'string', 'max:120'],
            'email' => ['sometimes', 'nullable', 'string', 'max:254'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        // E-mail vazio chega como null (o Laravel converte): o campo presente com null LIMPA o e-mail no SERVER.
        $body = array_intersect_key($input, ['display_name' => true, 'email' => true]);
        if ($body === []) {
            return back()->withErrors(['profile' => 'Nenhuma alteração para salvar.']);
        }
        $result = $this->mutate($request, $api, 'PATCH', '/api/v1/auth/me', $body, [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], 'profile', ['display_name', 'email'], [
            409 => ['profile', 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
            412 => ['profile', 'Seu perfil foi alterado desde a leitura. Recarregue a página antes de tentar novamente.'],
            428 => ['profile', 'Seu perfil foi alterado desde a leitura. Recarregue a página antes de tentar novamente.'],
        ]);

        return $result instanceof RedirectResponse ? $result : redirect()->route('settings.security')->with('success', 'Perfil atualizado pelo SERVER.');
    }

    /** Encerra uma das próprias sessões (a atual equivale a sair, mas a tela não a oferece: há o botão Sair). */
    public function revokeSession(Request $request, string $sessionId, ServerApi $api): RedirectResponse
    {
        $result = $this->mutate($request, $api, 'DELETE', '/api/v1/auth/sessions/'.rawurlencode($sessionId), null,
            ['Idempotency-Key' => (string) Str::uuid()], 'session', [], [
                404 => ['session', 'A sessão já não existe ou não pertence à sua conta.'],
            ], sameKey: false);

        return $result instanceof RedirectResponse ? $result : redirect()->route('settings.security')->with('success', 'Sessão encerrada pelo SERVER.');
    }

    public function revokeOthers(Request $request, ServerApi $api): RedirectResponse
    {
        $result = $this->mutate($request, $api, 'POST', '/api/v1/auth/sessions/revoke-others', null,
            ['Idempotency-Key' => (string) Str::uuid()], 'session', [], [], sameKey: false);

        return $result instanceof RedirectResponse ? $result : redirect()->route('settings.security')->with('success', 'As outras sessões foram encerradas pelo SERVER.');
    }
}
