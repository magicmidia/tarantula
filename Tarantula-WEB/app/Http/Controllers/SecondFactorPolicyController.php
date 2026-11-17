<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

/**
 * Segundo fator obrigatório por organização (07-T21, dívida da DEC-139). O SERVER decide tudo (quem altera, a prova fresca,
 * a revisão, o bloqueio dos membros sem o fator); aqui só se adaptam a chamada e as mensagens. A prova (código do autenticador
 * ou, com o fator desligado, a senha atual) segue no corpo da chamada, uma vez, e nunca é registrada nem devolvida.
 */
class SecondFactorPolicyController extends Controller
{
    public function updateOrganization(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'required' => ['required', 'boolean'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
            'totp_code' => ['nullable', 'string', 'regex:/^[0-9]{6}$/D'],
            'current_password' => ['nullable', 'string', 'max:1024'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors(['second_factor' => 'Informe o código de 6 dígitos do autenticador (ou, com o segundo fator desligado, a senha atual).']);
        }
        $input = $validator->validated();
        $body = ['required' => (bool) $input['required']];
        foreach (['totp_code', 'current_password'] as $proof) {
            if (isset($input[$proof]) && $input[$proof] !== '') {
                $body[$proof] = $input[$proof];
            }
        }

        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']])
                ->patch('/api/v1/organizations/'.rawurlencode($organizationId).'/second-factor-policy', $body);
        } catch (\Throwable) {
            return $this->uncertain('second_factor');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('second_factor');
        }
        if (! $response->successful()) {
            return back()->withErrors(['second_factor' => match (true) {
                $response->json('code') === 'organization_second_factor_required' => 'Esta organização exige o segundo fator e o seu está desligado: ligue-o em Configurações > Segurança para administrá-la.',
                $response->json('code') === 'mfa_required' => 'Exigir o segundo fator pede que o seu esteja ligado (a senha não vale para ligar). Ligue-o em Configurações > Segurança.',
                $response->json('code') === 'reauthentication_failed' => 'O código (ou a senha) está errado ou já foi usado. Nada foi alterado.',
                $response->status() === 429 => 'Tentativas demais. Aguarde alguns minutos e tente de novo.',
                $response->status() === 403 => 'Somente um administrador global ou da organização altera o segundo fator obrigatório desta organização.',
                $response->status() === 404 => 'A organização não existe nesta instalação.',
                $response->status() === 409 => 'A chave de operação foi reutilizada com dados diferentes. Tente novamente.',
                $response->status() === 412 => 'A política foi alterada por outra pessoa desde a leitura. O estado abaixo foi atualizado; revise e aplique novamente.',
                default => 'Não foi possível alterar o segundo fator obrigatório desta organização.',
            }]);
        }

        // Só afirma o que o SERVER devolveu.
        $state = $response->json('required');

        return redirect()->route('settings.organizations')->with('success', is_bool($state)
            ? 'Segundo fator '.($state ? 'obrigatório' : 'opcional').' na organização, conforme o SERVER.'
            : 'Segundo fator obrigatório atualizado pelo SERVER.');
    }
}
