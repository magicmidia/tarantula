<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

/**
 * Consulta remota de senhas comprometidas (DEC-063/098/108). Endpoint e prazo são da instalação (administrador global);
 * a organização só liga ou desliga. O SERVER decide tudo (autoridade, validação do endereço, revisão): aqui só se
 * adaptam chamadas e mensagens.
 */
class PasswordCheckController extends Controller
{
    public function updateInstallation(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
            // Vazio limpa o valor próprio (volta ao padrão); a validação do endereço (https, nome DNS) é do SERVER.
            'endpoint' => ['sometimes', 'nullable', 'string', 'max:2048'],
            'timeout_ms' => ['sometimes', 'nullable', 'integer', 'min:1', 'max:30000'],
        ], [], ['timeout_ms' => 'prazo', 'endpoint' => 'endereço']);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = array_intersect_key($input, array_flip(['endpoint', 'timeout_ms']));
        if ($body === []) {
            return back()->withErrors(['password_check' => 'Nenhuma alteração para salvar.']);
        }

        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']])
                ->patch('/api/v1/password-check', $body);
        } catch (\Throwable) {
            return $this->uncertain('password_check');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('password_check');
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, ['endpoint', 'timeout_ms'], 'password_check')) !== []) {
            if (isset($fields['endpoint']) && $response->json('errors.endpoint') === 'invalid_format') {
                $fields['endpoint'] = 'Endereço inválido: use https://nome-dns[/caminho] (porta 443), sem endereço IP, usuário, consulta ou fragmento.';
            }

            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            return back()->withErrors(['password_check' => match ($response->status()) {
                400 => 'O SERVER recusou os valores: confira o endereço (https) e o prazo (1 a 30000 ms).',
                403 => 'Somente um administrador global pode alterar a consulta de senhas comprometidas.',
                409 => 'A chave de operação foi reutilizada com dados diferentes. Tente salvar novamente.',
                412 => 'A configuração foi alterada por outra pessoa. Os valores abaixo foram atualizados; revise e aplique novamente.',
                default => 'Não foi possível alterar a consulta de senhas comprometidas.',
            }]);
        }

        return redirect()->route('settings.security')->with('success', 'Configuração da consulta de senhas atualizada pelo SERVER.');
    }

    public function updateOrganization(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'enabled' => ['required', 'boolean'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();

        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']])
                ->patch('/api/v1/organizations/'.rawurlencode($organizationId).'/password-check', ['enabled' => (bool) $input['enabled']]);
        } catch (\Throwable) {
            return $this->uncertain('password_check');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('password_check');
        }
        if (! $response->successful()) {
            return back()->withErrors(['password_check' => match ($response->status()) {
                400 => 'O SERVER recusou o pedido.',
                403 => 'Somente um administrador global ou da organização altera a consulta de senhas desta organização.',
                404 => 'A organização não existe nesta instalação.',
                409 => 'A chave de operação foi reutilizada com dados diferentes. Tente novamente.',
                412 => 'A consulta foi alterada por outra pessoa desde a leitura. O estado abaixo foi atualizado; revise e aplique novamente.',
                default => 'Não foi possível alterar a consulta de senhas desta organização.',
            }]);
        }
        // O espelho da troca obrigatória (EnforcePasswordChange) pode estar velho: desligar libera na hora, e a próxima
        // chamada ao SERVER o religa se ainda houver pendência. Esquecê-lo não concede nada.
        $request->session()->forget('must_change_password');

        // Só afirma o que o SERVER devolveu.
        $state = $response->json('enabled');

        return redirect()->route('settings.organizations')->with('success', is_bool($state)
            ? 'Consulta remota de senhas '.($state ? 'ligada' : 'desligada').' pelo SERVER para a organização.'
            : 'Consulta remota de senhas atualizada pelo SERVER.');
    }
}
