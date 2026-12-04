<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;

/**
 * Ações sobre um AGENT da organização (A4): o rótulo, revogar o vínculo e o grant de reinscrição. O PHP só adapta chamadas e sessão: papel,
 * revisão (`If-Match`), prova fresca (código ou senha, DEC-139/140), estado e escopo são do SERVER. A prova digitada vai só ao SERVER, uma
 * vez, e nunca é registrada nem devolvida. O token da reinscrição aparece UMA vez, pelo mesmo caminho do grant de inscrição (cifrado na
 * sessão e puxado como flash por `AgentEnrollmentController::index`).
 */
class AgentAdminController extends Controller
{
    public function update(Request $request, string $organizationId, string $agentId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            // Vazio limpa o rótulo; a regra de forma (NFC, 1 a 80 sem controle) é do SERVER.
            'label' => ['nullable', 'string', 'max:200'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $label = trim((string) ($input['label'] ?? ''));
        $result = $this->relay($request, $api, 'PATCH', $this->path($organizationId, $agentId), $label === '' ? ['clear_fields' => ['label']] : ['label' => $label], [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], ['label']);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, 'Rótulo salvo pelo SERVER.');
    }

    public function revokeBinding(Request $request, string $organizationId, string $agentId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
            ...self::proofRules(),
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->relay($request, $api, 'POST', $this->path($organizationId, $agentId).'/revoke-binding', self::proof($input), [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], []);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, 'Vínculo revogado pelo SERVER. A organização deixa de receber este AGENT; para ligá-lo de novo, reinscreva-o.');
    }

    public function reconfirmBinding(Request $request, string $organizationId, string $agentId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
            ...self::proofRules(),
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->relay($request, $api, 'POST', $this->path($organizationId, $agentId).'/reconfirm-binding', self::proof($input), [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], []);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, 'Vínculo reconfirmado pelo SERVER. O AGENT volta a ser aceito por esta organização.');
    }

    public function reenroll(Request $request, string $organizationId, string $agentId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            // A faixa da validade é política do SERVER; aqui só o tipo.
            'expires_in_seconds' => ['required', 'integer'],
            ...self::proofRules(),
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->relay($request, $api, 'POST', $this->path($organizationId, $agentId).'/reenrollment-grants', ['expires_in_seconds' => (int) $input['expires_in_seconds']] + self::proof($input), [
            'Idempotency-Key' => $input['idempotency_key'],
        ], ['expires_in_seconds']);
        if ($result instanceof RedirectResponse) {
            return $result;
        }
        $token = $result->json('enrollment_token');
        if ($result->status() !== 201) {
            return $this->landing($organizationId, 'A solicitação já foi aceita. O token não é reapresentado; se perdeu o segredo, revogue o grant em “Grants de inscrição” e emita outro.');
        }
        if (! is_string($token) || preg_match('/^TARENR_[0-9a-f]{64}$/D', $token) !== 1) {
            return back()->withErrors(['agent' => 'O SERVER criou o grant, mas não retornou um segredo válido. Revogue o grant em “Grants de inscrição” antes de emitir outro.']);
        }

        return $this->landing($organizationId, 'Grant de reinscrição criado. Copie o token agora; ele não será exibido novamente.')
            ->with('issuedGrantToken', Crypt::encryptString($token));
    }

    /** @return array<string,array<int,string>> */
    private static function proofRules(): array
    {
        return [
            'totp_code' => ['nullable', 'string', 'regex:/^[0-9]{6}$/D'],
            'current_password' => ['nullable', 'string', 'max:1024'],
        ];
    }

    /**
     * @param  array<string,mixed>  $input
     * @return array<string,string>
     */
    private static function proof(array $input): array
    {
        $body = [];
        foreach (['totp_code', 'current_password'] as $field) {
            if (isset($input[$field]) && $input[$field] !== '') {
                $body[$field] = $input[$field];
            }
        }

        return $body;
    }

    /**
     * Uma mutação ao SERVER. Falha de transporte e 5xx são resultado INCERTO; 401 encerra a sessão da WEB; o `errors` do 400 vira erro de
     * campo; o resto vira a mensagem pt-BR do `code` do problema.
     *
     * @param  array<string,string>  $headers
     * @param  array<string,mixed>  $body
     * @param  list<string>  $fields
     */
    private function relay(Request $request, ServerApi $api, string $method, string $path, array $body, array $headers, array $fields): ServerResponse|RedirectResponse
    {
        try {
            $response = $api->request((string) $request->session()->get('server_token'))->withHeaders($headers)->send($method, $path, ['json' => $body]);
        } catch (\Throwable) {
            return $this->uncertain('agent');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('agent');
        }
        if ($response->status() === 400 && ($errors = self::serverFieldErrors($response, [...$fields, 'current_password'], 'agent')) !== []) {
            // A senha ausente (fator desligado) volta no campo único da prova.
            if (isset($errors['current_password'])) {
                $errors['proof'] = $errors['current_password'];
                unset($errors['current_password']);
            }

            return back()->withErrors($errors);
        }
        if (! $response->successful()) {
            [$field, $message] = $this->problem($response);

            return back()->withErrors([$field => $message]);
        }

        return $response;
    }

    /** @return array{0:string,1:string} campo do formulário e mensagem */
    private function problem(ServerResponse $response): array
    {
        $code = $response->json('code');
        $code = is_string($code) ? $code : '';
        $retry = (int) $response->header('Retry-After');
        $wait = $retry > 0 ? ' Tente de novo em '.($retry >= 120 ? (int) ceil($retry / 60).' min' : $retry.' s').'.' : '';

        return match (true) {
            $code === 'reauthentication_failed' => ['proof', 'A confirmação está errada, vencida ou já foi usada. Espere o próximo código (ou confira a senha) e tente de novo.'],
            $code === 'reauthentication_locked' => ['proof', 'Confirmações erradas demais: a confirmação está bloqueada.'.$wait],
            $code === 'mfa_required' => ['proof', 'Esta ação exige o segundo fator ligado na sua conta. Ligue-o em Segurança e tente de novo.'],
            $code === 'organization_second_factor_required' => ['agent', 'Esta organização exige o segundo fator ligado na sua conta para qualquer ação. Ligue-o em Segurança.'],
            $code === 'agent_binding_not_suspended' => ['agent', 'Só um vínculo suspenso de uma identidade ativa é reconfirmado.'],
            $code === 'agent_binding_not_revocable' => ['agent', 'O vínculo deste AGENT com a organização já está revogado.'],
            $code === 'agent_not_reenrollable' => ['agent', 'Só um AGENT com identidade ativa e vínculo ativo ou suspenso nesta organização pode ser reinscrito.'],
            $code === 'agent_binding_not_active' => ['agent', 'O vínculo deste AGENT não está ativo: o rótulo não muda.'],
            $response->status() === 403 => ['agent', 'O SERVER negou esta ação para a sua conta. Um AGENT ligado a mais de uma organização só o administrador global reinscreve.'],
            $response->status() === 404 => ['agent', 'A organização ou o AGENT não foi encontrado.'],
            in_array($response->status(), [412, 428], true) => ['agent', 'O AGENT mudou desde a leitura (talvez por outra pessoa). Recarregue a página antes de tentar de novo.'],
            $response->status() === 429 => ['agent', 'Muitas solicitações.'.$wait],
            $response->status() === 409 => ['agent', 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
            default => ['agent', 'O SERVER recusou a operação.'],
        };
    }

    private function path(string $organizationId, string $agentId): string
    {
        abort_unless(preg_match('/^[0-9a-fA-F]{32}$/D', $agentId) === 1, 404);

        return '/api/v1/organizations/'.rawurlencode($organizationId).'/agents/'.rawurlencode($agentId);
    }

    private function landing(string $organizationId, string $message): RedirectResponse
    {
        return redirect()->route('organizations.agent-enrollment.index', $organizationId)->with('success', $message);
    }
}
