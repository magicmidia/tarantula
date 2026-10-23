<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsServerMutations;
use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

/**
 * Permissões de operação (DEC-074/075, P-10): conceder, ajustar a validade/motivo e revogar. A leitura vive na tela
 * Membros (MembershipController). O PHP só confere a forma e repassa; capacidade, escopo, teto, validade e a regra
 * "ninguém concede a si" são do SERVER, e o resultado dele é o que a pessoa vê.
 */
class OperatorGrantController extends Controller
{
    use SendsServerMutations;

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'user_id' => ['required', 'string', 'max:64'],
            'capability' => ['required', 'string', 'regex:/^[a-z_.]{1,64}$/D'],
            'scope_kind' => ['required', 'in:organization,site,tag,asset'],
            'scope_value' => ['nullable', 'required_unless:scope_kind,organization', 'string', 'max:64'],
            'valid_until_unix_seconds' => ['required', 'integer'],
            'reason' => ['required', 'string', 'max:500'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $scope = ['kind' => $input['scope_kind']];
        if ($input['scope_kind'] !== 'organization') {
            $scope[['site' => 'site_id', 'tag' => 'tag', 'asset' => 'asset_id'][$input['scope_kind']]] = $input['scope_value'];
        }
        $result = $this->mutate($request, $api, 'POST', $this->base($organizationId), [
            'user_id' => $input['user_id'],
            'capability' => $input['capability'],
            'scope' => $scope,
            'valid_until_unix_seconds' => $input['valid_until_unix_seconds'],
            'reason' => $input['reason'],
        ], ['Idempotency-Key' => $input['idempotency_key']], 'grant',
            ['user_id' => 'user_id', 'capability' => 'capability', 'reason' => 'reason', 'scope' => 'scope_value', 'valid_until' => 'valid_until', 'valid_from' => 'valid_until'],
            [
                403 => ['grant', 'Sua conta não pode conceder permissões nesta organização, nem a si mesma.'],
                404 => ['grant', 'A organização não existe ou a sua conta não a enxerga.'],
                409 => ['grant', 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
            ]);

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, 'Permissão concedida pelo SERVER.');
    }

    public function update(Request $request, string $organizationId, string $grantId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'valid_until_unix_seconds' => ['sometimes', 'required', 'integer'],
            'reason' => ['sometimes', 'required', 'string', 'max:500'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $body = array_intersect_key($input, ['valid_until_unix_seconds' => true, 'reason' => true]);
        if ($body === []) {
            return back()->withErrors(['grant' => 'Nenhuma alteração para salvar.']);
        }
        $result = $this->mutate($request, $api, 'PATCH', $this->base($organizationId).'/'.rawurlencode($grantId), $body, [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], 'grant', ['valid_until' => 'valid_until', 'reason' => 'reason'], $this->problems());

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, 'Permissão atualizada pelo SERVER.');
    }

    public function destroy(Request $request, string $organizationId, string $grantId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        $result = $this->mutate($request, $api, 'DELETE', $this->base($organizationId).'/'.rawurlencode($grantId), null, [
            'If-Match' => '"'.$input['revision'].'"',
            'Idempotency-Key' => $input['idempotency_key'],
        ], 'grant', [], $this->problems());

        return $result instanceof RedirectResponse ? $result : $this->landing($organizationId, 'Permissão revogada pelo SERVER.');
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId).'/operator-grants';
    }

    /** @return array<int|string,array{0:string,1:string}> */
    private function problems(): array
    {
        return [
            'grant_revoked' => ['grant', 'Esta permissão já foi revogada.'],
            403 => ['grant', 'Sua conta não pode alterar esta permissão: só administradores a alteram, e ninguém altera a que recebeu.'],
            404 => ['grant', 'A permissão não existe nesta organização.'],
            409 => ['grant', 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
            412 => ['grant', 'A permissão mudou desde a leitura. Recarregue a página antes de tentar novamente.'],
            428 => ['grant', 'A permissão mudou desde a leitura. Recarregue a página antes de tentar novamente.'],
        ];
    }

    private function landing(string $organizationId, string $message): RedirectResponse
    {
        return redirect()->route('organizations.members.index', $organizationId)->with('success', $message);
    }
}
