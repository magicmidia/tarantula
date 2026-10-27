<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Política de entrega de credenciais (DEC-021): se o SERVER pode entregar uma CÓPIA LOCAL das credenciais aos AGENTs da
 * organização. Desligada por padrão; desligada, nenhuma credencial vai a nenhum AGENT. A WEB só liga e desliga a chave: a
 * decisão, a revogação das cópias que o AGENT já tem (no próximo contato) e a auditoria são do SERVER. Só administradores.
 */
class CredentialPolicyController extends Controller
{
    use SendsV4Mutations;

    public function show(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        try {
            $response = $api->request((string) $request->session()->get('server_token'))->get($this->path($organizationId));
        } catch (\Throwable) {
            return $this->render($request, $organizationId, 'unavailable', null);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->status() === 404) {
            abort(404);
        }
        if ($response->status() === 403) {
            return $this->render($request, $organizationId, 'forbidden', null);
        }
        $json = $response->successful() ? $response->json() : null;
        if (! is_array($json) || ! is_bool($json['local_copy_allowed'] ?? null) || ! is_int($json['revision'] ?? null)) {
            return $this->render($request, $organizationId, 'unavailable', null);
        }

        return $this->render($request, $organizationId, 'ready', ['local_copy_allowed' => $json['local_copy_allowed'], 'revision' => $json['revision']]);
    }

    public function update(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'local_copy_allowed' => ['required', 'boolean'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();

        $response = $this->mutateV4($request, $api, 'PUT', $this->path($organizationId), ['local_copy_allowed' => (bool) $input['local_copy_allowed']], [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'policy', ['local_copy_allowed' => 'local_copy_allowed'], [
            403 => ['policy', 'Só administradores da organização mudam a política de entrega de credenciais. O SERVER recusou a operação.'],
            404 => ['policy', 'Organização não encontrada.'],
            409 => ['policy', 'A chave de operação foi reutilizada com outros dados. Recarregue a página e tente de novo.'],
            412 => ['revision', 'A política mudou desde a leitura. O estado foi recarregado; confira e aplique de novo.'],
        ]);
        if ($response instanceof RedirectResponse) {
            return $response;
        }

        return back()->with('success', $response->json('local_copy_allowed') === true
            ? 'Cópia local autorizada pelo SERVER: os AGENTs desta organização passam a poder receber as credenciais.'
            : 'Cópia local proibida pelo SERVER: nenhuma credencial é entregue e os AGENTs descartam as cópias que têm no próximo contato.');
    }

    private function path(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId).'/credential-policy';
    }

    /** @param array{local_copy_allowed:bool,revision:int}|null $policy */
    private function render(Request $request, string $organizationId, string $state, ?array $policy): Response
    {
        return Inertia::render('Settings/CredentialPolicy', [
            'user' => $request->session()->get('server_user'),
            'serverState' => $state === 'unavailable' ? 'unavailable' : 'ready',
            'organizationId' => $organizationId,
            'state' => $state,
            'policy' => $policy,
            'success' => $request->session()->get('success'),
        ]);
    }
}
