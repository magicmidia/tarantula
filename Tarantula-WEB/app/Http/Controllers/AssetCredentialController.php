<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use App\Support\CredentialList;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Vínculos entre um dispositivo e perfis de credencial (03-T9): a ordem de tentativa é a prioridade (1 primeiro). O SERVER
 * decide tudo (mesma organização, perfil não expirado, no máximo 8 por dispositivo); aqui só se adaptam chamadas e mensagens.
 * Vincular não habilita transporte nem concede permissão de operar (DEC-038/126). Só administradores (`credential.read`).
 */
class AssetCredentialController extends Controller
{
    use SendsV4Mutations;

    private const FIELDS = ['credential_id' => 'credential_id', 'priority' => 'priority'];

    public function index(Request $request, string $organizationId, string $assetId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $path = '/api/v1/organizations/'.rawurlencode($organizationId).'/assets/'.rawurlencode($assetId);
        try {
            $links = $api->request($token)->get($path.'/credentials');
            $asset = $api->request($token)->get($path);
        } catch (\Throwable) {
            return $this->render($request, $organizationId, $assetId, ['state' => 'unavailable']);
        }
        if ($links->unauthorized() || $asset->unauthorized()) {
            return $this->expired($request);
        }
        if ($links->status() === 404) {
            abort(404);
        }
        if ($links->status() === 403) {
            return $this->render($request, $organizationId, $assetId, ['state' => 'forbidden']);
        }
        $data = $links->json('data');
        if (! $links->successful() || ! is_array($data)) {
            return $this->render($request, $organizationId, $assetId, ['state' => 'unavailable']);
        }
        // O detalhe do dispositivo excluído é 404, mas os vínculos dele continuam listados (para liberar os perfis).
        $header = $asset->successful() && is_array($asset->json())
            ? ['hostname' => (string) $asset->json('hostname'), 'display_name' => (string) $asset->json('display_name'), 'gone' => false]
            : ['hostname' => null, 'display_name' => null, 'gone' => $asset->status() === 404];

        $options = CredentialList::load($api, $token, $organizationId, maxPages: 3);
        if ($options['status'] === 'expired') {
            return $this->expired($request);
        }

        return $this->render($request, $organizationId, $assetId, [
            'state' => 'ready',
            'asset' => $header,
            'links' => array_values($data),
            'options' => $options['status'] === 'ready' ? $options['data'] : [],
            'optionsState' => $options['status'] === 'ready' ? ($options['truncated'] ? 'truncated' : 'ready') : 'unavailable',
        ]);
    }

    public function store(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'credential_id' => ['required', 'string', 'max:64'],
            'priority' => ['required', 'integer'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);

        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId, $assetId), [
            'credential_id' => $input['credential_id'], 'priority' => (int) $input['priority'],
        ], ['Idempotency-Key' => $input['idempotency_key']], 'link', self::FIELDS, [
            'credential_already_linked' => ['credential_id', 'Este perfil já está vinculado a este dispositivo.'],
            'credential_expired' => ['credential_id', 'Este perfil está expirado e não pode ser vinculado. Atualize a validade ou escolha outro.'],
            'too_many_credentials' => ['link', 'O dispositivo já tem o máximo de 8 perfis vinculados. Desvincule algum antes.'],
            ...$this->problems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Perfil vinculado ao dispositivo no SERVER.');
    }

    public function update(Request $request, string $organizationId, string $assetId, string $credentialId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
            'priority' => ['required', 'integer'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);

        $response = $this->mutateV4($request, $api, 'PATCH', $this->base($organizationId, $assetId).'/'.rawurlencode($credentialId), ['priority' => (int) $input['priority']], [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'link', self::FIELDS, [
            412 => ['revision', 'O vínculo mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            ...$this->problems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Prioridade do vínculo atualizada no SERVER.');
    }

    public function destroy(Request $request, string $organizationId, string $assetId, string $credentialId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);

        $response = $this->mutateV4($request, $api, 'DELETE', $this->base($organizationId, $assetId).'/'.rawurlencode($credentialId), null, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'link', self::FIELDS, [
            412 => ['revision', 'O vínculo mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            ...$this->problems(),
        ], sameKey: false);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Vínculo removido no SERVER. O perfil continua existindo.');
    }

    /** @return array<string,array{0:string,1:string}> */
    private function problems(): array
    {
        return [
            'status:403' => ['link', 'Só administradores da organização gerenciam os vínculos de credenciais.'],
            'status:404' => ['link', 'Dispositivo, perfil ou vínculo não encontrado nesta organização.'],
            'status:409' => ['link', 'A chave de operação foi reutilizada com outros dados, ou o estado mudou. Recarregue a página e tente de novo.'],
        ];
    }

    private function base(string $organizationId, string $assetId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId).'/assets/'.rawurlencode($assetId).'/credentials';
    }

    /** @param array<string,mixed> $props */
    private function render(Request $request, string $organizationId, string $assetId, array $props): Response
    {
        return Inertia::render('Credentials/AssetLinks', $props + [
            'user' => $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'assetId' => $assetId,
            'asset' => null,
            'links' => [],
            'options' => [],
            'optionsState' => 'ready',
            'success' => $request->session()->get('success'),
        ]);
    }
}
