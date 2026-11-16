<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use App\Support\CredentialList;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Perfis de credencial (03-T9, DEC-021): a WEB só adapta as chamadas (DEC-034). O segredo é SOMENTE-ESCRITA: segue do formulário
 * ao SERVER e nunca volta (a API não o devolve nem guarda tamanho). Aqui o segredo não é registrado, não volta ao formulário
 * (validação manual, sem `withInput`) e não entra em prop alguma. Cifra, validade do segredo por tipo, unicidade do nome e a
 * recusa de excluir um perfil em uso são regras do SERVER; só administradores leem (`credential.read`).
 */
class CredentialController extends Controller
{
    use SendsV4Mutations;

    /** Membros possíveis de `secret` (admin.openapi.yaml, CredentialSecretInput); qual vale para cada tipo é do SERVER. */
    private const SECRET_MEMBERS = 'password,private_key,passphrase,community,token,auth_password,priv_password,enable_secret';

    private const FIELDS = [
        'name' => 'name', 'type' => 'type', 'purpose' => 'purpose', 'description' => 'description', 'username' => 'username',
        'expires_at_unix_seconds' => 'expires_at_unix_seconds', 'clear_fields' => 'credential',
        'secret' => 'secret', 'secret.password' => 'secret_password', 'secret.private_key' => 'secret_private_key',
        'secret.passphrase' => 'secret_passphrase', 'secret.community' => 'secret_community', 'secret.token' => 'secret_token',
        'secret.auth_password' => 'secret_auth_password', 'secret.priv_password' => 'secret_priv_password',
        'secret.enable_secret' => 'secret_enable_secret',
    ];

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $q = is_string($request->query('q')) ? mb_substr(trim($request->query('q')), 0, 128) : '';
        $assetQ = is_string($request->query('asset_q')) ? mb_substr(trim($request->query('asset_q')), 0, 128) : '';
        $list = CredentialList::load($api, $token, $organizationId, $q);
        if ($list['status'] === 'expired') {
            return $this->expired($request);
        }
        if ($list['status'] === 'not_found') {
            abort(404);
        }
        $matches = $assetQ !== '' && $list['status'] === 'ready' ? $this->assetMatches($api, $token, $organizationId, $assetQ) : ['state' => 'idle', 'data' => []];
        if ($matches['state'] === 'expired') {
            return $this->expired($request);
        }

        return Inertia::render('Credentials/Index', [
            'user' => $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'state' => $list['status'],
            'credentials' => $list['data'],
            'truncated' => $list['truncated'],
            'filters' => ['q' => $q],
            'assetQuery' => $assetQ,
            'assetMatches' => $matches,
            'success' => $request->session()->get('success'),
        ]);
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'name' => ['required', 'string', 'max:160'],
            'type' => ['required', 'string', 'regex:/^[a-z0-9_]{1,32}$/D'],
            'purpose' => ['nullable', 'in:asset,git_export'],
            'description' => ['nullable', 'string', 'max:500'],
            'username' => ['nullable', 'string', 'max:128'],
            'expires_at_unix_seconds' => ['nullable', 'integer'],
            'secret' => ['present', 'array:'.self::SECRET_MEMBERS],
            'secret.*' => ['string', 'max:16384'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = [
            'name' => $input['name'], 'type' => $input['type'], 'purpose' => $input['purpose'] ?? 'asset',
            'description' => $this->blankToNull($input['description'] ?? null),
            'username' => $this->blankToNull($input['username'] ?? null),
            'expires_at_unix_seconds' => $input['expires_at_unix_seconds'] ?? null,
            'secret' => $this->secretObject($input['secret']),
        ];

        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId), $body, ['Idempotency-Key' => $input['idempotency_key']], 'credential', self::FIELDS, [
            'credential_name_exists' => ['name', 'Já existe um perfil com este nome nesta organização (maiúsculas e minúsculas não diferenciam).'],
            'credential_encryption_unavailable' => ['credential', 'O SERVER está sem a chave de cifra de credenciais: nada foi gravado. Peça ao administrador da instalação.'],
            ...$this->commonProblems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Perfil de credencial criado no SERVER. O segredo foi gravado cifrado e não pode mais ser lido.');
    }

    public function update(Request $request, string $organizationId, string $credentialId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'revision' => ['required', 'integer', 'min:1'],
            'name' => ['sometimes', 'string', 'max:160'],
            'description' => ['sometimes', 'string', 'max:500'],
            'username' => ['sometimes', 'string', 'max:128'],
            'expires_at_unix_seconds' => ['sometimes', 'integer'],
            'clear_fields' => ['sometimes', 'array', 'max:3'],
            'clear_fields.*' => ['in:description,username,expires_at_unix_seconds'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = array_intersect_key($input, array_flip(['name', 'description', 'username', 'expires_at_unix_seconds', 'clear_fields']));
        if ($body === []) {
            return back()->withErrors(['credential' => 'Nenhuma alteração para salvar.']);
        }

        $response = $this->mutateV4($request, $api, 'PATCH', $this->base($organizationId).'/'.rawurlencode($credentialId), $body, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'credential', self::FIELDS, [
            'credential_name_exists' => ['name', 'Já existe um perfil com este nome nesta organização (maiúsculas e minúsculas não diferenciam).'],
            412 => ['revision', 'O perfil mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            ...$this->commonProblems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Perfil atualizado no SERVER.');
    }

    /** Rotação do segredo (somente-escrita): o novo valor substitui o antigo e nada do antigo ou do novo volta à tela. */
    public function replaceSecret(Request $request, string $organizationId, string $credentialId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'revision' => ['required', 'integer', 'min:1'],
            'secret' => ['present', 'array:'.self::SECRET_MEMBERS],
            'secret.*' => ['string', 'max:16384'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();

        $response = $this->mutateV4($request, $api, 'PUT', $this->base($organizationId).'/'.rawurlencode($credentialId).'/secret', ['secret' => $this->secretObject($input['secret'])], [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'credential', self::FIELDS, [
            'credential_encryption_unavailable' => ['credential', 'O SERVER está sem a chave de cifra de credenciais: o segredo antigo continua valendo. Peça ao administrador da instalação.'],
            412 => ['revision', 'O perfil mudou desde a leitura. Os dados foram recarregados; confira e rotacione de novo.'],
            ...$this->commonProblems(),
        ]);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        $revision = $response->json('secret_revision');

        return back()->with('success', 'Segredo substituído no SERVER'.(is_int($revision) ? " (revisão $revision do segredo)" : '').'. O valor antigo deixou de valer.');
    }

    public function destroy(Request $request, string $organizationId, string $credentialId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);

        $response = $this->mutateV4($request, $api, 'DELETE', $this->base($organizationId).'/'.rawurlencode($credentialId), null, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'credential', self::FIELDS, [
            // O SERVER diz quantos dispositivos ainda usam o perfil (e quantos desses já foram excluídos), nunca quais.
            'credential_in_use' => fn ($problem): array => ['credential', $this->inUseMessage($problem->json('linked_assets'), $problem->json('deleted_linked_assets'))],
            412 => ['revision', 'O perfil mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            ...$this->commonProblems(),
        ], sameKey: false);
        if ($response instanceof RedirectResponse) {
            return $response;
        }

        return back()->with('success', 'Perfil excluído no SERVER. O segredo cifrado foi destruído; o nome ficou livre.');
    }

    private function inUseMessage(mixed $linked, mixed $deleted): string
    {
        $linked = is_int($linked) ? $linked : null;
        $deleted = is_int($deleted) ? $deleted : 0;
        $count = $linked === null ? 'ainda está vinculado a dispositivos' : 'ainda está vinculado a '.$linked.($linked === 1 ? ' dispositivo' : ' dispositivos');
        $gone = $deleted > 0 ? ' ('.$deleted.($deleted === 1 ? ' já excluído' : ' já excluídos').', cujos vínculos se removem pela tela do próprio dispositivo)' : '';

        return "Este perfil $count$gone. Desvincule-o de todos antes de excluir; nada foi alterado.";
    }

    /** @return array<string,array{0:string,1:string}> */
    private function commonProblems(): array
    {
        return [
            'status:403' => ['credential', 'Só administradores da organização gerenciam credenciais. O SERVER recusou a operação.'],
            'status:404' => ['credential', 'Organização ou perfil não encontrado (o perfil pode ter sido excluído).'],
            'status:409' => ['credential', 'A chave de operação foi reutilizada com outros dados, ou o estado mudou. Recarregue a página e tente de novo.'],
            'status:413' => ['credential', 'O conteúdo enviado é grande demais para o SERVER.'],
        ];
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId).'/credentials';
    }

    private function blankToNull(?string $value): ?string
    {
        return $value === null || trim($value) === '' ? null : $value;
    }

    /** `secret` é um OBJETO na API: vazio vira `{}` (SNMP v3 sem senhas), nunca `[]`. */
    private function secretObject(array $secret): array|\stdClass
    {
        return $secret === [] ? new \stdClass : $secret;
    }

    /**
     * Ativos que combinam com a busca (para abrir os vínculos do ativo). Só id e rótulos; o SERVER decide quem lê.
     *
     * @return array{state:string,data:list<array<string,mixed>>}
     */
    private function assetMatches(ServerApi $api, string $token, string $organizationId, string $q): array
    {
        try {
            $response = $api->request($token)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/assets?'.http_build_query(['limit' => 10, 'q' => $q]));
        } catch (\Throwable) {
            return ['state' => 'unavailable', 'data' => []];
        }
        if ($response->unauthorized()) {
            return ['state' => 'expired', 'data' => []];
        }
        $data = $response->json('data');
        if (! $response->successful() || ! is_array($data)) {
            return ['state' => $response->status() === 403 ? 'forbidden' : 'unavailable', 'data' => []];
        }

        return ['state' => 'ready', 'data' => array_values(array_map(
            fn (array $asset): array => [
                'id' => (string) ($asset['id'] ?? ''), 'hostname' => (string) ($asset['hostname'] ?? ''),
                'display_name' => (string) ($asset['display_name'] ?? ''), 'management_ip' => is_string($asset['management_ip'] ?? null) ? $asset['management_ip'] : null,
            ],
            array_filter($data, fn ($asset): bool => is_array($asset) && is_string($asset['id'] ?? null)),
        ))];
    }
}
