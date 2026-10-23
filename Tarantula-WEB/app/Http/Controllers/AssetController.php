<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class AssetController extends Controller
{
    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $query = ['limit' => 50];
        $filters = [
            'q' => is_string($request->query('q')) ? trim($request->query('q')) : '',
            'status' => is_string($request->query('status')) ? $request->query('status') : '',
            'observed_status' => is_string($request->query('observed_status')) ? $request->query('observed_status') : '',
        ];
        if (is_string($request->query('cursor')) && $request->query('cursor') !== '') {
            $query['cursor'] = $request->query('cursor');
        }
        foreach ($filters as $key => $value) {
            if ($value !== '') {
                $query[$key] = $value;
            }
        }
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $assets = $api->request($token)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/assets?'.http_build_query($query));
        } catch (\Throwable) {
            return Inertia::render('Assets/Index', [
                'user' => $request->session()->get('server_user'),
                'organizationId' => $organizationId,
                'assets' => [],
                'nextCursor' => null,
                'filters' => $filters,
                'filterError' => null,
                'serverState' => 'unavailable',
            ]);
        }
        if ($identity->unauthorized() || $assets->unauthorized()) {
            return $this->expired($request);
        }
        if ($assets->status() === 403 || $assets->status() === 404) {
            abort($assets->status());
        }

        // Como objeto (não array): {} aninhado em custom_fields volta à tela como {} e não como [] — senão salvar
        // a edição trocaria silenciosamente um objeto vazio por uma lista vazia.
        $page = $assets->successful() ? ($assets->object() ?? new \stdClass) : new \stdClass;
        $filterError = $assets->status() === 400
            ? 'Um dos filtros não é válido. Revise a busca e os estados selecionados.'
            : null;

        return Inertia::render('Assets/Index', [
            'user' => $identity->successful() ? $identity->json() : $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'assets' => $page->data ?? [],
            'nextCursor' => $page->next_cursor ?? null,
            'filters' => $filters,
            'filterError' => $filterError,
            'serverState' => $assets->successful() || $filterError !== null ? 'ready' : 'unavailable',
            'success' => $request->session()->get('success'),
        ]);
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate($this->rules());
        $customFields = $this->customFields($request, $input);
        if ($customFields === null) {
            return back()->withErrors(['custom_fields' => 'Os campos adicionais devem ser um objeto JSON de até 8 KB.']);
        }
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->post('/api/v1/organizations/'.rawurlencode($organizationId).'/assets', $this->payload($input, $customFields));
        } catch (\Throwable) {
            return $this->uncertain('asset');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('asset');
        }
        if (! $response->successful()) {
            return back()->withErrors($this->errorFor($response));
        }

        return redirect()->route('organizations.assets.index', $organizationId)->with('success', 'Ativo cadastrado no SERVER.');
    }

    public function update(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate($this->rules() + [
            'revision' => ['required', 'integer', 'min:1'],
        ]);
        $customFields = $this->customFields($request, $input);
        if ($customFields === null) {
            return back()->withErrors(['custom_fields' => 'Os campos adicionais devem ser um objeto JSON de até 8 KB.']);
        }
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders([
                    'If-Match' => '"'.$input['revision'].'"',
                    'Idempotency-Key' => $input['idempotency_key'],
                ])
                ->patch('/api/v1/organizations/'.rawurlencode($organizationId).'/assets/'.rawurlencode($assetId), $this->payload($input, $customFields, update: true));
        } catch (\Throwable) {
            return $this->uncertain('asset');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('asset');
        }
        if (! $response->successful()) {
            return back()->withErrors($this->errorFor($response));
        }

        return redirect()->route('organizations.assets.index', $organizationId)->with('success', 'Ativo atualizado no SERVER.');
    }

    /**
     * Forma e tamanho do que a tela envia (DEC-034): tags é uma lista e custom_fields um objeto JSON.
     * Valores, formatos e limites de domínio são decididos pelo SERVER.
     */
    private function rules(): array
    {
        return [
            'hostname' => ['required', 'string', 'max:253'],
            'display_name' => ['nullable', 'string', 'max:120'],
            'management_ip' => ['nullable', 'ip'],
            'vendor' => ['nullable', 'string', 'max:160'],
            'platform' => ['nullable', 'string', 'max:160'],
            'model' => ['nullable', 'string', 'max:160'],
            'serial_number' => ['nullable', 'string', 'max:160'],
            'os_version' => ['nullable', 'string', 'max:160'],
            'site' => ['nullable', 'string', 'max:160'],
            'rack' => ['nullable', 'string', 'max:160'],
            'tenant' => ['nullable', 'string', 'max:160'],
            'asset_role' => ['nullable', 'string', 'max:160'],
            'environment' => ['nullable', 'string', 'max:160'],
            'criticality' => ['nullable', 'string', 'max:160'],
            'status' => ['required', 'in:planned,active,maintenance,decommissioning,decommissioned'],
            'tags' => ['nullable', 'array', 'max:200'],
            'tags.*' => ['string', 'max:160'],
            'custom_fields' => ['nullable', 'array'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ];
    }

    /**
     * custom_fields precisa chegar ao SERVER como OBJETO JSON ({} e objetos aninhados vazios inclusive),
     * o que o array do PHP não distingue de lista: lê-se do corpo JSON original. Null = inválido.
     */
    private function customFields(Request $request, array $input): ?object
    {
        // JSON_THROW_ON_ERROR: o que não se consegue ler nem serializar é erro de VALIDAÇÃO (nada foi enviado),
        // nunca "resultado incerto". Antes, json_encode() falho virava '' e a falha aparecia depois do envio.
        try {
            $body = $request->isJson() ? json_decode($request->getContent(), flags: JSON_THROW_ON_ERROR) : null;
            $value = is_object($body)
                ? ($body->custom_fields ?? new \stdClass)
                : (object) ($input['custom_fields'] ?? []);

            return is_object($value) && strlen(json_encode($value, JSON_THROW_ON_ERROR)) <= 8192 ? $value : null;
        } catch (\JsonException) {
            return null;
        }
    }

    private function payload(array $input, object $customFields, bool $update = false): array
    {
        $clearable = ['management_ip', 'vendor', 'platform', 'model', 'serial_number', 'os_version', 'site', 'rack', 'tenant', 'asset_role', 'environment', 'criticality'];
        $clearFields = array_values(array_filter($clearable, fn (string $field): bool => array_key_exists($field, $input) && $input[$field] === null));

        $payload = [
            'hostname' => $input['hostname'],
            'display_name' => $input['display_name'] ?? null,
            'management_ip' => $input['management_ip'] ?? null,
            'vendor' => $input['vendor'] ?? null,
            'platform' => $input['platform'] ?? null,
            'model' => $input['model'] ?? null,
            'serial_number' => $input['serial_number'] ?? null,
            'os_version' => $input['os_version'] ?? null,
            'site' => $input['site'] ?? null,
            'rack' => $input['rack'] ?? null,
            'tenant' => $input['tenant'] ?? null,
            'asset_role' => $input['asset_role'] ?? null,
            'environment' => $input['environment'] ?? null,
            'criticality' => $input['criticality'] ?? null,
            'status' => $input['status'],
            'tags' => array_values(array_filter(array_map('trim', $input['tags'] ?? []), fn (string $tag): bool => $tag !== '')),
            'custom_fields' => $customFields,
            'clear_fields' => $clearFields,
        ];
        // admin.openapi.yaml (AssetPatch): display_name é string, nunca null, e não consta de clear_fields; vazio na edição
        // significa "manter". A tela impede o campo vazio na edição (ver Assets/Index.vue); aqui, defesa em profundidade.
        if ($update && $payload['display_name'] === null) {
            unset($payload['display_name']);
        }

        return $payload;
    }

    /**
     * Erros do SERVER. O 400 traz o membro `errors` (campo => código): vira erro do campo do formulário. Sem ele, e nos
     * demais status, mensagem geral; 412 ganha a chave `revision` para a tela recarregar o registro.
     */
    private function errorFor(ServerResponse $response): array
    {
        if ($response->status() === 400) {
            $fields = self::serverFieldErrors($response, ['hostname', 'display_name', 'management_ip', 'vendor', 'platform', 'model', 'serial_number',
                'os_version', 'site', 'rack', 'tenant', 'asset_role', 'environment', 'criticality', 'status', 'tags', 'custom_fields'], 'asset');
            if ($fields !== []) {
                return $fields;
            }
        }

        return match ($response->status()) {
            403 => ['asset' => 'Seu papel não permite esta operação nesta organização.'],
            404 => ['asset' => 'A organização ou o ativo não foi encontrado.'],
            409 => ['asset' => 'O hostname já existe nesta organização ou a chave de repetição foi reutilizada com outros dados.'],
            412 => ['revision' => 'O ativo mudou desde a leitura. O registro foi recarregado com os valores atuais; revise e salve de novo.'],
            400, 422 => ['asset' => 'O SERVER recusou os dados do ativo. Revise hostname, IP, tags e campos adicionais.'],
            default => ['asset' => 'Não foi possível concluir a operação no SERVER.'],
        };
    }
}
