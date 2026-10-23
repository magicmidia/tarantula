<?php

namespace App\Http\Controllers;

use App\Services\OrganizationAdminProbe;
use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class AssetController extends Controller
{
    /** Filtros repassados ao SERVER, na ordem em que vão na consulta. Valores e faixas são decididos por ele. */
    private const FILTER_KEYS = ['q', 'status', 'observed_status', 'tag', 'site_id', 'vendor', 'sort'];

    /** Sites para o seletor e o filtro: até 10 páginas de 100; se sobrar, a tela avisa (nunca se descarta next_cursor em silêncio). */
    private const SITE_PAGES = 10;

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $filters = [];
        foreach (self::FILTER_KEYS as $key) {
            $value = $request->query($key);
            $filters[$key] = is_string($value) ? ($key === 'q' ? trim($value) : $value) : '';
        }
        // `deleted=only` é a visão dos administradores (P-11); qualquer outro valor é a lista normal.
        $filters['deleted'] = $request->query('deleted') === 'only' ? 'only' : '';
        $query = ['limit' => 50];
        if (is_string($request->query('cursor')) && $request->query('cursor') !== '') {
            $query['cursor'] = $request->query('cursor');
        }
        foreach ($filters as $key => $value) {
            if ($value !== '') {
                $query[$key] = $value;
            }
        }
        $base = '/api/v1/organizations/'.rawurlencode($organizationId);
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $assets = $api->request($token)->get($base.'/assets?'.http_build_query($query));
        } catch (\Throwable) {
            return $this->indexPage($request, $organizationId, $filters, ['serverState' => 'unavailable']);
        }
        if ($identity->unauthorized() || $assets->unauthorized()) {
            return $this->expired($request);
        }
        // A lista de excluídos recusada é um estado da tela (a UI só a oferece a quem a dica diz poder; o SERVER decide).
        if ($assets->status() === 403 && $filters['deleted'] === 'only') {
            return $this->indexPage($request, $organizationId, $filters, ['deletedForbidden' => true]);
        }
        if ($assets->status() === 403 || $assets->status() === 404) {
            abort($assets->status());
        }
        try {
            $sites = $this->loadSites($api, $token, $base);
        } catch (\Throwable) {
            return $this->indexPage($request, $organizationId, $filters, ['serverState' => 'unavailable']);
        }
        if ($sites['status'] === 401) {
            return $this->expired($request);
        }
        if ($sites['status'] === 403 || $sites['status'] === 404) {
            abort($sites['status']);
        }

        $user = $identity->successful() ? $identity->json() : $request->session()->get('server_user');
        $filterError = $assets->status() === 400
            ? 'Um dos filtros não é válido. Revise a busca e os estados selecionados.'
            : null;
        // Sem lista (SERVER fora, 5xx) ou sem sites, a tela não oferece formulário: salvar sem os sites reais limparia o site do ativo.
        if (($filterError === null && ! $assets->successful()) || $sites['sites'] === null) {
            return $this->indexPage($request, $organizationId, $filters, ['user' => $user, 'serverState' => 'unavailable']);
        }
        // Como objeto (não array): {} aninhado em custom_fields volta à tela como {} e não como [] — senão salvar
        // a edição trocaria silenciosamente um objeto vazio por uma lista vazia.
        $page = $assets->successful() ? ($assets->object() ?? new \stdClass) : new \stdClass;

        return $this->indexPage($request, $organizationId, $filters, [
            'user' => $user,
            'assets' => $page->data ?? [],
            'nextCursor' => $page->next_cursor ?? null,
            'filterError' => $filterError,
            'sites' => $sites['sites'],
            'sitesTruncated' => $sites['truncated'],
            'canViewDeleted' => ($filters['deleted'] === 'only' && $assets->successful())
                || OrganizationAdminProbe::isAdministrator($api, $token, $organizationId, (bool) ($user['is_global_administrator'] ?? false)),
        ]);
    }

    public function show(Request $request, string $organizationId, string $assetId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $base = '/api/v1/organizations/'.rawurlencode($organizationId);
        $props = ['user' => $request->session()->get('server_user'), 'organizationId' => $organizationId, 'asset' => null,
            'sites' => [], 'sitesTruncated' => false, 'serverState' => 'unavailable', 'success' => $request->session()->get('success')];
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $asset = $api->request($token)->get($base.'/assets/'.rawurlencode($assetId));
        } catch (\Throwable) {
            return Inertia::render('Assets/Show', $props);
        }
        if ($identity->unauthorized() || $asset->unauthorized()) {
            return $this->expired($request);
        }
        // Excluído ou inexistente: o SERVER responde 404 aqui; o detalhe não confirma nem nega a existência.
        if ($asset->status() === 403 || $asset->status() === 404) {
            abort($asset->status());
        }
        try {
            $sites = $this->loadSites($api, $token, $base);
        } catch (\Throwable) {
            return Inertia::render('Assets/Show', $props);
        }
        if ($sites['status'] === 401) {
            return $this->expired($request);
        }
        if (! $asset->successful() || $sites['sites'] === null) {
            return Inertia::render('Assets/Show', $props);
        }

        return Inertia::render('Assets/Show', [
            'user' => $identity->successful() ? $identity->json() : $props['user'],
            'asset' => $asset->object(),
            'sites' => $sites['sites'],
            'sitesTruncated' => $sites['truncated'],
            'serverState' => 'ready',
        ] + $props);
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
            return back()->withErrors($this->errorFor($response, 'create'));
        }

        return redirect($this->returnUrl($request, $organizationId))->with('success', 'Ativo cadastrado no SERVER.');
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
            return back()->withErrors($this->errorFor($response, 'update'));
        }

        return redirect($this->returnUrl($request, $organizationId, $assetId))->with('success', 'Ativo atualizado no SERVER.');
    }

    /** Exclusão lógica (DEC-075, P-11): o SERVER exige o estado `decommissioned`, a capacidade e a revisão atual. */
    public function destroy(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $outcome = $this->change($request, $api, 'delete', $organizationId, $assetId, $input);
        if ($outcome instanceof RedirectResponse) {
            return $outcome;
        }

        return redirect($this->returnUrl($request, $organizationId))
            ->with('success', 'Dispositivo excluído. Um administrador pode restaurá-lo em “Excluídos” enquanto o SERVER o retiver.');
    }

    public function restore(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $outcome = $this->change($request, $api, 'restore', $organizationId, $assetId, $input);
        if ($outcome instanceof RedirectResponse) {
            return $outcome;
        }

        return redirect($this->returnUrl($request, $organizationId))
            ->with('success', 'Dispositivo restaurado. Ele volta no estado Descomissionado.');
    }

    /** DELETE ou POST .../restore com If-Match e Idempotency-Key. Devolve o redirecionamento de falha, ou null no sucesso. */
    private function change(Request $request, ServerApi $api, string $operation, string $organizationId, string $assetId, array $input): ?RedirectResponse
    {
        $url = '/api/v1/organizations/'.rawurlencode($organizationId).'/assets/'.rawurlencode($assetId);
        try {
            $pending = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']]);
            $response = $operation === 'delete' ? $pending->delete($url) : $pending->post($url.'/restore');
        } catch (\Throwable) {
            return $this->uncertain('asset');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('asset');
        }

        return $response->successful() ? null : back()->withErrors($this->errorFor($response, $operation));
    }

    /**
     * Forma e tamanho do que a tela envia (DEC-034): tags é uma lista e custom_fields um objeto JSON.
     * Valores, formatos e limites de domínio são decididos pelo SERVER. O site é sempre `site_id` (um site real da
     * organização); o texto livre `site` deixou de ser aceito aqui.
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
            'site_id' => ['nullable', 'string', 'max:64'],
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
        $payload = [
            'hostname' => $input['hostname'],
            'display_name' => $input['display_name'] ?? null,
            'management_ip' => $input['management_ip'] ?? null,
            'vendor' => $input['vendor'] ?? null,
            'platform' => $input['platform'] ?? null,
            'model' => $input['model'] ?? null,
            'serial_number' => $input['serial_number'] ?? null,
            'os_version' => $input['os_version'] ?? null,
            'site_id' => $input['site_id'] ?? null,
            'rack' => $input['rack'] ?? null,
            'tenant' => $input['tenant'] ?? null,
            'asset_role' => $input['asset_role'] ?? null,
            'environment' => $input['environment'] ?? null,
            'criticality' => $input['criticality'] ?? null,
            'status' => $input['status'],
            'tags' => array_values(array_filter(array_map('trim', $input['tags'] ?? []), fn (string $tag): bool => $tag !== '')),
            'custom_fields' => $customFields,
        ];
        if ($update) {
            // `clear_fields` só existe no AssetPatch. Limpar o site é `site_id` (o `site` é só espelho de leitura).
            $clearable = ['management_ip', 'vendor', 'platform', 'model', 'serial_number', 'os_version', 'site_id', 'rack', 'tenant', 'asset_role', 'environment', 'criticality'];
            $payload['clear_fields'] = array_values(array_filter($clearable, fn (string $field): bool => array_key_exists($field, $input) && $input[$field] === null));
            // admin.openapi.yaml (AssetPatch): display_name é string, nunca null, e não consta de clear_fields; vazio na edição
            // significa "manter". A tela impede o campo vazio na edição (ver W2AssetFormDialog.vue); aqui, defesa em profundidade.
            if ($payload['display_name'] === null) {
                unset($payload['display_name']);
            }
        }

        return $payload;
    }

    /**
     * Sites da organização para o seletor/filtro (id e nome). `status` = primeira resposta que não foi sucesso.
     *
     * @return array{sites: list<array{id:string,name:string}>|null, truncated: bool, status: int|null}
     */
    private function loadSites(ServerApi $api, string $token, string $base): array
    {
        $sites = [];
        $cursor = null;
        for ($page = 0; $page < self::SITE_PAGES; $page++) {
            $response = $api->request($token)->get($base.'/sites?'.http_build_query(['limit' => 100] + ($cursor === null ? [] : ['cursor' => $cursor])));
            if (! $response->successful()) {
                return ['sites' => null, 'truncated' => false, 'status' => $response->status()];
            }
            foreach ($response->json('data') ?? [] as $site) {
                if (is_array($site) && is_string($site['id'] ?? null) && is_string($site['name'] ?? null)) {
                    $sites[] = ['id' => $site['id'], 'name' => $site['name']];
                }
            }
            $cursor = $response->json('next_cursor');
            if (! is_string($cursor) || $cursor === '') {
                return ['sites' => $sites, 'truncated' => false, 'status' => null];
            }
        }

        return ['sites' => $sites, 'truncated' => true, 'status' => null];
    }

    /**
     * Para onde voltar depois de uma mutação: a própria página de origem (lista com filtros e cursor, ou o detalhe da edição),
     * reconstruída só com CAMINHO e consulta, nunca com o host do Referer. Qualquer outra origem volta à lista.
     */
    private function returnUrl(Request $request, string $organizationId, ?string $detailAssetId = null): string
    {
        $index = '/organizations/'.rawurlencode($organizationId).'/assets';
        $allowed = [$index];
        if ($detailAssetId !== null) {
            $allowed[] = $index.'/'.rawurlencode($detailAssetId);
        }
        $referer = $request->headers->get('referer');
        $parts = is_string($referer) ? parse_url($referer) : false;
        if (! is_array($parts) || ($parts['host'] ?? null) !== $request->getHost() || ! in_array($parts['path'] ?? '', $allowed, true)) {
            return $index;
        }

        return $parts['path'].(isset($parts['query']) ? '?'.$parts['query'] : '');
    }

    /** @param array<string,mixed> $props */
    private function indexPage(Request $request, string $organizationId, array $filters, array $props): Response
    {
        return Inertia::render('Assets/Index', $props + [
            'user' => $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'assets' => [],
            'nextCursor' => null,
            'filters' => $filters,
            'filterError' => null,
            'serverState' => 'ready',
            'success' => $request->session()->get('success'),
            'sites' => [],
            'sitesTruncated' => false,
            'canViewDeleted' => false,
            'deletedForbidden' => false,
        ]);
    }

    /**
     * Erros do SERVER. O 400 traz o membro `errors` (campo => código): vira erro do campo do formulário. Sem ele, e nos
     * demais status, mensagem geral; 412 ganha a chave `revision` na edição para a tela recarregar o registro.
     */
    private function errorFor(ServerResponse $response, string $operation): array
    {
        if ($response->status() === 400) {
            $fields = self::serverFieldErrors($response, ['hostname', 'display_name', 'management_ip', 'vendor', 'platform', 'model', 'serial_number',
                'os_version', 'site_id', 'rack', 'tenant', 'asset_role', 'environment', 'criticality', 'status', 'tags', 'custom_fields'], 'asset');
            if ($response->json('errors.site_id') === 'unknown_site') {
                $fields['site_id'] = 'Este site não existe mais nesta organização. Recarregue a página e escolha outro.';
            }
            if ($response->json('errors.management_ip') === 'invalid_ip') {
                $fields['management_ip'] = 'Endereço IP inválido.';
            }
            if ($fields !== []) {
                return $fields;
            }
        }
        $code = $response->json('code');
        $stale = $operation === 'update' ? 'revision' : 'asset';

        return match (true) {
            $response->status() === 403 => ['asset' => match ($operation) {
                'create' => 'Seu papel não permite cadastrar dispositivos nesta organização.',
                'update' => 'Seu papel não permite esta alteração. Operadores não mudam as tags nem o site de um dispositivo já cadastrado; peça a um administrador da organização.',
                'delete' => 'Seu papel não permite excluir este dispositivo. A exclusão exige administrador da organização ou uma permissão de operador que cubra este dispositivo.',
                default => 'Seu papel não permite restaurar este dispositivo. A restauração exige administrador da organização ou uma permissão de operador que cubra este dispositivo.',
            }],
            $response->status() === 404 => ['asset' => match ($operation) {
                'delete' => 'O dispositivo não foi encontrado, já foi excluído ou seu papel não permite excluí-lo.',
                'restore' => 'O dispositivo não foi encontrado ou seu papel não permite restaurá-lo.',
                default => 'A organização ou o dispositivo não foi encontrado (ele pode ter sido excluído).',
            }],
            $response->status() === 409 && $code === 'asset_not_decommissioned' => ['asset' => 'Só é possível excluir um dispositivo no estado Descomissionado. Altere o estado administrativo e tente de novo.'],
            $response->status() === 409 && $code === 'asset_not_deleted' => ['asset' => 'O dispositivo não está excluído.'],
            $response->status() === 409 && $code === 'hostname_in_use' => ['asset' => 'Outro dispositivo desta organização já usa este hostname. Renomeie o outro dispositivo antes de restaurar este.'],
            $response->status() === 409 && in_array($operation, ['delete', 'restore'], true) => ['asset' => 'A chave de operação foi reutilizada com outros dados. Recarregue a lista e tente de novo.'],
            $response->status() === 409 => ['asset' => 'O hostname já existe nesta organização ou a chave de repetição foi reutilizada com outros dados.'],
            $response->status() === 412 => [$stale => $operation === 'update'
                ? 'O ativo mudou desde a leitura. O registro foi recarregado com os valores atuais; revise e salve de novo.'
                : 'O dispositivo mudou desde a leitura. A lista foi recarregada com os valores atuais; revise e repita a operação.'],
            $response->status() === 413 => ['asset' => 'Os campos adicionais excedem o limite aceito pelo SERVER.'],
            in_array($response->status(), [400, 422], true) => ['asset' => 'O SERVER recusou os dados do ativo. Revise hostname, IP, tags e campos adicionais.'],
            default => ['asset' => 'O SERVER não confirmou a operação. Consulte o estado antes de tentar novamente.'],
        };
    }
}
