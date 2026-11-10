<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use App\Support\CredentialList;
use App\Support\ServerPage;
use Illuminate\Http\Client\Response as ServerReply;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Exportação Git (03-T17, DEC-037/044): a WEB só adapta as chamadas. Opcional, desligada por padrão e por organização; quem decide
 * tudo (lista de hosts da instalação, URL, divergência, push sem força, só o texto sanitizado) é o SERVER, e só administradores
 * (`git_export.read/manage`) leem ou mudam. Esta tela nunca recebe nem guarda o segredo da credencial: o destino aponta para um
 * perfil de finalidade `git_export` (somente-escrita, 03-T9). O texto de erro do remoto nunca chega aqui: só códigos fixos.
 */
class GitExportController extends Controller
{
    use SendsV4Mutations;

    private const FIELDS = [
        'name' => 'name', 'url' => 'url', 'branch' => 'branch', 'base_dir' => 'base_dir', 'author_name' => 'author_name',
        'author_email' => 'author_email', 'credential_id' => 'credential_id', 'ssh_host_key' => 'ssh_host_key',
    ];

    private const DESTINATION_STATES = ['idle', 'ok', 'retrying', 'diverged', 'git_unavailable'];

    private const ITEM_STATES = ['pending', 'exported', 'unchanged', 'refused', 'gone'];

    private const PAGE = 20;

    private const BUSY = [
        'git_export_busy' => ['git', 'O SERVER está com todas as vagas de trabalho Git ocupadas: nada foi iniciado. Tente de novo em instantes.'],
        'git_export_unavailable' => ['git', 'Este SERVER está sem o exportador Git (armazenamento de artefatos ou git ausente): nada foi feito.'],
    ];

    public function show(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $base = $this->base($organizationId);
        try {
            $list = $api->request($token)->get($base.'/git-destinations');
        } catch (\Throwable) {
            return $this->render($request, $organizationId, ['state' => 'unavailable']);
        }
        if ($list->unauthorized()) {
            return $this->expired($request);
        }
        if ($list->status() === 404) {
            abort(404);
        }
        if ($list->status() === 403) {
            return $this->render($request, $organizationId, ['state' => 'forbidden']);
        }
        $parsed = $list->successful() ? $this->listing($list) : null;
        if ($parsed === null) {
            return $this->render($request, $organizationId, ['state' => 'unavailable']);
        }

        // Só os perfis de finalidade `git_export` servem a um destino; a lista é de administradores, como a própria tela.
        $profiles = CredentialList::load($api, $token, $organizationId, maxPages: 3);
        if ($profiles['status'] === 'expired') {
            return $this->expired($request);
        }

        $ids = array_column($parsed['destinations'], 'id');
        $asked = $request->query('destination');
        $selected = is_string($asked) && in_array($asked, $ids, true) ? $asked : ($ids[0] ?? null);
        $exports = ['state' => 'idle', 'data' => [], 'nextCursor' => null];
        $filter = $request->query('state');
        $filter = is_string($filter) && in_array($filter, self::ITEM_STATES, true) ? $filter : null;
        $cursor = ServerPage::cursor($request->query('cursor'));
        if ($selected !== null) {
            $exports = $this->exports($api, $token, $base, $selected, $filter, $cursor);
            if ($exports === null) {
                return $this->expired($request);
            }
        }

        return $this->render($request, $organizationId, $parsed + [
            'state' => 'ready',
            'profiles' => [
                'state' => $profiles['status'] === 'ready' ? 'ready' : 'unavailable', 'truncated' => $profiles['truncated'],
                'data' => $profiles['status'] === 'ready' ? $this->gitProfiles($profiles['data']) : [],
            ],
            'selected' => $selected,
            'exports' => $exports,
            'exportFilter' => $filter,
        ]);
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'name' => ['required', 'string', 'max:120'],
            'url' => ['required', 'string', 'max:300'],
            'branch' => ['required', 'string', 'max:100'],
            'base_dir' => ['nullable', 'string', 'max:260'],
            'author_name' => ['required', 'string', 'max:100'],
            'author_email' => ['required', 'string', 'max:120'],
            'credential_id' => ['required', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'],
            'ssh_host_key' => ['nullable', 'string', 'max:1000'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = ['name' => $input['name'], 'url' => $input['url'], 'branch' => $input['branch'], 'base_dir' => $input['base_dir'] ?? '',
            'author_name' => $input['author_name'], 'author_email' => $input['author_email'], 'credential_id' => $input['credential_id']];
        if (($input['ssh_host_key'] ?? null) !== null) {
            $body['ssh_host_key'] = $input['ssh_host_key'];
        }

        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/git-destinations', $body, ['Idempotency-Key' => $input['idempotency_key']], 'git', self::FIELDS, [
            'git_destination_name_exists' => ['name', 'Já existe um destino com este nome nesta organização (maiúsculas e minúsculas não diferenciam).'],
            'too_many_git_destinations' => ['git', 'A organização já tem 4 destinos, o limite. Apague um antes de criar outro.'],
            ...$this->commonProblems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Destino criado no SERVER, desligado. Nada é exportado até alguém ligá-lo.');
    }

    public function update(Request $request, string $organizationId, string $destinationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'revision' => ['required', 'integer', 'min:1'],
            'enabled' => ['sometimes', 'boolean'],
            'name' => ['sometimes', 'string', 'max:120'],
            'url' => ['sometimes', 'string', 'max:300'],
            'branch' => ['sometimes', 'string', 'max:100'],
            'base_dir' => ['sometimes', 'nullable', 'string', 'max:260'],
            'author_name' => ['sometimes', 'string', 'max:100'],
            'author_email' => ['sometimes', 'string', 'max:120'],
            'credential_id' => ['sometimes', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'],
            'ssh_host_key' => ['sometimes', 'nullable', 'string', 'max:1000'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = array_diff_key($input, array_flip(['revision', 'idempotency_key']));
        // A requisição converte "" em null: para `base_dir`, "" é a raiz do repositório. A chave do host só se informa, nunca se apaga
        // (o SERVER a descarta ao sair de ssh).
        if (array_key_exists('base_dir', $body)) {
            $body['base_dir'] ??= '';
        }
        if (array_key_exists('ssh_host_key', $body) && $body['ssh_host_key'] === null) {
            unset($body['ssh_host_key']);
        }
        if (array_key_exists('enabled', $body)) {
            $body['enabled'] = (bool) $body['enabled'];
        }
        if ($body === []) {
            return back()->withErrors(['git' => 'Nenhuma alteração para salvar.']);
        }

        $response = $this->mutateV4($request, $api, 'PATCH', $this->destination($organizationId, $destinationId), $body, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'git', self::FIELDS, [
            'git_destination_name_exists' => ['name', 'Já existe um destino com este nome nesta organização (maiúsculas e minúsculas não diferenciam).'],
            412 => ['revision', 'O destino mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            428 => ['revision', 'O destino mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            ...$this->commonProblems(),
        ]);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        $warnings = $response->json('warnings');
        $redirect = back()->with('success', 'Destino atualizado no SERVER.');

        return is_array($warnings) && in_array('base_dir_changed_previous_files_remain', $warnings, true)
            ? $redirect->with('gitWarning', 'base_dir_changed_previous_files_remain') : $redirect;
    }

    public function destroy(Request $request, string $organizationId, string $destinationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'confirm' => ['accepted'], 'idempotency_key' => self::idempotencyKeyRules()]);

        $response = $this->mutateV4($request, $api, 'DELETE', $this->destination($organizationId, $destinationId), null, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'git', self::FIELDS, [
            412 => ['revision', 'O destino mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            428 => ['revision', 'O destino mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            ...$this->commonProblems(),
        ], sameKey: false);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Destino apagado no SERVER. Nada foi removido do repositório e as versões que ele segurava voltaram a seguir a retenção.');
    }

    /** Teste de conexão (`git ls-remote`): não muda o estado do destino e o SERVER limita a frequência. */
    public function test(Request $request, string $organizationId, string $destinationId, ServerApi $api): RedirectResponse
    {
        $response = $this->mutateV4($request, $api, 'POST', $this->destination($organizationId, $destinationId).'/test', null, [], 'git', [], [
            'git_export_test_rate_limited' => ['git', 'Testes demais em pouco tempo nesta organização. Aguarde um minuto e tente de novo.'],
            ...self::BUSY,
            ...$this->commonProblems(),
        ], sameKey: false);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        $json = $response->json();
        if (! is_array($json) || ! is_bool($json['ok'] ?? null) || ! (($json['branch_exists'] ?? null) === null || is_bool($json['branch_exists']))) {
            return $this->uncertain('git', sameKey: false);
        }

        return back()->with('gitTest', ['destination_id' => $destinationId, 'ok' => $json['ok'], 'error_code' => $this->code($json['error_code'] ?? null), 'branch_exists' => $json['branch_exists'] ?? null]);
    }

    /** Exporta agora, sem esperar o agendador. Envia commits ao repositório: exige a confirmação específica da tela. */
    public function run(Request $request, string $organizationId, string $destinationId, ServerApi $api): RedirectResponse
    {
        $request->validate(['confirm' => ['accepted']]);

        $response = $this->mutateV4($request, $api, 'POST', $this->destination($organizationId, $destinationId).'/run', null, [], 'git', [], [
            'git_export_run_in_progress' => ['git', 'Já há uma execução deste destino em andamento. Aguarde terminar e confira a lista de exportações.'],
            'git_destination_disabled' => ['git', 'O destino está desligado: ligue-o antes de exportar.'],
            ...self::BUSY,
            ...$this->commonProblems(),
        ], sameKey: false);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        $json = $response->json();
        $counts = [];
        foreach (['queued', 'exported', 'unchanged', 'refused'] as $key) {
            if (! is_array($json) || ! is_int($json[$key] ?? null) || $json[$key] < 0) {
                return $this->uncertain('git', sameKey: false);
            }
            $counts[$key] = $json[$key];
        }
        if (! in_array($json['result'] ?? null, ['done', 'idle', 'failed'], true) || ! is_bool($json['diverged'] ?? null)) {
            return $this->uncertain('git', sameKey: false);
        }

        // Falha do destino (remoto fora, autenticação, divergência) é `200 result: failed`: nunca se apresenta como sucesso.
        return back()->with('gitRun', ['destination_id' => $destinationId, 'result' => $json['result'], 'error_code' => $this->code($json['error_code'] ?? null), 'diverged' => $json['diverged']] + $counts);
    }

    /** Aceita o remoto como está depois de uma divergência; a exportação segue por cima do que ele tem. Só administradores, com confirmação. */
    public function acknowledge(Request $request, string $organizationId, string $destinationId, ServerApi $api): RedirectResponse
    {
        $request->validate(['confirm' => ['accepted']]);

        $response = $this->mutateV4($request, $api, 'POST', $this->destination($organizationId, $destinationId).'/acknowledge-divergence', null, [], 'git', [], [
            'not_diverged' => ['git', 'Este destino não está parado por divergência (talvez outra pessoa já a tenha reconhecido). Nada foi alterado.'],
            ...$this->commonProblems(),
        ], sameKey: false);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Divergência reconhecida no SERVER: a exportação segue por cima do que o repositório remoto tem.');
    }

    /** @return array<string,array{0:string,1:string}> */
    private function commonProblems(): array
    {
        return [
            'status:403' => ['git', 'Só administradores da organização gerenciam a exportação Git (e a organização não pode estar suspensa). O SERVER recusou a operação.'],
            'status:404' => ['git', 'Organização ou destino não encontrado (o destino pode ter sido apagado).'],
            'status:409' => ['git', 'A chave de operação foi reutilizada com outros dados, ou o estado mudou. Recarregue a página e tente de novo.'],
            'status:413' => ['git', 'O conteúdo enviado é grande demais para o SERVER.'],
        ];
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId);
    }

    private function destination(string $organizationId, string $destinationId): string
    {
        return $this->base($organizationId).'/git-destinations/'.rawurlencode($destinationId);
    }

    /** Código curto e fixo do SERVER (nunca texto do remoto): outra coisa vira "sem código". */
    private function code(mixed $value): ?string
    {
        return is_string($value) && preg_match('/^[a-z0-9_]{1,64}$/D', $value) === 1 ? $value : null;
    }

    private function int(mixed $value): ?int
    {
        return is_int($value) ? $value : null;
    }

    /**
     * @return array{destinations:list<array<string,mixed>>,gitAvailable:bool,exportConfigured:bool,hostAllowlistConfigured:bool,exportAvailable:bool}|null
     */
    private function listing(ServerReply $response): ?array
    {
        $json = $response->json();
        $data = is_array($json) ? ($json['data'] ?? null) : null;
        if (! is_array($data)) {
            return null;
        }
        $destinations = [];
        foreach ($data as $item) {
            $shaped = $this->shape($item);
            if ($shaped === null) {
                return null;
            }
            $destinations[] = $shaped;
        }
        // Falha fechada: indicador ausente ou que não é `true` conta como NÃO configurado (nada é alcançável sem a lista de hosts).
        $flag = fn (string $name): bool => ($json[$name] ?? null) === true;

        return [
            'destinations' => $destinations, 'gitAvailable' => $flag('git_available'), 'exportConfigured' => $flag('export_configured'),
            'hostAllowlistConfigured' => $flag('host_allowlist_configured'), 'exportAvailable' => $flag('export_available') && $flag('host_allowlist_configured'),
        ];
    }

    /** @return array<string,mixed>|null */
    private function shape(mixed $d): ?array
    {
        if (! is_array($d) || ! is_string($d['id'] ?? null) || ! is_string($d['name'] ?? null) || ! is_bool($d['enabled'] ?? null) || ! is_int($d['revision'] ?? null)
            || ! is_array($d['status'] ?? null) || ! in_array($d['status']['state'] ?? null, self::DESTINATION_STATES, true)) {
            return null;
        }
        foreach (['url', 'branch', 'base_dir', 'author_name', 'author_email'] as $key) {
            if (! is_string($d[$key] ?? null)) {
                return null;
            }
        }
        $s = $d['status'];
        $counts = [];
        foreach (['consecutive_failures', 'pending', 'exported', 'unchanged', 'refused', 'gone'] as $key) {
            if (! is_int($s[$key] ?? null) || $s[$key] < 0) {
                return null;
            }
            $counts[$key] = $s[$key];
        }
        $commit = $s['last_exported_commit'] ?? null;

        return [
            'id' => $d['id'], 'name' => $d['name'], 'enabled' => $d['enabled'], 'url' => $d['url'], 'branch' => $d['branch'], 'base_dir' => $d['base_dir'],
            'author_name' => $d['author_name'], 'author_email' => $d['author_email'], 'revision' => $d['revision'],
            'credential_id' => is_string($d['credential_id'] ?? null) ? $d['credential_id'] : null,
            'ssh_host_key' => is_string($d['ssh_host_key'] ?? null) ? $d['ssh_host_key'] : null,
            'ssh_host_key_fingerprint' => is_string($d['ssh_host_key_fingerprint'] ?? null) ? $d['ssh_host_key_fingerprint'] : null,
            'export_since_unix_seconds' => $this->int($d['export_since_unix_seconds'] ?? null),
            'status' => $counts + [
                'state' => $s['state'], 'stalled' => ($s['stalled'] ?? false) === true, 'last_error_code' => $this->code($s['last_error_code'] ?? null),
                'next_attempt_at_unix_seconds' => $this->int($s['next_attempt_at_unix_seconds'] ?? null), 'last_attempt_at_unix_seconds' => $this->int($s['last_attempt_at_unix_seconds'] ?? null),
                'last_success_at_unix_seconds' => $this->int($s['last_success_at_unix_seconds'] ?? null), 'diverged_at_unix_seconds' => $this->int($s['diverged_at_unix_seconds'] ?? null),
                'lag_seconds' => $this->int($s['lag_seconds'] ?? null),
                'last_exported_commit' => is_string($commit) && preg_match('/^[0-9a-f]{7,64}$/D', $commit) === 1 ? $commit : null,
            ],
        ];
    }

    /**
     * Só o necessário para escolher a credencial de um destino: perfis de finalidade `git_export` (nunca metadado de outro uso).
     *
     * @param  list<array<string,mixed>>  $profiles
     * @return list<array<string,mixed>>
     */
    private function gitProfiles(array $profiles): array
    {
        $only = array_filter($profiles, fn (array $p): bool => ($p['purpose'] ?? null) === 'git_export' && is_string($p['id'] ?? null) && is_string($p['name'] ?? null) && is_string($p['type'] ?? null));

        return array_values(array_map(fn (array $p): array => ['id' => $p['id'], 'name' => $p['name'], 'type' => $p['type'], 'purpose' => 'git_export', 'state' => ($p['state'] ?? null) === 'expired' ? 'expired' : 'active'], $only));
    }

    /**
     * Histórico da fila do destino escolhido. `null` = sessão expirada (401).
     *
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string}|null
     */
    private function exports(ServerApi $api, string $token, string $base, string $destinationId, ?string $state, ?string $cursor): ?array
    {
        $query = ['limit' => self::PAGE] + ($state !== null ? ['state' => $state] : []) + ($cursor !== null ? ['cursor' => $cursor] : []);
        try {
            $response = $api->request($token)->get($base.'/git-destinations/'.rawurlencode($destinationId).'/exports?'.http_build_query($query));
        } catch (\Throwable) {
            return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null];
        }
        if ($response->unauthorized()) {
            return null;
        }
        $page = ServerPage::from($response);
        $rows = [];
        foreach ($page['data'] as $item) {
            $row = $this->item($item);
            if ($row === null) {
                return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null];
            }
            $rows[] = $row;
        }

        return ['data' => $rows] + $page;
    }

    /** @return array<string,mixed>|null */
    private function item(mixed $i): ?array
    {
        if (! is_array($i) || ! is_int($i['sequence'] ?? null) || ! is_string($i['version_id'] ?? null) || preg_match('/^[0-9a-f]{32}$/D', $i['version_id']) !== 1
            || ! in_array($i['state'] ?? null, self::ITEM_STATES, true) || ! is_int($i['attempts'] ?? null) || ! is_int($i['queued_at_unix_seconds'] ?? null)) {
            return null;
        }
        $commit = $i['commit'] ?? null;

        return ['sequence' => $i['sequence'], 'version_id' => $i['version_id'], 'state' => $i['state'], 'attempts' => $i['attempts'],
            'error_code' => $this->code($i['error_code'] ?? null), 'commit' => is_string($commit) && preg_match('/^[0-9a-f]{7,64}$/D', $commit) === 1 ? $commit : null,
            'queued_at_unix_seconds' => $i['queued_at_unix_seconds'], 'finished_at_unix_seconds' => $this->int($i['finished_at_unix_seconds'] ?? null)];
    }

    /** @param array<string,mixed> $props */
    private function render(Request $request, string $organizationId, array $props): Response
    {
        return Inertia::render('Settings/GitExport', $props + [
            'user' => $request->session()->get('server_user'),
            'serverState' => ($props['state'] ?? '') === 'unavailable' ? 'unavailable' : 'ready',
            'organizationId' => $organizationId,
            'destinations' => [], 'gitAvailable' => false, 'exportConfigured' => false, 'hostAllowlistConfigured' => false, 'exportAvailable' => false,
            'profiles' => ['state' => 'unavailable', 'truncated' => false, 'data' => []],
            'selected' => null, 'exports' => ['state' => 'idle', 'data' => [], 'nextCursor' => null], 'exportFilter' => null,
            'lastRun' => $request->session()->get('gitRun'),
            'lastTest' => $request->session()->get('gitTest'),
            'warning' => $request->session()->get('gitWarning'),
            'success' => $request->session()->get('success'),
        ]);
    }
}
