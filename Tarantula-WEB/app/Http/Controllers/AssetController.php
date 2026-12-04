<?php

namespace App\Http\Controllers;

use App\Services\OrganizationAdminProbe;
use App\Services\ServerApi;
use App\Support\AssetConfigPanels;
use App\Support\AssetOperationsPanels;
use App\Support\CompliancePanels;
use App\Support\ServerPage;
use App\Support\TerminalPanels;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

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
            'sites' => [], 'sitesTruncated' => false, 'serverState' => 'unavailable', 'success' => $request->session()->get('success'),
            'tab' => 'cadastro', 'isAdministrator' => false, 'view' => null, 'configuration' => null, 'versions' => null, 'content' => null, 'facts' => null, 'diff' => null,
            'operations' => null, 'compliance' => null, 'restoreAccess' => null, 'terminal' => null];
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

        $user = $identity->successful() ? $identity->json() : $props['user'];
        // 03-T20: abas de configuração (versões, diff, fatos). Falha delas é estado da aba; só o 401 derruba a sessão.
        $panels = new AssetConfigPanels($api, $token, $base, $assetId);
        $tab = AssetConfigPanels::tab($request->query('tab'));
        $admin = $tab !== 'cadastro' && OrganizationAdminProbe::isAdministrator($api, $token, $organizationId, (bool) ($user['is_global_administrator'] ?? false));
        $config = $panels->props($tab, $request->query(), $admin);
        // Coleta e Segurança (03-T20/T21): leituras próprias, só da aba aberta.
        $operations = new AssetOperationsPanels($api, $token, $base, $assetId);
        $config['operations'] = $operations->props($tab, $request->query(), $admin);
        // 04-T13: aba Conformidade (resultados por política/regra do SERVER; correção só como prévia -> confirmação).
        $compliance = new CompliancePanels($api, $token, $organizationId);
        $config['compliance'] = $tab === 'conformidade'
            ? $compliance->assetTab($assetId, $request->query('cursor'), $request->query('policy'), $compliance->access((bool) ($user['is_global_administrator'] ?? false))) : null;
        // A2: "Restaurar esta versão" na aba Histórico é só dica de interface (grant `change.apply` ativo; o SERVER decide na prévia e na confirmação).
        $config['restoreAccess'] = $tab === 'historico' ? $compliance->access((bool) ($user['is_global_administrator'] ?? false)) : null;
        // 05-T9: aba Terminal (disponibilidade e sessões deste dispositivo; o ticket e o WebSocket nunca passam pelo PHP).
        $terminal = new TerminalPanels($api, $token, $base, $assetId);
        $config['terminal'] = $tab === 'terminal' ? $terminal->props(ServerPage::cursor($request->query('cursor'))) : null;
        if ($panels->unauthorized() || $operations->unauthorized() || $compliance->unauthorized() || $terminal->unauthorized()) {
            return $this->expired($request);
        }

        return Inertia::render('Assets/Show', [
            'user' => $user,
            'asset' => $asset->object(),
            'sites' => $sites['sites'],
            'sitesTruncated' => $sites['truncated'],
            'serverState' => 'ready',
        ] + $config + $props);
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

    // --- W3: exportar e importar CSV (01R-T8/T11). O formato, os limites, a neutralização de fórmulas e a decisão de cada linha
    // são do SERVER; aqui ficam o repasse (a exportação sem carregar o arquivo na memória) e as mensagens. ---

    /** Filtros que a exportação aceita (os da lista, menos `sort` e `deleted`, que o SERVER recusa com 400). */
    private const EXPORT_FILTER_KEYS = ['q', 'status', 'observed_status', 'tag', 'site_id', 'vendor'];

    /** Mesmo teto do SERVER (2 MiB), em KiB para a regra `max` do Laravel; é conveniência, quem decide é o SERVER (413). */
    private const IMPORT_MAX_KIB = 2048;

    /** Linhas do relatório que seguem para a tela: as rejeitadas primeiro, o resto até este total (o relatório pode ter 5.000). */
    private const IMPORT_ROWS_SHOWN = 200;

    /**
     * Baixa o CSV do SERVER repassando o fluxo em blocos (a exportação pode ter milhares de linhas). Falha antes do primeiro
     * byte volta à lista com a mensagem; o navegador só baixa quando o SERVER respondeu 200.
     */
    public function export(Request $request, string $organizationId, ServerApi $api): StreamedResponse|RedirectResponse
    {
        $query = [];
        foreach (self::EXPORT_FILTER_KEYS as $key) {
            $value = $request->query($key);
            if (is_string($value) && trim($value) !== '') {
                $query[$key] = $key === 'q' ? trim($value) : $value;
            }
        }
        $url = '/api/v1/organizations/'.rawurlencode($organizationId).'/assets/export'.($query === [] ? '' : '?'.http_build_query($query));
        try {
            // timeout: com `stream` vale a espera por dados entre leituras, não o total; o SERVER abandona quem para por 30 s.
            $response = $api->request((string) $request->session()->get('server_token'))
                ->timeout(30)->withOptions(['stream' => true])->withHeaders(['Accept' => 'text/csv'])->get($url);
        } catch (\Throwable) {
            return $this->exportFailed($organizationId, $query, 'Não foi possível consultar o SERVER. Nenhum arquivo foi gerado; tente de novo.');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if (! $response->successful()) {
            return $this->exportFailed($organizationId, $query, $this->exportMessage($response));
        }
        $body = $response->toPsrResponse()->getBody();

        // ponytail: falha no meio do fluxo interrompe a resposta (exceção), mas o PHP não consegue garantir que o cliente
        // perceba o corte; o SERVER também aborta a transferência. Quem conferir o arquivo vê o fim sem a última linha completa.
        return response()->stream(function () use ($body): void {
            while (! $body->eof()) {
                echo $body->read(8192);
                flush();
            }
        }, 200, [
            'Content-Type' => 'text/csv; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="assets.csv"',
            'Cache-Control' => 'no-store',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    /** @param array<string,string> $query */
    private function exportFailed(string $organizationId, array $query, string $message): RedirectResponse
    {
        $index = '/organizations/'.rawurlencode($organizationId).'/assets';

        return redirect($index.($query === [] ? '' : '?'.http_build_query($query)))->with('export_error', $message);
    }

    private function exportMessage(ServerResponse $response): string
    {
        $retry = (int) $response->header('Retry-After');

        return match (true) {
            $response->status() === 503 && $response->json('code') === 'export_busy' => 'Há exportações demais em andamento no SERVER. Tente de novo '
                .($retry > 0 ? "em cerca de $retry s." : 'em instantes.'),
            $response->status() === 400 => 'Um dos filtros não é válido para exportar. Revise a busca e os estados selecionados.',
            $response->status() === 403 => 'O SERVER não permitiu a exportação para a sua conta nesta organização.',
            $response->status() === 404 => 'A organização não foi encontrada ou não está visível para a sua conta.',
            default => 'O SERVER não conseguiu gerar o arquivo agora. Nenhum arquivo foi baixado; tente de novo.',
        };
    }

    /** Texto por código curto de `errors.file` e `errors.header` do 400 do SERVER (o arquivo todo é recusado). */
    private const IMPORT_FILE_MESSAGES = [
        'empty' => 'O arquivo está vazio.',
        'no_rows' => 'O arquivo tem só o cabeçalho; não há linhas de dados.',
        'too_many_rows' => 'O arquivo passa de 5.000 linhas de dados, o limite do SERVER. Divida em arquivos menores.',
        'too_many_columns' => 'Alguma linha tem mais células do que as 16 colunas do arquivo de exportação.',
        'invalid_encoding' => 'O arquivo não está em UTF-8. Salve-o como CSV UTF-8 e envie de novo.',
        'contains_nul' => 'O arquivo contém caracteres nulos e não parece um CSV de texto.',
        'malformed_csv' => 'O CSV está mal formado (aspas sem fechar ou fora de lugar).',
        'unknown_column' => 'O cabeçalho tem uma coluna que o SERVER não conhece. Use as 16 colunas do arquivo de exportação.',
        'duplicate_column' => 'O cabeçalho repete uma coluna.',
        'missing_column' => 'Falta uma coluna no cabeçalho. O arquivo precisa das 16 colunas do arquivo de exportação.',
    ];

    /**
     * Importação por CSV: `mode=dry-run` simula (nada é gravado) e `mode=commit` aplica tudo ou nada. O arquivo chega como
     * upload (bytes intactos: a codificação é decidida pelo SERVER) e segue com `Idempotency-Key`. O relatório volta como
     * dado da próxima página (`import_result`), nunca como texto de erro.
     */
    public function import(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'file' => ['required', 'file', 'max:'.self::IMPORT_MAX_KIB],
            'mode' => ['required', 'in:dry-run,commit'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ], [
            'file.required' => 'Escolha um arquivo CSV de até 2 MiB.',
            'file.file' => 'Escolha um arquivo CSV de até 2 MiB.',
            'file.uploaded' => 'O arquivo não chegou inteiro ao servidor da WEB. Ele passa do limite de 2 MiB ou o envio falhou.',
            'file.max' => 'O arquivo passa de 2 MiB, o limite do SERVER.',
        ]);
        $commit = $input['mode'] === 'commit';
        $url = '/api/v1/organizations/'.rawurlencode($organizationId).'/assets/import?'.http_build_query(['mode' => $input['mode']]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->timeout(60)->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->withBody($input['file']->getContent(), 'text/csv; charset=utf-8')->post($url);
        } catch (\Throwable) {
            return $this->importUncertain($commit);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->importUncertain($commit);
        }
        if ($response->status() === 422 && $response->json('code') === 'import_rejected') {
            return $this->importResult($request, $organizationId, [
                'kind' => 'rejected', 'total' => (int) $response->json('total'), 'reject' => (int) $response->json('reject'),
                'rows' => self::importRows($response->json('rows')), 'rowsTruncated' => $response->json('rows_truncated') === true,
            ]);
        }
        if ($response->successful()) {
            return $this->importSuccess($request, $organizationId, $response, $commit);
        }

        return back()->withErrors($this->importError($response));
    }

    private function importUncertain(bool $commit): RedirectResponse
    {
        return $commit
            ? $this->uncertain('import')
            : back()->withErrors(['import' => 'O SERVER não respondeu à simulação. Nada foi gravado (a simulação não grava); tente de novo.']);
    }

    private function importSuccess(Request $request, string $organizationId, ServerResponse $response, bool $commit): RedirectResponse
    {
        $count = fn (string $key): ?int => is_int($response->json($key)) && $response->json($key) >= 0 ? $response->json($key) : null;
        if (! $commit) {
            $counts = [$count('total'), $count('create'), $count('update'), $count('unchanged'), $count('reject')];
            if ($response->json('mode') !== 'dry-run' || in_array(null, $counts, true) || ! is_array($response->json('rows'))) {
                return back()->withErrors(['import' => 'O SERVER devolveu um relatório que a WEB não reconheceu. Nada foi gravado; tente de novo.']);
            }
            $rows = $response->json('rows');

            return $this->importResult($request, $organizationId, [
                'kind' => 'dry-run', 'total' => $counts[0], 'create' => $counts[1], 'update' => $counts[2], 'unchanged' => $counts[3], 'reject' => $counts[4],
                'rows' => self::importRows($rows, self::IMPORT_ROWS_SHOWN), 'rowsTruncated' => count($rows) > self::IMPORT_ROWS_SHOWN,
            ]);
        }
        $counts = [$count('total'), $count('created'), $count('updated'), $count('unchanged')];
        if ($response->json('mode') !== 'commit' || in_array(null, $counts, true)) {
            // O SERVER respondeu 200 a um commit, mas sem o recibo esperado: pode ter gravado.
            return $this->uncertain('import');
        }
        [$total, $created, $updated, $unchanged] = $counts;

        return $this->importResult($request, $organizationId, ['kind' => 'commit', 'total' => $total, 'created' => $created, 'updated' => $updated, 'unchanged' => $unchanged])
            ->with('success', "Importação concluída no SERVER: $created criados, $updated atualizados, $unchanged sem mudança.");
    }

    /** @param array<string,mixed> $result */
    private function importResult(Request $request, string $organizationId, array $result): RedirectResponse
    {
        return redirect($this->returnUrl($request, $organizationId))->with('import_result', $result);
    }

    /**
     * Linhas `{line, hostname, action, errors}` com a forma do contrato (AssetImportRow). Com `$limit`, as rejeitadas vêm
     * primeiro (são o que a pessoa precisa corrigir) e depois as demais, até o limite, na ordem do arquivo.
     *
     * @return list<array{line:int,hostname:string,action:string,errors:array<string,string>}>
     */
    private static function importRows(mixed $rows, ?int $limit = null): array
    {
        $clean = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            if (! is_array($row) || ! is_int($row['line'] ?? null) || ! is_string($row['hostname'] ?? null)
                || ! in_array($row['action'] ?? null, ['create', 'update', 'unchanged', 'reject'], true)) {
                continue;
            }
            $errors = [];
            foreach (is_array($row['errors'] ?? null) ? $row['errors'] : [] as $field => $code) {
                if (is_string($field) && is_string($code) && preg_match('/^[a-z0-9_]{1,64}$/D', $field) === 1 && preg_match('/^[a-z0-9_]{1,64}$/D', $code) === 1) {
                    $errors[$field] = $code;
                }
            }
            $clean[] = ['line' => $row['line'], 'hostname' => mb_substr($row['hostname'], 0, 253), 'action' => $row['action'], 'errors' => $errors];
        }
        if ($limit === null || count($clean) <= $limit) {
            return $clean;
        }
        $rejected = array_values(array_filter($clean, fn (array $row): bool => $row['action'] === 'reject'));
        $others = array_values(array_filter($clean, fn (array $row): bool => $row['action'] !== 'reject'));
        $shown = array_merge($rejected, array_slice($others, 0, max(0, $limit - count($rejected))));
        usort($shown, fn (array $a, array $b): int => $a['line'] <=> $b['line']);

        return $shown;
    }

    /** @return array<string,string> */
    private function importError(ServerResponse $response): array
    {
        $code = $response->json('code');
        if ($response->status() === 400) {
            foreach (['file', 'header'] as $field) {
                $reason = $response->json("errors.$field");
                if (is_string($reason)) {
                    return ['file' => self::IMPORT_FILE_MESSAGES[$reason] ?? 'O SERVER recusou o arquivo.'];
                }
            }
        }

        return ['import' => match (true) {
            $response->status() === 400 => 'O SERVER recusou o arquivo. Use o arquivo de exportação como modelo.',
            $response->status() === 403 => 'Seu papel não permite importar dispositivos nesta organização. A importação exige poder criar e editar dispositivos.',
            $response->status() === 404 => 'A organização não foi encontrada ou não está visível para a sua conta.',
            $response->status() === 409 && $code === 'hostname_in_use' => 'Outra pessoa cadastrou um hostname deste arquivo depois da simulação. Nada foi gravado; simule de novo.',
            $response->status() === 409 && $code === 'try_again' => 'O SERVER teve um conflito momentâneo e não gravou nada. Envie o arquivo de novo.',
            $response->status() === 409 => 'A chave de operação foi reutilizada com outro arquivo. Escolha o arquivo de novo e repita.',
            $response->status() === 413 => 'O arquivo passa de 2 MiB, o limite do SERVER.',
            $response->status() === 415 => 'O SERVER só aceita CSV de texto (UTF-8).',
            default => 'O SERVER recusou a importação. Nada foi gravado.',
        }];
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
            'management_port' => ['nullable', 'integer', 'between:1,65535'],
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
            // Chega como texto do formulário; o SERVER recebe um inteiro (ou null = porta do modelo).
            'management_port' => isset($input['management_port']) ? (int) $input['management_port'] : null,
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
            $clearable = ['management_ip', 'management_port', 'vendor', 'platform', 'model', 'serial_number', 'os_version', 'site_id', 'rack', 'tenant', 'asset_role', 'environment', 'criticality'];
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
            // W3: relatório da importação (simulação, recibo ou rejeição) e falha da exportação, ambos de uma só exibição.
            'importResult' => $request->session()->get('import_result'),
            'exportError' => $request->session()->get('export_error'),
        ]);
    }

    /**
     * Erros do SERVER. O 400 traz o membro `errors` (campo => código): vira erro do campo do formulário. Sem ele, e nos
     * demais status, mensagem geral; 412 ganha a chave `revision` na edição para a tela recarregar o registro.
     */
    private function errorFor(ServerResponse $response, string $operation): array
    {
        if ($response->status() === 400) {
            $fields = self::serverFieldErrors($response, ['hostname', 'display_name', 'management_ip', 'management_port', 'vendor', 'platform', 'model', 'serial_number',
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
