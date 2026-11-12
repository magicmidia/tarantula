<?php

namespace App\Support;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response;

/**
 * Abas de configuração do detalhe do dispositivo (03-T20): estado da coleta, versões, conteúdo SANITIZADO, comparação, fatos e
 * interfaces, lidos do SERVER (03-T12/T15). A WEB só adapta: quem pode ler cada coisa, os limites e a semântica de cursor/ETag
 * são do SERVER (DEC-034); aqui cada leitura vira um estado que a tela mostra (`unavailable` nunca se disfarça de vazio).
 *
 * A comparação busca o conteúdo das DUAS versões do MESMO ativo (o caminho carrega o ativo; o SERVER responde 404 para versão de
 * outro ativo) e chama `POST /diff`; o navegador só manda ids (nunca 2 MiB de texto). Conteúdo de equipamento é dado: vai ao
 * Vue como texto e nunca como HTML.
 */
final class AssetConfigPanels
{
    public const TABS = ['cadastro', 'configuracao', 'historico', 'diff', 'informacoes', 'interfaces'];

    private const VERSION_ID = '/^[0-9a-f]{32}$/D';

    private const REPRESENTATIONS = ['sanitized', 'normalized', 'raw'];

    private const PAGE = 50;

    /** Tempo da comparação no SERVER (orçamento próprio): acima do padrão curto da WEB. */
    private const DIFF_TIMEOUT = 20;

    /** Mesmos tetos do SERVER para os padrões voláteis (64 expressões de até 512 caracteres). */
    private const MAX_PATTERNS = 64;

    private const MAX_PATTERN_CHARS = 512;

    private bool $unauthorized = false;

    public function __construct(private ServerApi $api, private string $token, private string $orgBase, private string $assetId) {}

    /** Algum SERVER respondeu 401: a sessão acabou e o controlador descarta a da WEB. */
    public function unauthorized(): bool
    {
        return $this->unauthorized;
    }

    public static function tab(mixed $value): string
    {
        // As abas de operação (Coleta, Segurança; AssetOperationsPanels) são lidas por outra classe: aqui só ficam válidas.
        return is_string($value) && in_array($value, [...self::TABS, ...AssetOperationsPanels::TABS, ...CompliancePanels::TABS, ...TerminalPanels::TABS], true) ? $value : 'cadastro';
    }

    /**
     * @param  array<string,mixed>  $query  consulta da URL da tela (valores não-string são ignorados)
     * @return array<string,mixed>
     */
    public function props(string $tab, array $query, bool $admin): array
    {
        $view = $this->view($query);
        $props = [
            'tab' => $tab,
            'isAdministrator' => $admin,
            'view' => $view,
            'configuration' => null, 'versions' => null, 'content' => null, 'facts' => null, 'diff' => null,
        ];
        $asset = $this->orgBase.'/assets/'.rawurlencode($this->assetId);
        if ($tab === 'cadastro' || in_array($tab, [...AssetOperationsPanels::TABS, ...CompliancePanels::TABS, ...TerminalPanels::TABS], true)) {
            return $props;
        }
        $reads = ['configuration' => $asset.'/configuration'];
        if ($tab === 'historico') {
            $reads['versions'] = $asset.'/versions?'.http_build_query(['limit' => self::PAGE] + ($view['cursor'] !== null ? ['cursor' => $view['cursor']] : []));
        } elseif ($tab === 'diff') {
            $reads['versions'] = $asset.'/versions?limit='.self::PAGE;
        } elseif ($tab === 'informacoes' || $tab === 'interfaces') {
            $reads['facts'] = $asset.'/facts';
        } elseif ($view['version'] !== null) {
            $reads['version'] = $asset.'/versions/'.$view['version'];
        }
        $done = $this->fetch($reads);

        $props['configuration'] = $this->shape($done['configuration'], 'configuration');
        if (isset($done['versions'])) {
            $props['versions'] = $this->shape($done['versions'], 'versions') + ['etag' => $done['versions']['etag']];
        }
        if (isset($done['facts'])) {
            $props['facts'] = $this->shape($done['facts'], 'facts');
        }
        if ($tab === 'configuracao') {
            $props['content'] = $this->content($view, $done['configuration'], $done['version'] ?? null);
        }
        if ($tab === 'diff' && $view['left'] !== null && $view['right'] !== null) {
            $props['diff'] = $this->diff($view);
        }

        return $props;
    }

    /**
     * Parâmetros da URL, normalizados: o que não casa vira o padrão (a tela nunca repassa lixo ao SERVER).
     *
     * @return array{version:?string,representation:string,cursor:?string,left:?string,right:?string,context:int,volatile:bool,patterns:string}
     */
    private function view(array $query): array
    {
        $id = fn (string $key): ?string => is_string($query[$key] ?? null) && preg_match(self::VERSION_ID, $query[$key]) === 1 ? $query[$key] : null;
        $context = is_string($query['context'] ?? null) && ctype_digit($query['context']) ? min(100, (int) $query['context']) : 3;
        $patterns = is_string($query['p'] ?? null) ? $query['p'] : '';
        $representation = $query['representation'] ?? 'sanitized';

        return [
            'version' => $id('version'),
            'representation' => is_string($representation) && in_array($representation, self::REPRESENTATIONS, true) ? $representation : 'sanitized',
            'cursor' => ServerPage::cursor($query['cursor'] ?? null),
            'left' => $id('left'),
            'right' => $id('right'),
            'context' => $context,
            'volatile' => ($query['volatile'] ?? null) === '1',
            'patterns' => mb_substr($patterns, 0, self::MAX_PATTERNS * (self::MAX_PATTERN_CHARS + 1)),
        ];
    }

    /**
     * Leituras em paralelo, cada uma como `{state, json, code, etag, retry}`.
     *
     * @param  array<string,string>  $paths
     * @return array<string,array{state:string,json:mixed,code:?string,etag:?string,retry:?int}>
     */
    private function fetch(array $paths): array
    {
        $out = [];
        foreach ($this->api->getMany($this->token, $paths) as $id => $response) {
            $out[(string) $id] = $this->result($response);
        }

        return $out;
    }

    /** @return array{state:string,json:mixed,code:?string,etag:?string,retry:?int} */
    private function result(mixed $response): array
    {
        if (! $response instanceof Response) {
            return ['state' => 'unavailable', 'json' => null, 'code' => null, 'etag' => null, 'retry' => null];
        }
        $this->unauthorized = $this->unauthorized || $response->unauthorized();
        $code = $response->json('code');
        $code = is_string($code) && preg_match('/^[a-z0-9_]{1,64}$/D', $code) === 1 ? $code : null;
        $retry = (int) $response->header('Retry-After');
        $etag = $response->header('ETag');
        $state = match (true) {
            $response->successful() => 'ready',
            $response->status() === 403 => 'forbidden',
            $response->status() === 404 => 'not_found',
            $response->status() === 400 => 'invalid',
            $response->status() === 413 => 'too_large',
            $response->status() === 429 => 'busy',
            $response->status() === 422 && $code === 'diff_budget_exceeded' => 'budget',
            $response->status() === 422 && $code === 'content_not_text' => 'not_text',
            $response->status() === 503 && $code === 'artifact_corrupt' => 'corrupt',
            $response->status() === 503 && $code === 'artifact_storage_unavailable' => 'storage_unavailable',
            default => 'unavailable',
        };

        return ['state' => $state, 'json' => $response->successful() ? $response->json() : null, 'code' => $code,
            'etag' => $etag !== '' ? $etag : null, 'retry' => $retry > 0 ? min($retry, 3600) : null];
    }

    /**
     * Forma esperada de cada leitura; qualquer divergência vira `unavailable` (nunca meia lista tratada como verdade).
     *
     * @param  array{state:string,json:mixed,code:?string,etag:?string,retry:?int}  $read
     * @return array<string,mixed>
     */
    private function shape(array $read, string $kind): array
    {
        $state = $read['state'];
        $json = $read['json'];
        if ($state !== 'ready') {
            return ['state' => $state, 'data' => $kind === 'configuration' ? null : [], 'nextCursor' => null];
        }
        if ($kind === 'configuration') {
            return is_array($json) && array_key_exists('versions_count', $json)
                ? ['state' => 'ready', 'data' => $json, 'nextCursor' => null]
                : ['state' => 'unavailable', 'data' => null, 'nextCursor' => null];
        }
        $data = is_array($json) ? ($json['data'] ?? null) : null;
        if (! is_array($data)) {
            return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null];
        }
        $next = is_array($json) ? ($json['next_cursor'] ?? null) : null;

        return ['state' => 'ready', 'data' => array_values($data), 'nextCursor' => is_string($next) && $next !== '' ? $next : null];
    }

    /**
     * Texto de UMA versão: a pedida, ou a atual do ativo. Sem versão atual (nada coletado) não há leitura a fazer.
     *
     * @param  array<string,mixed>  $view
     * @param  array{state:string,json:mixed,code:?string,etag:?string,retry:?int}  $configuration
     * @param  ?array{state:string,json:mixed,code:?string,etag:?string,retry:?int}  $version  metadados da versão pedida
     * @return array<string,mixed>
     */
    private function content(array $view, array $configuration, ?array $version): array
    {
        $empty = ['state' => 'ready', 'versionId' => null, 'representation' => $view['representation'], 'sha256' => null, 'sizeBytes' => 0, 'text' => null, 'version' => null];
        $versionId = $view['version'];
        if ($versionId === null) {
            if ($configuration['state'] !== 'ready') {
                return ['state' => $configuration['state']] + $empty;
            }
            $current = is_array($configuration['json']) ? ($configuration['json']['current_version'] ?? null) : null;
            $versionId = is_array($current) && is_string($current['id'] ?? null) && preg_match(self::VERSION_ID, $current['id']) === 1 ? $current['id'] : null;
            if ($versionId === null) {
                return ['state' => 'no_version'] + $empty;
            }
        } elseif ($version !== null && $version['state'] !== 'ready') {
            return ['state' => $version['state']] + $empty;
        }
        $path = $this->orgBase.'/assets/'.rawurlencode($this->assetId).'/versions/'.$versionId;
        $reads = ['c' => $path.'/content?representation='.$view['representation']] + ($version === null ? ['m' => $path] : []);
        $done = $this->fetch($reads);
        $meta = $version ?? $done['m'];
        $body = $done['c'];
        $json = $body['json'];
        $ready = $body['state'] === 'ready' && is_array($json) && is_string($json['text'] ?? null);

        return [
            'state' => $body['state'] === 'ready' && ! $ready ? 'unavailable' : $body['state'],
            'versionId' => $versionId,
            'representation' => $view['representation'],
            'sha256' => $ready && is_string($json['sha256'] ?? null) ? $json['sha256'] : null,
            'sizeBytes' => $ready && is_int($json['size_bytes'] ?? null) ? $json['size_bytes'] : 0,
            'text' => $ready ? $json['text'] : null,
            'version' => $meta['state'] === 'ready' && is_array($meta['json']) ? $meta['json'] : null,
        ];
    }

    /**
     * Compara duas versões (sanitizadas) do ativo. O resultado é sempre completo ou um estado de degradação com a causa; nunca um
     * diff parcial. Linhas voláteis: as do modelo publicado que gerou cada versão (se pedido) mais as que o operador digitou.
     *
     * @param  array<string,mixed>  $view
     * @return array<string,mixed>
     */
    private function diff(array $view): array
    {
        $asset = $this->orgBase.'/assets/'.rawurlencode($this->assetId).'/versions/';
        $base = ['state' => 'ready', 'side' => null, 'left' => null, 'right' => null, 'result' => null, 'patterns' => [], 'retryAfter' => null];
        $custom = $this->patterns($view['patterns']);
        if ($custom === null) {
            return ['state' => 'invalid_patterns'] + $base;
        }
        $read = $this->fetch([
            'lm' => $asset.$view['left'], 'rm' => $asset.$view['right'],
            'lc' => $asset.$view['left'].'/content?representation=sanitized', 'rc' => $asset.$view['right'].'/content?representation=sanitized',
        ]);
        foreach (['left' => ['lm', 'lc'], 'right' => ['rm', 'rc']] as $side => [$meta, $content]) {
            foreach ([$meta, $content] as $key) {
                if ($read[$key]['state'] !== 'ready') {
                    return ['state' => $read[$key]['state'], 'side' => $side] + $base;
                }
            }
        }
        $base['left'] = $read['lm']['json'];
        $base['right'] = $read['rm']['json'];
        $texts = [$read['lc']['json']['text'] ?? null, $read['rc']['json']['text'] ?? null];
        if (! is_string($texts[0]) || ! is_string($texts[1]) || ! is_array($base['left']) || ! is_array($base['right'])) {
            return ['state' => 'unavailable'] + $base;
        }
        $patterns = $custom;
        if ($view['volatile']) {
            $patterns = array_slice(array_values(array_unique([...$this->modelPatterns($base['left'], $base['right']), ...$custom])), 0, self::MAX_PATTERNS);
        }
        $base['patterns'] = $patterns;
        try {
            $response = $this->api->request($this->token)->timeout(self::DIFF_TIMEOUT)->post($this->orgBase.'/diff', [
                'representation' => 'sanitized', 'left' => $texts[0], 'right' => $texts[1], 'context' => $view['context'],
                'volatile_patterns' => $patterns, 'include_patch' => true,
                'left_label' => self::label($base['left']), 'right_label' => self::label($base['right']),
            ]);
        } catch (\Throwable) {
            return ['state' => 'unavailable'] + $base;
        }
        $result = $this->result($response);
        if ($result['state'] === 'invalid') {
            // 400 do SERVER: expressão que o motor recusa (dialeto de tempo linear) ou contexto fora da faixa.
            return ['state' => 'invalid_patterns'] + $base;
        }
        if ($result['state'] !== 'ready' || ! is_array($result['json']) || ! is_array($result['json']['hunks'] ?? null)) {
            return ['state' => $result['state'] === 'ready' ? 'unavailable' : $result['state'], 'retryAfter' => $result['retry']] + $base;
        }

        return ['result' => $result['json']] + $base;
    }

    /** Padrões digitados, um por linha: vazios saem; acima dos tetos do SERVER a comparação nem começa (`null`). */
    private function patterns(string $text): ?array
    {
        $lines = array_values(array_filter(array_map('trim', preg_split('/\R/u', $text) ?: []), fn (string $line): bool => $line !== ''));
        if (count($lines) > self::MAX_PATTERNS) {
            return null;
        }
        foreach ($lines as $line) {
            if (mb_strlen($line) > self::MAX_PATTERN_CHARS) {
                return null;
            }
        }

        return $lines;
    }

    /**
     * `normalization.volatile_lines` dos modelos publicados que geraram as duas versões (um modelo lido uma vez).
     *
     * @param  array<string,mixed>  $left
     * @param  array<string,mixed>  $right
     * @return list<string>
     */
    private function modelPatterns(array $left, array $right): array
    {
        $hashes = [];
        foreach ([$left, $right] as $version) {
            $hash = $version['device_model_sha256'] ?? null;
            if (is_string($hash) && preg_match('/^[0-9a-f]{64}$/D', $hash) === 1) {
                $hashes['m'.$hash] = '/api/v1/models/'.$hash;
            }
        }
        $patterns = [];
        foreach ($this->fetch($hashes) as $read) {
            $lines = $read['state'] === 'ready' && is_array($read['json']) ? ($read['json']['model']['normalization']['volatile_lines'] ?? null) : null;
            foreach (is_array($lines) ? $lines : [] as $line) {
                if (is_string($line) && $line !== '') {
                    $patterns[] = $line;
                }
            }
        }

        return $patterns;
    }

    /** Rótulo do cabeçalho do patch: `v<sequência> <hash curto>` (até 120 caracteres no SERVER). */
    private static function label(array $version): string
    {
        $sequence = is_int($version['sequence_number'] ?? null) ? $version['sequence_number'] : 0;
        $hash = is_string($version['sanitized_sha256'] ?? null) ? substr($version['sanitized_sha256'], 0, 7) : '';

        return trim("v$sequence $hash");
    }
}
