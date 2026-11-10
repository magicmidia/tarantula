<?php

namespace App\Support;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response;

/**
 * Abas de operação do detalhe do dispositivo (03-T20/T21): Coleta (coleta manual e coletas recentes, 03-T13) e Segurança
 * (credenciais vinculadas, chaves de host SSH, âncora TLS do REST e Telnet; 03-T5/T9/T13). A WEB só lê e adapta: quem pode ver
 * cada coisa é decisão do SERVER (DEC-034); cada leitura vira um estado que a tela mostra (`unavailable` nunca se disfarça de
 * vazio) e a leitura que só administradores podem fazer nem é pedida a quem não administra (o SERVER recusaria e auditaria).
 *
 * O SERVER ainda não filtra coletas por ativo: a janela "recentes" lê uma página de solicitações da organização, abre cada uma
 * (em paralelo) e guarda as que têm tarefa deste dispositivo. Falha em qualquer abertura invalida a página inteira (nunca uma
 * janela parcial dada como completa).
 */
final class AssetOperationsPanels
{
    public const TABS = ['coleta', 'seguranca'];

    /** Solicitações da organização examinadas por página da janela de coletas recentes. */
    private const WINDOW = 20;

    /** Modelos e perfis oferecidos nos seletores (uma página do SERVER; se sobrar, a tela avisa). */
    private const PICKER = 100;

    private const ID = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D';

    private const HASH = '/^[0-9a-f]{64}$/D';

    private const JOB_STATES = ['accepted', 'dispatched', 'running', 'completed', 'failed', 'uncertain', 'cancelled'];

    private bool $unauthorized = false;

    public function __construct(private ServerApi $api, private string $token, private string $orgBase, private string $assetId) {}

    /** Algum SERVER respondeu 401: a sessão acabou e o controlador descarta a da WEB. */
    public function unauthorized(): bool
    {
        return $this->unauthorized;
    }

    /**
     * @param  array<string,mixed>  $query
     * @return array{collect: ?array<string,mixed>, security: ?array<string,mixed>}
     */
    public function props(string $tab, array $query, bool $admin): array
    {
        return [
            'collect' => $tab === 'coleta' ? $this->collect($query) : null,
            'security' => $tab === 'seguranca' ? $this->security($admin) : null,
        ];
    }

    // ---------------------------------------------------------------- Coleta

    /** @param array<string,mixed> $query */
    private function collect(array $query): array
    {
        $asset = $this->orgBase.'/assets/'.rawurlencode($this->assetId);
        $done = $this->fetch([
            'models' => '/api/v1/models?limit='.self::PICKER,
            'last' => $asset.'/versions?limit=1',
        ]);
        $models = $this->rows($done['models'], ['model_sha256', 'model_id', 'version', 'vendor', 'platform'], fn (array $m): bool => preg_match(self::HASH, (string) $m['model_sha256']) === 1);
        $models['data'] = array_map(fn (array $m): array => [
            'model_sha256' => $m['model_sha256'], 'model_id' => $m['model_id'], 'version' => $m['version'], 'vendor' => $m['vendor'], 'platform' => $m['platform'],
            'title' => is_string($m['title'] ?? null) ? $m['title'] : null,
        ], $models['data']);
        $models['truncated'] = $models['nextCursor'] !== null;
        $latest = $done['last']['json']['data'][0]['device_model_sha256'] ?? null;

        return [
            'models' => $models,
            'preferredModel' => is_string($latest) && preg_match(self::HASH, $latest) === 1 ? $latest : null,
            'recent' => $this->recent(ServerPage::cursor($query['cursor'] ?? null)),
        ];
    }

    /**
     * Uma página da janela de coletas recentes do dispositivo. `data` traz, por solicitação, só a tarefa DESTE dispositivo.
     *
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string,scanned:int}
     */
    public function recent(?string $cursor): array
    {
        $page = $this->fetch(['l' => $this->orgBase.'/collections?'.http_build_query(['limit' => self::WINDOW] + ($cursor === null ? [] : ['cursor' => $cursor]))])['l'];
        $rows = is_array($page['json']) ? ($page['json']['data'] ?? null) : null;
        if ($page['state'] !== 'ready' || ! is_array($rows)) {
            return ['state' => $page['state'] === 'ready' ? 'unavailable' : $page['state'], 'data' => [], 'nextCursor' => null, 'scanned' => 0];
        }
        $ids = [];
        foreach ($rows as $row) {
            if (is_array($row) && is_string($row['id'] ?? null) && preg_match(self::ID, $row['id']) === 1) {
                $ids[] = $row['id'];
            }
        }
        $found = $this->collections($ids);
        if ($found === null) {
            return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null, 'scanned' => 0];
        }
        $next = $page['json']['next_cursor'] ?? null;

        return ['state' => 'ready', 'data' => $found, 'nextCursor' => is_string($next) && $next !== '' ? $next : null, 'scanned' => count($ids)];
    }

    /**
     * Abre as solicitações (renovação do que está em andamento). Devolve as que têm tarefa deste dispositivo, na ordem recebida;
     * uma solicitação que sumiu (404) sai da lista; qualquer outra falha invalida tudo (`null`).
     *
     * @param  list<string>  $ids
     * @return ?list<array<string,mixed>>
     */
    public function collections(array $ids): ?array
    {
        $paths = [];
        foreach ($ids as $id) {
            $paths[$id] = $this->orgBase.'/collections/'.rawurlencode($id);
        }
        $reads = $this->fetch($paths);
        $out = [];
        foreach ($ids as $id) {
            $read = $reads[$id] ?? null;
            if ($read === null || ($read['state'] !== 'ready' && $read['state'] !== 'not_found')) {
                return null;
            }
            $item = $read['state'] === 'ready' ? $this->collection($read['json']) : null;
            if ($item !== null) {
                $out[] = $item;
            }
        }

        return $out;
    }

    /** A solicitação reduzida à tarefa deste dispositivo; `null` quando não é dele ou a forma não é a do contrato. */
    private function collection(mixed $json): ?array
    {
        if (! is_array($json) || ! is_string($json['id'] ?? null) || ! is_array($json['jobs'] ?? null) || ! is_array($json['counts'] ?? null)) {
            return null;
        }
        foreach ($json['jobs'] as $job) {
            if (is_array($job) && ($job['asset_id'] ?? null) === $this->assetId && in_array($job['state'] ?? null, self::JOB_STATES, true)) {
                $result = is_array($job['result'] ?? null) ? $job['result'] : null;

                return [
                    'id' => $json['id'], 'mode' => $json['mode'] ?? 'asset', 'requested_by' => $json['requested_by'] ?? '',
                    'asset_count' => $json['asset_count'] ?? 1, 'created_at_unix_seconds' => $json['created_at_unix_seconds'] ?? null,
                    'model_sha256' => $json['model_sha256'] ?? null, 'flow' => $json['flow'] ?? null, 'counts' => $json['counts'],
                    'job' => [
                        'id' => $job['id'] ?? '', 'state' => $job['state'], 'attempt' => $job['attempt'] ?? 1, 'progress' => $job['progress'] ?? 0,
                        'cancel_requested' => ($job['cancel_requested'] ?? false) === true, 'failure_code' => $job['failure_code'] ?? null,
                        'closed_reason' => $job['closed_reason'] ?? null, 'waiting_reason' => $job['waiting_reason'] ?? null,
                        'accepted_at_unix_seconds' => $job['accepted_at_unix_seconds'] ?? null, 'started_at_unix_seconds' => $job['started_at_unix_seconds'] ?? null,
                        'finished_at_unix_seconds' => $job['finished_at_unix_seconds'] ?? null, 'authorized_until_unix_seconds' => $job['authorized_until_unix_seconds'] ?? null,
                        'result' => $result === null ? null : [
                            'outcome' => $result['outcome'] ?? null, 'version_id' => is_string($result['version_id'] ?? null) ? $result['version_id'] : null,
                            'error_code' => $result['error_code'] ?? null, 'observed_skewed' => ($result['observed_skewed'] ?? false) === true,
                        ],
                    ],
                ];
            }
        }

        return null;
    }

    // ---------------------------------------------------------------- Segurança

    private function security(bool $admin): array
    {
        $asset = $this->orgBase.'/assets/'.rawurlencode($this->assetId);
        $reads = ['org' => $this->orgBase.'/transport-policy', 'asset' => $asset.'/transport-policy'];
        if ($admin) {
            $reads += [
                'keys' => $asset.'/host-keys', 'trust' => $asset.'/rest-trust', 'links' => $asset.'/credentials',
                'profiles' => $this->orgBase.'/credentials?limit='.self::PICKER,
            ];
        }
        $done = $this->fetch($reads);
        $props = [
            'isAdministrator' => $admin,
            'orgTransport' => $this->single($done['org'], ['organization_id', 'telnet_enabled', 'revision']),
            'assetTransport' => $this->single($done['asset'], ['asset_id', 'telnet_enabled', 'organization_telnet_enabled', 'telnet_allowed', 'revision']),
            'hostKeys' => null, 'restTrust' => null, 'credentials' => null,
        ];
        if (! $admin) {
            return $props;
        }
        $props['hostKeys'] = $this->rows($done['keys'], ['id', 'algorithm', 'fingerprint', 'state', 'revision']);
        // 404 = o dispositivo não tem âncora (estado normal), distinto de qualquer falha.
        $props['restTrust'] = $done['trust']['state'] === 'not_found'
            ? ['state' => 'ready', 'data' => null, 'nextCursor' => null]
            : $this->single($done['trust'], ['asset_id', 'certificate_sha256', 'state', 'bound_ip', 'revision']);
        $profiles = $this->rows($done['profiles'], ['id', 'name', 'type', 'state']);
        // Só o que o seletor mostra: nome, tipo e validade (perfil de exportação Git não entra: não se liga a ativo) (nunca descrição, usuário ou segredo).
        $profiles['data'] = array_map(fn (array $p): array => [
            'id' => $p['id'], 'name' => $p['name'], 'type' => $p['type'], 'state' => $p['state'], 'expires_at_unix_seconds' => $p['expires_at_unix_seconds'] ?? null,
        ], CredentialList::forAssets($profiles['data']));
        $props['credentials'] = [
            'links' => $this->rows($done['links'], ['credential_id', 'priority', 'revision', 'name', 'type', 'state']),
            'profiles' => ['truncated' => $profiles['nextCursor'] !== null] + $profiles,
        ];

        return $props;
    }

    // ---------------------------------------------------------------- Leituras

    /**
     * @param  array<string,string>  $paths
     * @return array<string,array{state:string,json:mixed}>
     */
    private function fetch(array $paths): array
    {
        $out = [];
        foreach ($this->api->getMany($this->token, $paths) as $id => $response) {
            $out[(string) $id] = $this->result($response);
        }

        return $out;
    }

    /** @return array{state:string,json:mixed} */
    private function result(mixed $response): array
    {
        if (! $response instanceof Response) {
            return ['state' => 'unavailable', 'json' => null];
        }
        $this->unauthorized = $this->unauthorized || $response->unauthorized();
        $state = match (true) {
            $response->successful() => 'ready',
            $response->status() === 403 => 'forbidden',
            $response->status() === 404 => 'not_found',
            $response->status() === 400 => 'invalid',
            default => 'unavailable',
        };

        return ['state' => $state, 'json' => $response->successful() ? $response->json() : null];
    }

    /**
     * Lista `{data, next_cursor}` com a forma esperada por item (chaves obrigatórias e filtro opcional); item fora da forma
     * invalida a leitura (nunca meia lista tratada como verdade).
     *
     * @param  array{state:string,json:mixed}  $read
     * @param  list<string>  $keys
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string}
     */
    private function rows(array $read, array $keys, ?callable $valid = null): array
    {
        if ($read['state'] !== 'ready') {
            return ['state' => $read['state'], 'data' => [], 'nextCursor' => null];
        }
        $data = is_array($read['json']) ? ($read['json']['data'] ?? null) : null;
        if (! is_array($data)) {
            return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null];
        }
        foreach ($data as $item) {
            if (! is_array($item) || array_diff_key(array_flip($keys), $item) !== [] || ($valid !== null && ! $valid($item))) {
                return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null];
            }
        }
        $next = $read['json']['next_cursor'] ?? null;

        return ['state' => 'ready', 'data' => array_values($data), 'nextCursor' => is_string($next) && $next !== '' ? $next : null];
    }

    /**
     * @param  array{state:string,json:mixed}  $read
     * @param  list<string>  $keys
     * @return array{state:string,data:?array<string,mixed>,nextCursor:null}
     */
    private function single(array $read, array $keys): array
    {
        if ($read['state'] !== 'ready') {
            return ['state' => $read['state'], 'data' => null, 'nextCursor' => null];
        }
        $json = $read['json'];
        if (! is_array($json) || array_diff_key(array_flip($keys), $json) !== []) {
            return ['state' => 'unavailable', 'data' => null, 'nextCursor' => null];
        }

        return ['state' => 'ready', 'data' => $json, 'nextCursor' => null];
    }
}
