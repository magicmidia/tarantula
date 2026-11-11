<?php

namespace App\Support;

use App\Services\OrganizationAdminProbe;
use App\Services\ServerApi;
use Illuminate\Http\Client\Response;

/**
 * Leituras das telas de Conformidade (04-T13): a WEB só lê e adapta. Cada leitura vira um estado que a tela mostra
 * (`unavailable` nunca se disfarça de vazio; `insufficient_data` nunca vira "conforme": os números vêm do SERVER). As dicas de capacidade
 * (`access`) só escondem botões que o SERVER recusaria: quem decide cada operação é ele (DEC-034).
 */
final class CompliancePanels
{
    public const TABS = ['conformidade'];

    public const PAGE = 25;

    private const ID = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D';

    private bool $unauthorized = false;

    public function __construct(private ServerApi $api, private string $token, private string $organizationId) {}

    public function unauthorized(): bool
    {
        return $this->unauthorized;
    }

    public function base(): string
    {
        return '/api/v1/organizations/'.rawurlencode($this->organizationId);
    }

    /**
     * Dica de interface: `manage` = administra a organização (política, exceção, simulação, resolver `uncertain`, ajustes de escrita);
     * `apply` = tem alguma permissão `change.apply` ativa nesta organização (toda mudança exige grant, para qualquer papel).
     * O alcance do grant sobre o ativo é julgado pelo SERVER na prévia e na confirmação.
     *
     * @return array{manage:bool,apply:bool}
     */
    public function access(bool $globalAdministrator): array
    {
        $manage = OrganizationAdminProbe::isAdministrator($this->api, $this->token, $this->organizationId, $globalAdministrator);
        $apply = false;
        $grants = $this->read('/api/v1/auth/me/grants?limit=100');
        if ($grants['state'] === 'ready' && is_array($grants['json']['data'] ?? null)) {
            foreach ($grants['json']['data'] as $grant) {
                if (is_array($grant) && ($grant['capability'] ?? null) === 'change.apply' && ($grant['organization_id'] ?? null) === $this->organizationId && ($grant['state'] ?? null) === 'active') {
                    $apply = true;

                    break;
                }
            }
        }

        return ['manage' => $manage, 'apply' => $apply];
    }

    /**
     * Uma leitura ao SERVER como estado. `state`: ready, forbidden, not_found, busy (429), invalid (400/422), unavailable (conexão, 5xx, forma),
     * unauthorized (401: a sessão acabou). Quem chama decide o que fazer com cada um.
     *
     * @return array{state:string,json:mixed,etag:?string,retryAfter:?int,code:?string}
     */
    public function read(string $path): array
    {
        try {
            $response = $this->api->request($this->token)->get($path);
        } catch (\Throwable) {
            return ['state' => 'unavailable', 'json' => null, 'etag' => null, 'retryAfter' => null, 'code' => null];
        }

        return $this->state($response);
    }

    /** @return array{state:string,json:mixed,etag:?string,retryAfter:?int,code:?string} */
    private function state(Response $response): array
    {
        $code = $response->json('code');
        $state = match (true) {
            $response->unauthorized() => 'unauthorized',
            $response->successful() => 'ready',
            $response->status() === 403 => 'forbidden',
            $response->status() === 404 => 'not_found',
            $response->status() === 429 => 'busy',
            in_array($response->status(), [400, 422], true) => 'invalid',
            default => 'unavailable',
        };
        if ($state === 'unauthorized') {
            $this->unauthorized = true;
        }
        $retry = (int) $response->header('Retry-After');

        return ['state' => $state, 'json' => $response->successful() ? $response->json() : null, 'etag' => $response->successful() ? trim((string) $response->header('ETag'), '"') : null,
            'retryAfter' => $retry > 0 ? min($retry, 86400) : null, 'code' => is_string($code) && preg_match('/^[a-z0-9_]{1,64}$/D', $code) === 1 ? $code : null];
    }

    /**
     * Uma página `{data, next_cursor}` já na forma da tela. Forma inesperada = `unavailable`.
     *
     * @param  array<string,string>  $spec
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string,retryAfter:?int}
     */
    public function page(string $path, array $spec, ?callable $each = null): array
    {
        return $this->pageOf($this->read($path), $spec, $each);
    }

    /**
     * @param  array{state:string,json:mixed,etag:?string,retryAfter:?int,code:?string}  $read
     * @param  array<string,string>  $spec
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string,retryAfter:?int}
     */
    public function pageOf(array $read, array $spec, ?callable $each = null): array
    {
        $empty = ['state' => $read['state'], 'data' => [], 'nextCursor' => null, 'retryAfter' => $read['retryAfter']];
        if ($read['state'] !== 'ready') {
            return $empty;
        }
        $rows = is_array($read['json']) ? ComplianceShapes::list($read['json']['data'] ?? null, $spec, $each) : null;
        if ($rows === null) {
            return ['state' => 'unavailable'] + $empty;
        }
        $next = $read['json']['next_cursor'] ?? null;

        return ['state' => 'ready', 'data' => $rows, 'nextCursor' => is_string($next) && $next !== '' ? $next : null, 'retryAfter' => null];
    }

    /** Valor da URL aceito como filtro: um dos valores permitidos ou nada. */
    public static function oneOf(mixed $value, array $allowed): ?string
    {
        return is_string($value) && in_array($value, $allowed, true) ? $value : null;
    }

    public static function id(mixed $value): ?string
    {
        return is_string($value) && preg_match(self::ID, $value) === 1 ? $value : null;
    }

    /** @return array<string,mixed> */
    public static function query(array $params): array
    {
        return array_filter($params, fn ($v): bool => $v !== null && $v !== '');
    }

    /**
     * Aba Conformidade do dispositivo: resultados por política/regra do SERVER (nunca "conforme" por falta de dado) e, para cada violação com correção
     * declarada na revisão VIGENTE da política, a referência da ação (`fix`), que é dado da política, não regra daqui.
     *
     * @return array<string,mixed>
     */
    public function assetTab(string $assetId, mixed $cursor, mixed $policy, array $access): array
    {
        $query = self::query(['limit' => self::PAGE, 'cursor' => ServerPage::cursor($cursor), 'policy' => self::id($policy)]);
        $page = $this->page($this->base().'/assets/'.rawurlencode($assetId).'/compliance?'.http_build_query($query),
            ComplianceShapes::ASSET_RESULT + ['outcome' => 's', 'severity' => 's', 'reason' => '?s', 'evidence' => 'a'],
            fn (array $row, mixed $raw): ?array => ComplianceShapes::result($raw, ComplianceShapes::ASSET_RESULT));
        $fixes = [];
        if ($page['state'] === 'ready' && $access['apply']) {
            $ids = array_values(array_unique(array_column(array_filter($page['data'], fn (array $r): bool => $r['outcome'] === 'violation' && $r['policy_status'] === 'active'), 'policy_id')));
            $docs = $this->api->getMany($this->token, array_combine($ids, array_map(fn (string $id): string => $this->base().'/policies/'.rawurlencode($id), $ids)));
            foreach ($ids as $id) {
                $fixes[$id] = $this->remediations($docs[$id] ?? null);
            }
        }
        foreach ($page['data'] as &$row) {
            $remediation = $fixes[$row['policy_id']]['rules'][$row['rule_id']] ?? null;
            $row['fix'] = $row['outcome'] === 'violation' && ($fixes[$row['policy_id']]['revision'] ?? null) === $row['policy_revision'] ? $remediation : null;
        }
        unset($row);

        return $page + ['policy' => self::id($policy), 'access' => $access];
    }

    /** Ações de correção da revisão vigente: regra => {action, params}. @return array{revision:?int,rules:array<string,array{action:string,params:array<string,string>}>} */
    private function remediations(mixed $response): array
    {
        $none = ['revision' => null, 'rules' => []];
        if (! $response instanceof Response || ! $response->successful()) {
            return $none;
        }
        $policy = ComplianceShapes::policy($response->json());
        $current = $policy['current'] ?? null;
        $rules = is_array($current['document']['rules'] ?? null) ? $current['document']['rules'] : [];
        $out = [];
        foreach ($rules as $rule) {
            $r = is_array($rule) ? ($rule['remediation'] ?? null) : null;
            if (is_array($r) && is_string($rule['id'] ?? null) && is_string($r['action'] ?? null) && preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $r['action']) === 1) {
                $params = [];
                foreach (is_array($r['params'] ?? null) ? $r['params'] : [] as $key => $value) {
                    if (is_string($key) && is_string($value)) {
                        $params[$key] = $value;
                    }
                }
                $out[$rule['id']] = ['action' => $r['action'], 'params' => $params];
            }
        }

        return ['revision' => $current['revision'] ?? null, 'rules' => $out];
    }
}
