<?php

namespace App\Support;

use App\Services\OrganizationAdminProbe;
use App\Services\ServerApi;
use Illuminate\Http\Client\Response;

/**
 * Leitura do SERVER para as telas de Alertas, Notificações, Agendas e Logs (04-T14). A WEB só adapta: o estado diz por que não há
 * dados (`forbidden`, `not_found`, `busy`, `unavailable`) em vez de uma lista vazia como verdade, e cada item é reduzido à lista de
 * campos conhecidos (qualquer outra coisa que o SERVER mande, segredo incluído, nunca chega ao navegador).
 */
final class OpsRead
{
    /**
     * @return array{state:'ready'|'forbidden'|'not_found'|'busy'|'unavailable'|'expired',json:?array<mixed>,etag:?string,retryAfter:?int}
     */
    public static function get(ServerApi $api, string $token, string $path): array
    {
        try {
            $response = $api->request($token)->get($path);
        } catch (\Throwable) {
            return self::result('unavailable');
        }

        return self::from($response);
    }

    /** @return array{state:'ready'|'forbidden'|'not_found'|'busy'|'unavailable'|'expired',json:?array<mixed>,etag:?string,retryAfter:?int} */
    public static function from(Response $response): array
    {
        $state = match (true) {
            $response->unauthorized() => 'expired',
            $response->status() === 403 => 'forbidden',
            $response->status() === 404 => 'not_found',
            $response->status() === 429 => 'busy',
            ! $response->successful() => 'unavailable',
            default => 'ready',
        };
        $json = $state === 'ready' ? $response->json() : null;
        if ($state === 'ready' && ! is_array($json)) {
            $state = 'unavailable';
        }
        $retry = $response->header('Retry-After');

        return self::result($state, $json, $response->header('ETag') ?: null, is_numeric($retry) ? (int) $retry : null);
    }

    /** @return array{state:string,json:?array<mixed>,etag:?string,retryAfter:?int} */
    private static function result(string $state, ?array $json = null, ?string $etag = null, ?int $retry = null): array
    {
        return ['state' => $state, 'json' => $json, 'etag' => $etag, 'retryAfter' => $retry];
    }

    /**
     * Item de lista só com as chaves pedidas. `spec`: chave => tipo (`s` texto, `i` inteiro, `b` booleano, `a` lista/objeto, `m` qualquer
     * escalar ou lista); prefixo `?` = pode faltar ou ser nulo (vira null). Item que não cumpre o tipo obrigatório devolve null: o
     * chamador trata a lista inteira como `unavailable`, nunca como vazia.
     *
     * @param  array<string,string>  $spec
     * @return array<string,mixed>|null
     */
    public static function pick(mixed $item, array $spec): ?array
    {
        if (! is_array($item)) {
            return null;
        }
        $row = [];
        foreach ($spec as $key => $type) {
            $optional = str_starts_with($type, '?');
            $kind = ltrim($type, '?');
            $value = $item[$key] ?? null;
            if ($value === null) {
                if (! $optional) {
                    return null;
                }
                $row[$key] = null;

                continue;
            }
            $ok = match ($kind) {
                's' => is_string($value), 'i' => is_int($value), 'b' => is_bool($value), 'a' => is_array($value), default => is_scalar($value) || is_array($value),
            };
            if (! $ok) {
                return null;
            }
            $row[$key] = $value;
        }

        return $row;
    }

    /**
     * `$reduce` reduz o item já filtrado aos campos conhecidos (listas e objetos aninhados); devolver null invalida a lista inteira.
     *
     * @param  array<string,string>  $spec
     * @param  (callable(array<string,mixed>):(array<string,mixed>|null))|null  $reduce
     * @return list<array<string,mixed>>|null
     */
    public static function rows(mixed $data, array $spec, ?callable $reduce = null): ?array
    {
        if (! is_array($data)) {
            return null;
        }
        $rows = [];
        foreach ($data as $item) {
            $row = self::pick($item, $spec);
            $row = $row === null || $reduce === null ? $row : $reduce($row);
            if ($row === null) {
                return null;
            }
            $rows[] = $row;
        }

        return $rows;
    }

    /**
     * Lista (sem chaves) só de textos curtos: ids, tipos, etiquetas. Fora disso (aninhado, número, texto longo, lista grande demais) devolve
     * null e o chamador trata o item como forma inesperada, nunca como confiável.
     *
     * @return list<string>|null
     */
    public static function strings(mixed $value, int $max, int $length = 64): ?array
    {
        if (! is_array($value) || ! array_is_list($value) || count($value) > $max) {
            return null;
        }
        foreach ($value as $item) {
            if (! is_string($item) || mb_strlen($item) > $length) {
                return null;
            }
        }

        return $value;
    }

    /** Valor de `cursor` aceito da URL: texto curto sem controle (o SERVER decide se é válido). */
    public static function cursor(mixed $value): ?string
    {
        return is_string($value) && preg_match('/^[\x21-\x7E]{1,512}$/D', $value) === 1 ? $value : null;
    }

    /** Valor de filtro da URL dentro de uma lista fechada; qualquer outra coisa vira "sem filtro". */
    public static function oneOf(mixed $value, array $allowed): ?string
    {
        return is_string($value) && in_array($value, $allowed, true) ? $value : null;
    }

    /** Dica de interface (nunca a barreira): administra a organização / opera (administrador ou operador). O SERVER decide cada ação. */
    public static function caps(ServerApi $api, string $token, string $organizationId, ?array $user): array
    {
        $global = (bool) ($user['is_global_administrator'] ?? false);
        $admin = OrganizationAdminProbe::isAdministrator($api, $token, $organizationId, $global);
        $operate = $admin;
        if (! $operate) {
            // `problem_report.create` é de administradores e operadores: 200 = opera; leitor recebe 403.
            try {
                $operate = $api->getOnce($token, '/api/v1/organizations/'.rawurlencode($organizationId).'/problem-reports?limit=1')->successful();
            } catch (\Throwable) {
                $operate = false;
            }
        }

        return ['admin' => $admin, 'operate' => $operate, 'global' => $global];
    }
}
