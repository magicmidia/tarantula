<?php

namespace App\Support;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response;

/**
 * Perfis de credencial de uma organização (`GET /credentials`, só administradores) lidos por páginas até um teto declarado
 * (PAGE_SIZE x maxPages). Só metadados: a API nunca devolve segredo. O estado diz por que não há dados em vez de apresentar
 * uma lista vazia como verdade; `truncated` avisa que o teto foi atingido e ainda havia mais.
 */
final class CredentialList
{
    public const PAGE_SIZE = 100;

    /**
     * @return array{status:'ready'|'forbidden'|'unavailable'|'expired'|'not_found',data:list<array<string,mixed>>,truncated:bool}
     */
    public static function load(ServerApi $api, string $token, string $organizationId, string $q = '', int $maxPages = 5): array
    {
        $base = '/api/v1/organizations/'.rawurlencode($organizationId).'/credentials';
        $items = [];
        $cursor = null;
        for ($page = 0; $page < $maxPages; $page++) {
            $query = ['limit' => self::PAGE_SIZE] + ($q !== '' ? ['q' => $q] : []) + ($cursor !== null ? ['cursor' => $cursor] : []);
            try {
                $response = $api->request($token)->get($base.'?'.http_build_query($query));
            } catch (\Throwable) {
                return self::result('unavailable');
            }
            $status = self::status($response);
            if ($status !== 'ready') {
                return self::result($status);
            }
            $data = $response->json('data');
            if (! is_array($data)) {
                return self::result('unavailable');
            }
            array_push($items, ...array_values(array_filter($data, 'is_array')));
            $next = $response->json('next_cursor');
            $cursor = is_string($next) && $next !== '' ? $next : null;
            if ($cursor === null) {
                return ['status' => 'ready', 'data' => $items, 'truncated' => false];
            }
        }

        return ['status' => 'ready', 'data' => $items, 'truncated' => true];
    }

    /**
     * Perfis que um DISPOSITIVO pode usar: o de finalidade `git_export` é só a chave de um destino Git e o SERVER recusa o vínculo
     * (`purpose_not_allowed`); a tela nem o oferece. Sem `purpose` (SERVER antigo) vale como `asset`.
     *
     * @param  list<array<string,mixed>>  $profiles
     * @return list<array<string,mixed>>
     */
    public static function forAssets(array $profiles): array
    {
        return array_values(array_filter($profiles, fn (array $profile): bool => ($profile['purpose'] ?? 'asset') !== 'git_export'));
    }

    private static function status(Response $response): string
    {
        return match (true) {
            $response->unauthorized() => 'expired',
            $response->status() === 403 => 'forbidden',
            $response->status() === 404 => 'not_found',
            ! $response->successful() => 'unavailable',
            default => 'ready',
        };
    }

    /** @return array{status:string,data:list<array<string,mixed>>,truncated:bool} */
    private static function result(string $status): array
    {
        return ['status' => $status, 'data' => [], 'truncated' => false];
    }
}
