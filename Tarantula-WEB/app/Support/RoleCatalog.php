<?php

namespace App\Support;

use Illuminate\Http\Client\Response;

/**
 * `GET /roles` (DEC-122): o catálogo fixo de papéis e permissões é a fonte única para WEB e CLI. A WEB não mantém
 * lista própria; este leitor só confere a forma antes de a tela usá-la.
 */
final class RoleCatalog
{
    /**
     * @param  mixed  $response  Response, ou a exceção de conexão devolvida por getMany()
     * @return array{state:'ready'|'unavailable',data:list<array<string,mixed>>}
     */
    public static function from(mixed $response): array
    {
        $data = $response instanceof Response && $response->successful() ? $response->json('data') : null;
        $roles = [];
        foreach (is_array($data) ? $data : [] as $role) {
            if (is_array($role) && is_string($role['id'] ?? null) && is_string($role['name'] ?? null) && is_array($role['permissions'] ?? null)) {
                $roles[] = $role;
            }
        }

        return $roles === [] ? ['state' => 'unavailable', 'data' => []] : ['state' => 'ready', 'data' => $roles];
    }
}
