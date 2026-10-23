<?php

namespace App\Support;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response;

/**
 * Uma lista paginada do SERVER (`{data, next_cursor}`) como a tela a recebe: o estado diz por que não há dados
 * (`unavailable` = falha de conexão, 5xx ou forma inesperada; `forbidden` = o SERVER negou a leitura) em vez de
 * apresentar uma lista vazia como se fosse a verdade.
 */
final class ServerPage
{
    /**
     * @param  mixed  $response  Response, ou a exceção de conexão que {@see ServerApi::getMany()} devolve
     * @return array{state:'ready'|'forbidden'|'unavailable',data:list<mixed>,nextCursor:?string}
     */
    public static function from(mixed $response): array
    {
        if ($response instanceof Response && $response->status() === 403) {
            return ['state' => 'forbidden', 'data' => [], 'nextCursor' => null];
        }
        $data = $response instanceof Response && $response->successful() ? $response->json('data') : null;
        if (! is_array($data)) {
            return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null];
        }
        $next = $response->json('next_cursor');

        return ['state' => 'ready', 'data' => array_values($data), 'nextCursor' => is_string($next) && $next !== '' ? $next : null];
    }

    /** Valor de `cursor` aceito da URL da tela: texto não vazio (o SERVER decide se é válido). */
    public static function cursor(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
