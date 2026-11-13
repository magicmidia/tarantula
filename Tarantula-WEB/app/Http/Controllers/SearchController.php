<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\OpsRead;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Busca global do topo (07-T15, DEC-134): JSON para o componente. Adaptador fino da operação `searchGlobal` do SERVER, que decide o que
 * a pessoa pode achar (permissão e isolamento por organização): aqui só se repassa a sessão, o texto e a organização, e só voltam os
 * campos conhecidos. Nada é filtrado, ordenado nem completado; falha vira `state`, nunca "nada encontrado". O texto buscado não é
 * gravado nem registrado pela WEB.
 */
class SearchController extends Controller
{
    private const ROW = ['type' => 's', 'id' => 's', 'title' => 's', 'subtitle' => '?s', 'status' => 's', 'organization_id' => '?s', 'organization_name' => '?s'];

    private const LIMIT = 20;

    public function index(Request $request, ServerApi $api): JsonResponse
    {
        $query = ['q' => is_string($request->query('q')) ? $request->query('q') : '', 'limit' => self::LIMIT];
        // Só a forma do identificador: se a organização existe e se a pessoa a enxerga é do SERVER (404/403).
        $organization = $request->query('organization_id');
        if (is_string($organization) && preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $organization) === 1) {
            $query['organization_id'] = $organization;
        }
        $read = OpsRead::get($api, (string) $request->session()->get('server_token'), '/api/v1/search?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986));
        // 503 com Retry-After é o tempo esgotado da varredura no SERVER (`search_timeout`): a tela mostra "ocupado" e espera, não "falha".
        if ($read['state'] === 'unavailable' && $read['retryAfter'] !== null) {
            $read['state'] = 'busy';
        }
        $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, self::ROW, fn (array $row): ?array => in_array($row['type'], ['asset', 'organization', 'user'], true) ? $row : null) : null;
        if ($read['state'] === 'ready' && $rows === null) {
            $read['state'] = 'unavailable';
        }
        // 400 do SERVER (texto fora da regra) e 404 (organização que a pessoa não enxerga) são "indisponível" para a tela, sem detalhe.
        $state = in_array($read['state'], ['ready', 'forbidden', 'busy', 'expired'], true) ? $read['state'] : 'unavailable';

        return response()->json([
            'state' => $state,
            'data' => $state === 'ready' ? ($rows ?? []) : [],
            'more' => $state === 'ready' && is_string($read['json']['next_cursor'] ?? null),
        ], $state === 'expired' ? 401 : 200)->header('Cache-Control', 'no-store');
    }
}
