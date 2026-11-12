<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysOps;
use App\Services\ServerApi;
use App\Support\TopologyShapes;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Painel Vizinhos do detalhe do ativo (05-T10): repassa `GET assets/{a}/neighbors` (`topology.read`: todo membro). Só os campos conhecidos chegam ao navegador;
 * nome, porta e nota de vizinho são dado de equipamento (a tela os mostra como texto). "Redescobrir" usa a rota de refresh da Topologia.
 */
class AssetNeighborsController extends Controller
{
    use RelaysOps;

    public function show(Request $request, string $organizationId, string $assetId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/assets/'.rawurlencode($assetId).'/neighbors', null, [], false,
            fn (mixed $json): ?array => is_array($json) && ($rows = TopologyShapes::links($json['data'] ?? null)) !== null && (is_int($json['last_refresh_at_unix_seconds'] ?? null) || ($json['last_refresh_at_unix_seconds'] ?? null) === null)
                ? ['links' => $rows, 'last_refresh_at_unix_seconds' => $json['last_refresh_at_unix_seconds'] ?? null] : null);
    }
}
