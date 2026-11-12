<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysOps;
use App\Services\ServerApi;
use App\Support\ComplianceShapes;
use App\Support\ToolsShapes;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Verificador de portas (05-T10): cria, consulta e cancela. TCP apenas. Duas formas, ambas CONTIDAS num escopo de descoberta pelo SERVER: `{scope_id, ip, ports}` ou
 * `{asset_id, ports}` (o endereço do inventário nunca é enviado pela WEB). O PHP só confere a forma; escopo, grant, faixa privada, limite e 429 são do SERVER.
 */
class ToolsPortCheckController extends Controller
{
    use RelaysOps;

    public function create(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['scope_id' => self::OPTIONAL_ID, 'ip' => ['nullable', 'string', 'regex:/^[0-9.]{7,15}$/D'], 'asset_id' => self::OPTIONAL_ID,
            'ports' => ['required', 'array', 'min:1', 'max:16'], 'ports.*' => ['integer', 'min:1', 'max:65535']]);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $asset = ($input['asset_id'] ?? null) !== null;
        $scope = ($input['scope_id'] ?? null) !== null && ($input['ip'] ?? null) !== null;
        if ($asset === $scope || ($asset && (($input['ip'] ?? null) !== null || ($input['scope_id'] ?? null) !== null))) {
            return response()->json(['ok' => false, 'state' => 'refused', 'status' => 422, 'code' => 'invalid_request', 'errors' => ['target' => 'invalid_value'], 'retry_after' => null, 'limit' => null], 422, ['Cache-Control' => 'no-store']);
        }
        $body = ($asset ? ['asset_id' => $input['asset_id']] : ['scope_id' => $input['scope_id'], 'ip' => $input['ip']]) + ['ports' => array_values($input['ports'])];

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/port-checks', $body, ['Idempotency-Key' => $input['idempotency_key']], true,
            fn (mixed $json): ?array => ComplianceShapes::pick($json, ['id' => 's', 'state' => 's', 'wait_reason' => '?s', 'mode' => 's', 'scope_id' => 's', 'authorized_until_unix_seconds' => '?i', 'created_at_unix_seconds' => 'i']));
    }

    public function show(Request $request, string $organizationId, string $checkId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/port-checks/'.rawurlencode($checkId), null, [], false, fn (mixed $json): ?array => ($check = ToolsShapes::check($json)) === null ? null : ['check' => $check]);
    }

    public function cancel(Request $request, string $organizationId, string $checkId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['revision' => ['required', 'integer', 'min:1']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/port-checks/'.rawurlencode($checkId).'/cancel', null,
            $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($check = ToolsShapes::check($json)) === null ? null : ['check' => $check]);
    }
}
