<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysOps;
use App\Services\ServerApi;
use App\Support\ComplianceShapes;
use App\Support\TopologyShapes;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as PlainResponse;

/**
 * Operações JSON da Topologia (05-T6). O PHP só confere a FORMA e repassa ao SERVER (DEC-034): papel, capacidade, grant, estado, conflito, obsolescência e
 * vínculo são decisões dele e voltam como `{ok:false, state:'refused', status, code}`. O ETag do grafo é um VALIDADOR DE CACHE (revisão do grafo): `If-None-Match`
 * é repassado e o 304 volta ao navegador (a tela mantém o que já tem). Mutação com falha de transporte/5xx é `uncertain` e nunca é reenviada sozinha.
 */
class TopologyApiController extends Controller
{
    use RelaysOps;

    private const ETAG = '/^"?[A-Za-z0-9._:-]{1,80}"?$/D';

    // ---------------------------------------------------------------- Grafo

    public function graph(Request $request, string $organizationId, ServerApi $api): JsonResponse|PlainResponse
    {
        $input = $this->opsInput($request, ['site' => self::OPTIONAL_ID, 'focus' => self::OPTIONAL_ID, 'depth' => ['nullable', 'integer', 'min:1', 'max:3'], 'include_stale' => ['nullable', 'boolean'],
            'limit' => ['nullable', 'integer', 'min:1', 'max:500'], 'group' => ['nullable', 'in:site'], 'expand' => self::OPTIONAL_ID], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $query = array_filter(['site' => $input['site'] ?? null, 'focus' => $input['focus'] ?? null, 'depth' => $input['depth'] ?? null, 'limit' => $input['limit'] ?? null,
            'group' => $input['group'] ?? null, 'expand' => $input['expand'] ?? null], fn ($v) => $v !== null);
        if (! empty($input['include_stale'])) {
            $query['include_stale'] = 'true';
        }
        $none = (string) $request->header('If-None-Match');
        $headers = $none !== '' && preg_match(self::ETAG, $none) === 1 ? ['If-None-Match' => $none] : [];
        $response = $this->raw($request, $api, 'GET', $this->org($organizationId).'/topology/graph'.($query === [] ? '' : '?'.http_build_query($query)), null, $headers, false);
        if ($response instanceof JsonResponse) {
            return $response;
        }
        $etag = trim((string) $response->header('ETag'), '"');
        $etag = preg_match('/^[A-Za-z0-9._:-]{1,80}$/D', $etag) === 1 ? $etag : null;
        if ($response->status() === 304) {
            return response('', 304, ['ETag' => $etag === null ? '' : '"'.$etag.'"', 'Cache-Control' => 'no-store']);
        }
        if (! $response->successful()) {
            return $this->refusal($response, false);
        }
        $graph = TopologyShapes::graph($response->json());
        if ($graph === null) {
            return response()->json(['ok' => false, 'state' => 'unavailable'], 200, ['Cache-Control' => 'no-store']);
        }

        return response()->json(['ok' => true, 'status' => 200, 'data' => ['graph' => $graph, 'etag' => $etag], 'row_version' => null], 200, ['Cache-Control' => 'no-store']);
    }

    // ---------------------------------------------------------------- Enlaces

    public function links(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['state' => ['nullable', 'in:active,conflict,rejected,removed,replaced'], 'source' => ['nullable', 'in:lldp,cdp,snmp_lldp_mib,inferred,manual'],
            'confidence' => ['nullable', 'in:high,medium,low,asserted'], 'asset' => self::OPTIONAL_ID, 'include_stale' => ['nullable', 'boolean'], 'cursor' => ['nullable', 'string', 'regex:/^[\x21-\x7E]{1,512}$/D'],
            'limit' => ['nullable', 'integer', 'min:1', 'max:100']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $query = array_filter(['state' => $input['state'] ?? null, 'source' => $input['source'] ?? null, 'confidence' => $input['confidence'] ?? null, 'asset' => $input['asset'] ?? null,
            'cursor' => $input['cursor'] ?? null, 'limit' => $input['limit'] ?? 50], fn ($v) => $v !== null);
        if (array_key_exists('include_stale', $input)) {
            $query['include_stale'] = $input['include_stale'] ? 'true' : 'false';
        }

        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/topology/links?'.http_build_query($query), null, [], false,
            fn (mixed $json): ?array => is_array($json) && ($rows = TopologyShapes::links($json['data'] ?? null)) !== null ? ['links' => $rows, 'next_cursor' => is_string($json['next_cursor'] ?? null) ? $json['next_cursor'] : null] : null);
    }

    public function link(Request $request, string $organizationId, string $linkId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/topology/links/'.rawurlencode($linkId), null, [], false,
            fn (mixed $json): ?array => ($link = TopologyShapes::link($json, true)) === null ? null : ['link' => $link]);
    }

    public function createLink(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $end = fn (string $key): array => ["$key" => ['required', 'array'], "$key.node_id" => self::OPTIONAL_ID, "$key.asset_id" => self::OPTIONAL_ID, "$key.port" => ['nullable', 'string', 'min:1', 'max:64']];
        $input = $this->opsInput($request, $end('a') + $end('b') + ['note' => ['nullable', 'string', 'min:1', 'max:500']]);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $body = [];
        foreach (['a', 'b'] as $key) {
            $ends = array_filter(['node_id' => $input[$key]['node_id'] ?? null, 'asset_id' => $input[$key]['asset_id'] ?? null, 'port' => $input[$key]['port'] ?? null], fn ($v) => $v !== null && $v !== '');
            if (isset($ends['node_id'], $ends['asset_id']) || (! isset($ends['node_id']) && ! isset($ends['asset_id']))) {
                return response()->json(['ok' => false, 'state' => 'refused', 'status' => 422, 'code' => 'invalid_request', 'errors' => [$key => 'invalid_value'], 'retry_after' => null, 'limit' => null], 422, ['Cache-Control' => 'no-store']);
            }
            $body[$key] = $ends;
        }
        if (($input['note'] ?? null) !== null) {
            $body['note'] = $input['note'];
        }

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/topology/links', $body, ['Idempotency-Key' => $input['idempotency_key']], true,
            fn (mixed $json): ?array => ($link = TopologyShapes::link($json)) === null ? null : ['link' => $link]);
    }

    public function updateLink(Request $request, string $organizationId, string $linkId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['note' => ['required', 'string', 'min:1', 'max:500'], 'revision' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'PATCH', $this->org($organizationId).'/topology/links/'.rawurlencode($linkId), ['note' => $input['note']],
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($link = TopologyShapes::link($json)) === null ? null : ['link' => $link]);
    }

    public function deleteLink(Request $request, string $organizationId, string $linkId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['revision' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'DELETE', $this->org($organizationId).'/topology/links/'.rawurlencode($linkId), null,
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($link = TopologyShapes::link($json)) === null ? null : ['link' => $link]);
    }

    public function resolveLink(Request $request, string $organizationId, string $linkId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['decision' => ['required', 'in:accept,reject'], 'note' => ['nullable', 'string', 'min:1', 'max:500'], 'revision' => ['required', 'integer', 'min:1']]);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $body = ['decision' => $input['decision']] + (($input['note'] ?? null) !== null ? ['note' => $input['note']] : []);

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/topology/links/'.rawurlencode($linkId).'/resolve', $body,
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($link = TopologyShapes::link($json)) === null ? null : ['link' => $link]);
    }

    // ---------------------------------------------------------------- Nós

    public function nodes(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['cursor' => ['nullable', 'string', 'regex:/^[\x21-\x7E]{1,512}$/D']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $query = array_filter(['unbound' => 'true', 'limit' => 50, 'cursor' => $input['cursor'] ?? null], fn ($v) => $v !== null);

        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/topology/nodes?'.http_build_query($query), null, [], false,
            fn (mixed $json): ?array => is_array($json) && ($rows = ComplianceShapes::list($json['data'] ?? null, TopologyShapes::NODE)) !== null
                ? ['nodes' => $rows, 'next_cursor' => is_string($json['next_cursor'] ?? null) ? $json['next_cursor'] : null] : null);
    }

    public function bind(Request $request, string $organizationId, string $nodeId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['asset_id' => self::ID]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/topology/nodes/'.rawurlencode($nodeId).'/bind', ['asset_id' => $input['asset_id']],
            ['Idempotency-Key' => $input['idempotency_key']], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['node_id' => 's', 'asset_id' => '?s', 'bound_by' => '?s', 'unbound' => '?b']));
    }

    public function unbind(Request $request, string $organizationId, string $nodeId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, []);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/topology/nodes/'.rawurlencode($nodeId).'/unbind', null,
            ['Idempotency-Key' => $input['idempotency_key']], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['node_id' => 's', 'asset_id' => '?s', 'bound_by' => '?s', 'unbound' => '?b']));
    }

    // ---------------------------------------------------------------- Redescobrir (refresh)

    /**
     * Um job de coleta de vizinhos por ativo coberto pelo grant do chamador (o SERVER decide por ativo e devolve os recusados com o motivo). 202 = aceitos;
     * 409 = nada entrou, com a lista dos recusados (mostrada na tela com o motivo). Resultado incerto nunca é reenviado automaticamente.
     */
    public function refresh(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['model_sha256' => ['required', 'string', 'regex:/^[0-9a-f]{64}$/D'], 'asset_ids' => ['nullable', 'array', 'min:1', 'max:50'], 'asset_ids.*' => self::ID, 'site_id' => self::OPTIONAL_ID]);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        if ((($input['asset_ids'] ?? null) === null) === (($input['site_id'] ?? null) === null)) {
            return response()->json(['ok' => false, 'state' => 'refused', 'status' => 422, 'code' => 'invalid_request', 'errors' => ['asset_ids' => 'invalid_value'], 'retry_after' => null, 'limit' => null], 422, ['Cache-Control' => 'no-store']);
        }
        $body = ['model_sha256' => $input['model_sha256']] + (($input['asset_ids'] ?? null) !== null ? ['asset_ids' => array_values($input['asset_ids'])] : ['site_id' => $input['site_id']]);
        $response = $this->raw($request, $api, 'POST', $this->org($organizationId).'/topology/refresh', $body, ['Idempotency-Key' => $input['idempotency_key']], true);
        if ($response instanceof JsonResponse) {
            return $response;
        }
        $refused = ComplianceShapes::list($response->json('refused'), ['asset_id' => 's', 'reason' => 's']);
        if ($response->status() === 409 && $refused !== null && $refused !== []) {
            return response()->json(['ok' => false, 'state' => 'refused', 'status' => 409, 'code' => $this->safeCode($response->json('code')), 'errors' => [], 'retry_after' => null, 'limit' => null, 'refused' => $refused], 409, ['Cache-Control' => 'no-store']);
        }
        if (! $response->successful()) {
            return $this->refusal($response, true);
        }
        $accepted = ComplianceShapes::list($response->json('accepted'), ['asset_id' => 's', 'job_id' => 's']);
        if ($accepted === null || $refused === null || ! is_string($response->json('id'))) {
            return response()->json(['ok' => false, 'state' => 'uncertain'], 200, ['Cache-Control' => 'no-store']);
        }

        return response()->json(['ok' => true, 'status' => $response->status(), 'data' => ['id' => $response->json('id'), 'accepted' => $accepted, 'refused' => $refused], 'row_version' => null], 200, ['Cache-Control' => 'no-store']);
    }

    // ---------------------------------------------------------------- Obsolescência

    public function settings(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/topology-settings', null, [], false, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['stale_after_seconds' => 'i', 'revision' => 'i']));
    }

    public function updateSettings(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['stale_after_seconds' => ['required', 'integer'], 'revision' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'PUT', $this->org($organizationId).'/topology-settings', ['stale_after_seconds' => $input['stale_after_seconds']],
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['stale_after_seconds' => 'i', 'revision' => 'i']));
    }

    // ---------------------------------------------------------------- Escolhas (sites, modelos, ativos)

    /** Sites, modelos publicados e ativos (busca) só para os diálogos; cada lista é limitada e reduzida aos campos conhecidos. */
    public function pickers(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['part' => ['required', 'in:sites,models,assets'], 'q' => ['nullable', 'string', 'max:128']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        [$path, $spec, $key] = match ($input['part']) {
            'sites' => [$this->org($organizationId).'/sites?limit=100', ['id' => 's', 'name' => 's'], 'sites'],
            'models' => ['/api/v1/models?limit=100', ['model_sha256' => 's', 'model_id' => 's', 'version' => 'i', 'vendor' => '?s', 'platform' => '?s'], 'models'],
            default => [$this->org($organizationId).'/assets?'.http_build_query(['limit' => 10] + (($input['q'] ?? null) !== null && $input['q'] !== '' ? ['q' => $input['q']] : [])), ['id' => 's', 'hostname' => 's', 'display_name' => '?s', 'management_ip' => '?s', 'site_id' => '?s'], 'assets'],
        };

        return $this->relay($request, $api, 'GET', $path, null, [], false, fn (mixed $json): ?array => is_array($json) && ($rows = ComplianceShapes::list($json['data'] ?? null, $spec)) !== null
            ? [$key => $rows, 'more' => is_string($json['next_cursor'] ?? null) && $json['next_cursor'] !== ''] : null);
    }
}
