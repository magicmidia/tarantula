<?php

namespace App\Http\Controllers\Concerns;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

/**
 * Chamadas JSON das telas de Topologia e Ferramentas (05-T6/T10). Reaproveita o repasse de {@see RelaysCompliance} (estado `refused` com o código do SERVER,
 * `uncertain` em mutação com falha de transporte/5xx, 401 derruba a sessão) e acrescenta o que ele não faz: a resposta CRUA (graph com `If-None-Match`/304 e o
 * `refused` do refresh, que traz lista) e a validação de forma do corpo. O PHP não decide papel, escopo, grant, limite nem estado: é do SERVER.
 */
trait RelaysOps
{
    use RelaysCompliance;

    public const ID = ['required', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'];

    public const OPTIONAL_ID = ['nullable', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'];

    /** Corpo ou consulta: só a FORMA (retorno rápido); o SERVER confere o resto e o erro dele sempre chega à tela. */
    protected function opsInput(Request $request, array $rules, bool $idempotent = true): array|JsonResponse
    {
        $validator = Validator::make($request->all(), $rules + ($idempotent ? ['idempotency_key' => self::idempotencyKeyRules()] : []));
        if ($validator->fails()) {
            return response()->json(['ok' => false, 'state' => 'refused', 'status' => 422, 'code' => 'invalid_request',
                'errors' => array_fill_keys(array_map(fn ($k) => preg_replace('/[^a-z0-9_.]/', '_', (string) $k), array_keys($validator->errors()->messages())), 'invalid_value'),
                'retry_after' => null, 'limit' => null], 422, ['Cache-Control' => 'no-store']);
        }

        return $validator->validated();
    }

    /** `If-Match` com a revisão que a tela leu (o SERVER devolve 412 se mudou; nada é sobrescrito). */
    protected function ifMatch(int $revision): array
    {
        return ['If-Match' => '"'.$revision.'"'];
    }

    /**
     * Resposta crua do SERVER. Falha de transporte vira o JSON de estado (mutação = `uncertain`) e 401 encerra a sessão: nos dois casos devolve um
     * JsonResponse pronto; do contrário, a Response para o chamador interpretar (inclusive 304 e 409 com lista).
     *
     * @param  array<string,mixed>|null  $body
     * @param  array<string,string>  $headers
     */
    protected function raw(Request $request, ServerApi $api, string $method, string $path, ?array $body, array $headers, bool $mutation): Response|JsonResponse
    {
        $no = ['Cache-Control' => 'no-store'];
        try {
            $pending = $api->request((string) $request->session()->get('server_token'))->withHeaders($headers);
            $response = $body === null ? $pending->send($method, $path) : $pending->send($method, $path, ['json' => $body]);
        } catch (\Throwable) {
            return response()->json(['ok' => false, 'state' => $mutation ? 'uncertain' : 'unavailable'], 200, $no);
        }
        if ($response->unauthorized()) {
            self::expired($request);

            return response()->json(['ok' => false, 'state' => 'unauthorized'], 401, $no);
        }

        return $response;
    }

    /** Recusa definitiva do SERVER (4xx), no mesmo formato do {@see RelaysCompliance::relay()}; 5xx numa mutação é incerto. */
    protected function refusal(Response $response, bool $mutation): JsonResponse
    {
        $code = $this->safeCode($response->json('code'));
        if ($response->serverError()) {
            return response()->json(['ok' => false, 'state' => $mutation ? 'uncertain' : 'unavailable'], 200, ['Cache-Control' => 'no-store']);
        }
        $retry = (int) $response->header('Retry-After');
        $limit = $response->json('limit');

        return response()->json(['ok' => false, 'state' => 'refused', 'status' => $response->status(), 'code' => $code, 'errors' => $this->safeErrors($response->json('errors')),
            'retry_after' => $retry > 0 ? min($retry, 86400) : null, 'limit' => is_int($limit) ? $limit : null], $response->status(), ['Cache-Control' => 'no-store']);
    }
}
