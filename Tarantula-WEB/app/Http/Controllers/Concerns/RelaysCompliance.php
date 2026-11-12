<?php

namespace App\Http\Controllers\Concerns;

use App\Services\ServerApi;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Chamada ao SERVER das telas de Conformidade que respondem JSON ao navegador (04-T13): simulação, candidatos de regras, prévia/confirmação
 * de mudanças, rascunho do assistente. O PHP só repassa: a decisão (capacidade, TOTP, estado, expiração) é do SERVER e volta como
 * `{ok:false, state:'refused', status, code, ...}`; a tela traduz o código e um código novo aparece com o próprio código, nunca some.
 * Falha de transporte ou 5xx numa mutação é INCERTA (`uncertain`): o SERVER pode ter aplicado, e a tela nunca diz "não foi feito". Isso inclui
 * 503 `database_unavailable` (pode ser falha no COMMIT); só os códigos de {@see self::NOTHING_WRITTEN_503} (lista fechada) são recusa definitiva.
 * Nada do corpo (que pode levar o TOTP) é registrado ou devolvido. 401 derruba a sessão como nas demais telas.
 */
trait RelaysCompliance
{
    /** 503 que o contrato documenta como "nada foi gravado" (armazenamento de artefatos ausente ou íntegro-falho, lido antes de qualquer escrita). */
    private const NOTHING_WRITTEN_503 = ['artifact_storage_unavailable', 'artifact_corrupt',
        // 05-T7: a instalação não assina autorizações de terminal / sem chave de gravação: recusa antes de criar sessão ou ticket.
        'terminal_unavailable', 'terminal_transport_unavailable', 'recording_unavailable'];

    /**
     * @param  array<string,mixed>|null  $body
     * @param  array<string,string>  $headers
     * @param  callable(mixed):mixed  $shape  JSON do SERVER => dados da tela, ou null se fora da forma esperada
     */
    protected function relay(Request $request, ServerApi $api, string $method, string $path, ?array $body, array $headers, bool $mutation, callable $shape): JsonResponse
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
        $code = $this->safeCode($response->json('code'));
        if ($response->serverError() && ! ($response->status() === 503 && in_array($code, self::NOTHING_WRITTEN_503, true))) {
            return response()->json(['ok' => false, 'state' => $mutation ? 'uncertain' : 'unavailable'], 200, $no);
        }
        if (! $response->successful()) {
            $retry = (int) $response->header('Retry-After');
            $limit = $response->json('limit');

            return response()->json(['ok' => false, 'state' => 'refused', 'status' => $response->status(), 'code' => $code, 'errors' => $this->safeErrors($response->json('errors')),
                'retry_after' => $retry > 0 ? min($retry, 86400) : null, 'limit' => is_int($limit) ? $limit : null], $response->status(), $no);
        }
        $data = $shape($response->json());
        if ($data === null) {
            return response()->json(['ok' => false, 'state' => $mutation ? 'uncertain' : 'unavailable'], 200, $no);
        }
        $etag = trim((string) $response->header('ETag'), '"');

        return response()->json(['ok' => true, 'status' => $response->status(), 'data' => $data, 'row_version' => ctype_digit($etag) ? (int) $etag : null], 200, $no);
    }

    protected function safeCode(mixed $value): ?string
    {
        return is_string($value) && preg_match('/^[a-z0-9_]{1,64}$/D', $value) === 1 ? $value : null;
    }

    /** @return array<string,string|int> */
    private function safeErrors(mixed $errors): array
    {
        $out = [];
        foreach (is_array($errors) ? $errors : [] as $field => $value) {
            if (is_string($field) && preg_match('/^[a-z0-9_.]{1,64}$/D', $field) === 1 && (is_int($value) || $this->safeCode($value) !== null)) {
                $out[$field] = $value;
            }
        }

        return $out;
    }

    protected function org(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId);
    }
}
