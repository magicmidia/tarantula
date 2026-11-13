<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysCompliance;
use App\Services\ServerApi;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

/**
 * Terminal remoto pela WEB (05-T9), v1 SOMENTE LEITURA. O PHP só emite o pedido do ticket e repassa a resposta (05-T7): o WebSocket é aberto
 * pelo NAVEGADOR direto no SERVER (mesma origem, pelo proxy reverso); o PHP nunca o vê. Quem pode abrir, o grant, a credencial de leitura, o
 * AGENT, os limites e o motivo são decisão do SERVER (DEC-034): esta classe mostra a recusa dele e não decide nada.
 *
 * O ticket (256 bits, uso único, 60 s) passa pela resposta e só por ela: não é guardado em sessão, cache, flash, log nem URL; a resposta sai
 * `Cache-Control: no-store`. A Idempotency-Key é nova a cada pedido (o SERVER não devolve o ticket numa repetição: `ticket: null`).
 */
class TerminalSessionController extends Controller
{
    use RelaysCompliance;

    public function store(Request $request, string $organizationId, string $assetId, ServerApi $api): JsonResponse
    {
        $input = Validator::make($request->all(), [
            'reason' => ['required', 'string', 'min:10', 'max:500'],
            'transport' => ['nullable', 'in:ssh,telnet'],
            'cols' => ['nullable', 'integer', 'between:20,500'],
            'rows' => ['nullable', 'integer', 'between:5,200'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($input->fails()) {
            return $this->invalid($input->errors()->keys());
        }
        $data = $input->validated();
        // `mode` nunca sai daqui: a v1 é leitura e o SERVER trata a ausência como `read` (a escrita é o T9-W, fora da v1).
        $body = ['reason' => $data['reason']]
            + (isset($data['transport']) ? ['transport' => $data['transport']] : [])
            + (isset($data['cols']) ? ['cols' => (int) $data['cols']] : [])
            + (isset($data['rows']) ? ['rows' => (int) $data['rows']] : []);

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/assets/'.rawurlencode($assetId).'/terminal-sessions', $body,
            ['Idempotency-Key' => $data['idempotency_key']], true, fn (mixed $json): ?array => self::ticketShape($json, $assetId));
    }

    public function close(Request $request, string $organizationId, string $sessionId, ServerApi $api): JsonResponse
    {
        $input = Validator::make($request->all(), ['idempotency_key' => self::idempotencyKeyRules()]);
        if ($input->fails()) {
            return $this->invalid($input->errors()->keys());
        }

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/terminal-sessions/'.rawurlencode($sessionId).'/close', [],
            ['Idempotency-Key' => $input->validated()['idempotency_key']], true,
            fn (mixed $json): ?array => is_array($json) && in_array($json['state'] ?? null, ['closing', 'closed', 'refused', 'expired'], true) ? ['state' => $json['state']] : null);
    }

    /**
     * O pedido de ticket como o navegador o recebe: só a forma do contrato. `ws_path` e `subprotocol` são constantes do protocolo
     * (um valor diferente é resposta fora do contrato, nunca um endereço escolhido pelo SERVER para o navegador abrir).
     *
     * @return array<string,mixed>|null
     */
    private static function ticketShape(mixed $json, string $assetId): ?array
    {
        if (! is_array($json) || ! is_string($json['id'] ?? null) || preg_match('/^[0-9a-f]{32}$/D', $json['id']) !== 1 || ($json['mode'] ?? null) !== 'read'
            || ! in_array($json['transport'] ?? null, ['ssh', 'telnet'], true) || ($json['ws_path'] ?? null) !== '/api/v1/terminal/ws' || ($json['subprotocol'] ?? null) !== 'tarantula.terminal.v1'
            || ! is_int($json['idle_seconds'] ?? null) || ! is_int($json['max_seconds'] ?? null) || ! is_bool($json['recording'] ?? null)) {
            return null;
        }
        $ticket = $json['ticket'] ?? null;
        if ($ticket !== null && (! is_string($ticket) || preg_match('/^[0-9a-f]{64}$/D', $ticket) !== 1)) {
            return null;
        }

        return [
            'id' => $json['id'], 'asset_id' => $assetId, 'mode' => 'read', 'transport' => $json['transport'], 'ticket' => $ticket,
            'ws_path' => $json['ws_path'], 'subprotocol' => $json['subprotocol'], 'idle_seconds' => $json['idle_seconds'],
            'max_seconds' => $json['max_seconds'], 'recording' => $json['recording'],
        ];
    }

    /** @param list<string> $fields */
    private function invalid(array $fields): JsonResponse
    {
        $errors = [];
        foreach ($fields as $field) {
            $errors[preg_replace('/[^a-z0-9_]/', '', (string) $field)] = 'invalid_value';
        }

        return response()->json(['ok' => false, 'state' => 'refused', 'status' => 400, 'code' => 'invalid_request', 'errors' => $errors, 'retry_after' => null, 'limit' => null], 400, ['Cache-Control' => 'no-store']);
    }
}
