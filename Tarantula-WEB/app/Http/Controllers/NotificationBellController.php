<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\OpsRead;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Sino do cabeçalho (04-T10/T14): JSON para o componente. Só repassa a sessão e a organização; o SERVER entrega SOMENTE as notificações
 * de quem chama (RLS por usuário): esta rota nunca recebe nem envia `user_id`. Falha vira `state: unavailable`, nunca "0 novas".
 */
class NotificationBellController extends Controller
{
    private const ITEM = ['id' => 's', 'kind' => 's', 'code' => 's', 'severity' => 's', 'alert_id' => '?s', 'subject' => 'a', 'codes' => '?a', 'created_at_unix_seconds' => 'i', 'read' => 'b'];

    public function count(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $read = OpsRead::get($api, (string) $request->session()->get('server_token'), $this->base($organizationId).'/unread-count');
        $unread = $read['state'] === 'ready' ? OpsRead::pick($read['json']['unread'] ?? null, ['critical' => 'i', 'medium' => 'i', 'low' => 'i', 'total' => 'i']) : null;
        $overflow = $read['json']['overflow'] ?? null;
        if ($read['state'] === 'ready' && ($unread === null || ! is_int($overflow))) {
            $read['state'] = 'unavailable';
        }

        return $this->json(['state' => $read['state'], 'unread' => $read['state'] === 'ready' ? $unread : null, 'overflow' => $read['state'] === 'ready' ? $overflow : null], $read['state']);
    }

    public function items(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $query = ['limit' => 20];
        if ($request->query('unread') === '1') {
            $query['unread'] = 'true';
        }
        $read = OpsRead::get($api, (string) $request->session()->get('server_token'), $this->base($organizationId).'?'.http_build_query($query));
        // `subject` fora da forma conhecida invalida a lista (estado `unavailable`): nunca vira "organização" por omissão.
        $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, self::ITEM, function (array $row): ?array {
            $subject = OpsRead::pick($row['subject'], ['kind' => 's', 'id' => 's', 'label' => '?s']);

            return $subject === null ? null : ['subject' => $subject, 'codes' => (object) array_filter(is_array($row['codes']) ? array_slice($row['codes'], 0, 16, true) : [], fn ($v, $k) => is_string($k) && is_scalar($v), ARRAY_FILTER_USE_BOTH)] + $row;
        }) : null;
        if ($read['state'] === 'ready' && $rows === null) {
            $read['state'] = 'unavailable';
        }

        return $this->json(['state' => $read['state'], 'data' => $rows ?? []], $read['state']);
    }

    public function read(Request $request, string $organizationId, string $notificationId, ServerApi $api): JsonResponse
    {
        return $this->post($request, $api, $this->base($organizationId).'/'.rawurlencode($notificationId).'/read');
    }

    public function readAll(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        return $this->post($request, $api, $this->base($organizationId).'/read-all');
    }

    private function post(Request $request, ServerApi $api, string $path): JsonResponse
    {
        try {
            $response = $api->request((string) $request->session()->get('server_token'))->send('POST', $path);
        } catch (\Throwable) {
            return $this->json(['state' => 'unavailable'], 'unavailable');
        }
        $state = OpsRead::from($response)['state'];

        return $this->json(['state' => $state], $state);
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId).'/notifications';
    }

    /** @param array<string,mixed> $body */
    private function json(array $body, string $state): JsonResponse
    {
        return response()->json($body, $state === 'expired' ? 401 : 200)->header('Cache-Control', 'no-store');
    }
}
